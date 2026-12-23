"""One-shot chat + image digest pipeline built on toolkit primitives.

Produces a deterministic, self-contained timeline (Markdown / JSON / TXT) with
decrypted images, quote/card/merged-forward expansion, nearby group context for
short replies, and batch-timestamp anomaly flags. Optional LLM vision summary is
delegated to wx_digest.llm.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
from collections import Counter, defaultdict
from pathlib import Path

from . import toolkit as tk

QUALITY_LABELS = {
    "original": "原图",
    "hd": "高清图",
    "thumbnail": "缩略图",
    "missing": "未找到本地文件",
}


def _looks_like_id(s: str) -> bool:
    return bool(re.match(r"^[A-Za-z0-9_@.\-]{4,64}$", s))


def resolve_targets(db_dir: str, args) -> dict:
    contacts = tk.load_contact_map(db_dir)
    rooms = tk.list_chatrooms(db_dir)
    merged = {**contacts, **rooms}

    talker = args.talker
    if talker not in merged and not talker.endswith("@chatroom"):
        talker = tk.resolve_entity(args.talker, merged, "聊天对象", args.first)
    talker_name = (contacts.get(talker) or rooms.get(talker, {})).get("display", talker)

    sender_wxid = None
    sender_label = "全部成员"
    if args.sender:
        sender_wxid = args.sender
        sender_label = args.sender
        if sender_wxid not in contacts:
            try:
                sender_wxid = tk.resolve_entity(args.sender, contacts, "联系人", args.first)
            except SystemExit:
                if _looks_like_id(args.sender):
                    sender_wxid = args.sender
                else:
                    raise
        c = contacts.get(sender_wxid, {})
        sender_label = c.get("display") or args.sender

    return {
        "talker": talker,
        "talkerName": talker_name,
        "sender": sender_wxid,
        "senderLabel": sender_label,
    }


def query_group_rows(db_dir: str, talker: str, start_ts: int, end_ts: int) -> list[dict]:
    """Fetch all non-system group rows in [start_ts, end_ts], sorted by (create_time, local_id)."""
    tname = tk.message_table_name(talker)
    rows = []
    for db in tk.iter_message_dbs(db_dir):
        con = tk.open_ro(db)
        try:
            if not con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tname,)).fetchone():
                continue
            id_map = {r[0]: r[1] for r in con.execute("SELECT rowid, user_name FROM Name2Id")}
            sql = (
                f"SELECT local_id, server_id, local_type, real_sender_id, create_time, message_content, compress_content "
                f"FROM {tname} WHERE create_time >= ? AND create_time <= ? ORDER BY create_time ASC, local_id ASC"
            )
            for r in con.execute(sql, (start_ts, end_ts)):
                lt = r[2] % 4294967296
                if lt in (10000, 10002):
                    continue
                u = id_map.get(r[3], str(r[3]))
                txt = tk.read_msg_content(r[5], r[6])
                content, extra = tk.format_message(r[2], u, txt)
                ts = dt.datetime.fromtimestamp(r[4])
                rows.append({
                    "_key": (os.path.basename(db), r[0]),
                    "localId": r[0],
                    "serverId": r[1],
                    "time": ts.strftime("%Y-%m-%d %H:%M:%S"),
                    "date": ts.strftime("%Y-%m-%d"),
                    "ts": r[4],
                    "talker": talker,
                    "sender": u,
                    "senderName": None,
                    "type": lt,
                    "subType": r[2] >> 32,
                    "content": content,
                    **extra,
                })
        finally:
            con.close()
    rows.sort(key=lambda x: (x["ts"], x["localId"]))
    return rows


def _ctx_brief(rows: list[dict], contacts: dict) -> dict:
    return {
        "time": rows["time"][11:],
        "date": rows["date"],
        "sender": rows["sender"],
        "senderName": contacts.get(rows["sender"], {}).get("display", rows["sender"]),
        "content": rows["content"],
    }


def collect_neighbors(rows: list[dict], idx: int, contacts: dict, exclude_sender: str | None, count: int, max_seconds: int) -> dict:
    target_ts = rows[idx]["ts"]
    before, after = [], []
    if count <= 0:
        return {"before": before, "after": after}
    j = idx - 1
    while j >= 0 and target_ts - rows[j]["ts"] <= max_seconds:
        if not exclude_sender or rows[j]["sender"] != exclude_sender:
            before.append(_ctx_brief(rows[j], contacts))
            if len(before) >= count:
                break
        j -= 1
    before.reverse()
    j = idx + 1
    while j < len(rows) and rows[j]["ts"] - target_ts <= max_seconds:
        if not exclude_sender or rows[j]["sender"] != exclude_sender:
            after.append(_ctx_brief(rows[j], contacts))
            if len(after) >= count:
                break
        j += 1
    return {"before": before, "after": after}


def find_timestamp_clusters(items: list[dict], min_count: int = 8) -> list[dict]:
    by_time = defaultdict(list)
    for m in items:
        by_time[m["time"]].append(m)
    clusters = []
    for _t, ms in sorted(by_time.items()):
        if len(ms) >= min_count:
            clusters.append({
                "time": ms[0]["time"],
                "count": len(ms),
                "samples": [m["content"] for m in ms[:5]],
            })
    return clusters


def export_target_images(db_dir: str, data_dir: str, out_dir: str, image_rows: list[dict], args) -> list[dict]:
    """Decrypt images for the given target rows (in timeline order) and attach imageFile/imageQuality."""
    image_dir = os.path.join(out_dir, "images")
    raw_dir = os.path.join(image_dir, "_tmp")
    os.makedirs(raw_dir, exist_ok=True)

    rec = tk.get_image_keys(args, force_recompute=False)
    aes_key = bytes.fromhex(rec["aes_key_bytes_hex"])
    xor_key = int(rec["xor_key"])

    res_db = os.path.join(db_dir, "message", "message_resource.db")
    rcon = tk.open_ro(res_db)
    manifest = []
    raw_wxgf = []
    final_map = {}

    try:
        disk_by_size = tk.build_disk_dat_index(data_dir)
        for img_idx, row in enumerate(image_rows):
            svid, ct = row["serverId"], row["ts"]
            src_path, quality = tk.locate_dat_for_message(rcon, disk_by_size, svid, ct)
            if src_path and not args.allow_thumbs and quality == "thumbnail":
                src_path, quality = None, "missing"
            if not src_path:
                quality = "missing"

            ts_str = dt.datetime.fromtimestamp(ct).strftime("%Y%m%d_%H%M%S")
            base_name = f"{ts_str}_{img_idx:04d}"
            status = "skipped"
            final_tmp = None
            if src_path:
                try:
                    payload = tk.decrypt_dat_bytes(Path(src_path).read_bytes(), aes_key, xor_key)
                    final_tmp, kind = tk.save_decrypted_payload(payload, os.path.join(raw_dir, base_name))
                    if final_tmp and kind == "wxgf":
                        raw_wxgf.append(final_tmp)
                    if final_tmp:
                        status = "ok"
                        final_map[str(img_idx)] = final_tmp
                except Exception as e:  # noqa: BLE001
                    tk.info(f"图片解密失败 msg={row['localId']} {src_path}: {e}")
                    status = "error"
                    quality = "missing"

            manifest.append({
                "idx": img_idx,
                "msgKey": list(row["_key"]),
                "localId": row["localId"],
                "time": row["time"],
                "serverId": svid,
                "sender": row["sender"],
                "source_dat": src_path,
                "quality": quality,
                "status": status,
                "_tmp_file": final_tmp,
            })
    finally:
        rcon.close()

    tk.finish_wxgf_batch(raw_wxgf, final_map, raw_dir, getattr(args, "keep_wxgf", False))

    by_key = {}
    for item in manifest:
        ikey = tuple(item["msgKey"])
        tmp_file = final_map.get(str(item["idx"])) or item.get("_tmp_file")
        rel_file = None
        if tmp_file and os.path.exists(tmp_file):
            ext = os.path.splitext(tmp_file)[1].lower() or ".jpg"
            ts_compact = item["time"].replace("-", "").replace(":", "").replace(" ", "_")
            final_name = f"{ts_compact}_{item['idx']:04d}{ext}"
            dest = os.path.join(image_dir, final_name)
            if os.path.abspath(tmp_file) != os.path.abspath(dest):
                shutil.move(tmp_file, dest)
            rel_file = f"images/{final_name}"
            item["file"] = dest
        else:
            item["file"] = None
        item["rel_file"] = rel_file
        item.pop("_tmp_file", None)
        by_key[ikey] = item

    try:
        if os.path.isdir(raw_dir) and not os.listdir(raw_dir):
            os.rmdir(raw_dir)
    except OSError:
        pass

    Path(os.path.join(image_dir, "index.json")).write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    for row in image_rows:
        it = by_key.get(tuple(row["_key"]))
        if it:
            row["imageFile"] = it["rel_file"]
            row["imageQuality"] = it["quality"]
            row["imageStatus"] = it["status"]
    return manifest


def clean_public_row(row: dict, contacts: dict) -> dict:
    out = {k: v for k, v in row.items() if not k.startswith("_") and k != "ts"}
    out["senderName"] = row.get("senderName") or contacts.get(row["sender"], {}).get("display", row["sender"])
    if out.get("type") == 3:
        out.setdefault("imageFile", None)
        out.setdefault("imageQuality", "missing")
    return out


def _render_message_body(pub: dict) -> str:
    lines = []
    if pub.get("quote"):
        q = pub["quote"]
        lines.append(pub.get("reply") or pub.get("content", ""))
        qtxt = (q.get("content") or "").strip().replace("\n", "\n> ")
        lines.append(f"> 引用 {q.get('sender') or '群友'}：{qtxt}")
    elif pub.get("type") == 3:
        q = pub.get("imageQuality", "missing")
        qlabel = QUALITY_LABELS.get(q, q)
        lines.append(f"**图片（{qlabel}）**")
        if pub.get("imageFile"):
            lines.append(f"![{pub['time']}]({pub['imageFile']})")
        if q == "thumbnail":
            lines.append("> ⚠️ 本机仅下载了缩略图，未下载原图，图中细小文字可能不清晰。")
        elif q == "missing":
            lines.append("> ⚠️ 本地磁盘未找到对应图片缓存文件（可能已过期或从未下载）。")
    else:
        lines.append(pub.get("content", ""))
        if pub.get("url"):
            lines.append(f"- 链接：<{pub['url']}>")
        if pub.get("file_size"):
            mb = pub["file_size"] / (1024 * 1024)
            lines.append(f"- 文件大小：{mb:.2f} MB" if mb >= 1 else f"- 文件大小：{pub['file_size']} B")
        for it in pub.get("items") or []:
            lines.append(f"- {it}")
    return "\n".join(lines).strip()


def render_timeline_md(meta: dict, public_rows: list[dict], context_all: bool, context_threshold: int) -> str:
    stats = meta["stats"]
    lines = [
        f"# {meta['talkerName']} · {meta['senderLabel']} 图文时间线",
        "",
        "## 数据概览与注意事项",
        "",
        f"- 会话：`{meta['talkerName']}`（`{meta['talker']}`）",
        f"- 筛选发言人：**{meta['senderLabel']}**" + (f"（`{meta['sender']}`）" if meta.get("sender") else "（未按人筛选，含群内全员）"),
        f"- 时间范围：`{meta['start']}` ~ `{meta['end']}`",
        f"- 生成时间：{meta['generatedAt']}",
        f"- 消息总数：**{stats['totalMessages']}** 条；按日期分布：" + "，".join(f"{d}: {c}" for d, c in stats["byDate"].items()),
        f"- 图片消息：**{stats['totalImages']}** 张；原图 {stats['imagesOriginal']}、高清 {stats['imagesHd']}、缩略图 {stats['imagesThumbnail']}、未找到/未导出 {stats['imagesMissing']}",
        f"- 带引用消息 {stats['quoteCount']} 条，带合并转发 {stats['mergedForwardCount']} 条，链接卡片 {stats['linkCardCount']} 条",
    ]
    if stats.get("timestampClusters"):
        lines.append("- **同秒密集入库提示**：以下时间点出现大量消息挤在同一秒（多为批量转发或多端同步的时间戳，而非逐条写作时间，图内原始日期/编号更值得参考）：")
        for c in stats["timestampClusters"]:
            lines.append(f"  - `{c['time']}`：{c['count']} 条，示例：{(' / '.join(c['samples'][:3]))[:120]}")

    lines += [
        "",
        "> 说明：`消息卡片`/`引用回复`/`周边上下文` 中的引用内容与其他群友发言仅用于理解指代背景；本人的观点请只看非引用正文。缩略图分辨率有限，引用其中数字前请留意标注。",
        "",
        "---",
        "",
        "## 完整图文时间线",
        "",
    ]

    cur_day = None
    for idx, pub in enumerate(public_rows, 1):
        if pub["date"] != cur_day:
            cur_day = pub["date"]
            lines += [f"## {cur_day}", ""]
        tag = "图片" if pub["type"] == 3 else ("引用回复" if pub.get("quote") else ("卡片/转发" if pub["type"] == 49 else f"类型{pub['type']}"))
        if pub["type"] == 1:
            tag = "文字"
        lines += [f"### [M{idx:03d}] {pub['time'][11:]} · {tag}", "", _render_message_body(pub), ""]
        ctx = pub.get("context") or {}
        before, after = ctx.get("before", []), ctx.get("after", [])
        plain_len = len((pub.get("content") or "").strip()) if pub["type"] != 3 else 0
        show_ctx = bool(before or after) and (context_all or (pub.get("quote") is None and plain_len <= context_threshold))
        if show_ctx:
            lines.append("<details><summary>周边群聊上下文（非本人发言，供理解上下文）</summary>")
            lines.append("")
            for b in before:
                lines.append(f"- `{b['time']}` **{b['senderName']}**：{b['content'][:300]}")
            lines.append(f"- **`{pub['time'][11:]}` 本人**：{_render_message_body(pub).splitlines()[0][:120] if pub['type'] != 3 else '[图片]'}")
            for a in after:
                lines.append(f"- `{a['time']}` **{a['senderName']}**：{a['content'][:300]}")
            lines += ["", "</details>", ""]
        lines += ["---", ""]

    return "\n".join(lines)


def collect_auto_links_and_files(public_rows: list[dict]) -> dict:
    links, files, merged = [], [], []
    for i, m in enumerate(public_rows, 1):
        if m.get("url"):
            links.append({"id": f"M{i:03d}", "time": m["time"], "title": m.get("content", ""), "url": m["url"]})
        if m["type"] == 49 and m["subType"] == 6 and m.get("content"):
            files.append({"id": f"M{i:03d}", "time": m["time"], "title": m["content"], "size": m.get("file_size")})
        if m.get("items"):
            merged.append({"id": f"M{i:03d}", "time": m["time"], "title": m.get("content", ""), "items": m["items"]})
    return {"links": links, "files": files, "mergedForwards": merged}


def render_report_without_llm(meta: dict, public_rows: list[dict], timeline_md: str, auto_lists: dict, summarize_cmd: str) -> str:
    lines = [
        f"# {meta['talkerName']} · {meta['senderLabel']} 汇总底稿",
        "",
        "> 本报告由 `wx-digest digest` 自动生成（纯本地确定性提取，未调用任何远程大模型）。",
        "> 包含全部文字、解密图片、卡片链接、合并转发清单、引用和周边上下文。",
        "",
        "## 快速生成 AI 提炼摘要",
        "",
        "方式一（命令行直接调多模态大模型，自动逐批看图并合并）：",
        "",
        "```bash",
        summarize_cmd,
        "```",
        "",
        "方式二（把本目录交给支持看图的 AI 编程助手，如 Kimi Code / Claude Code / Codex）：",
        "让它读取本文件或 `timeline.md`，逐张查看 `images/` 下的图片，并把最终摘要写入 `summary.md`。",
        "",
        "## 自动提取的链接、文件与合并转发",
        "",
    ]
    if auto_lists["links"]:
        lines.append("### 链接")
        for x in auto_lists["links"]:
            lines.append(f"- [{x['id']} · {x['time']}] [{x['title']}]({x['url']}) — {x['url']}")
        lines.append("")
    if auto_lists["files"]:
        lines.append("### 文件卡片")
        for x in auto_lists["files"]:
            lines.append(f"- [{x['id']} · {x['time']}] {x['title']}")
        lines.append("")
    if auto_lists["mergedForwards"]:
        lines.append("### 合并转发内容")
        for x in auto_lists["mergedForwards"]:
            lines.append(f"- [{x['id']} · {x['time']}] **{x['title']}**")
            for it in x["items"]:
                lines.append(f"  - {it}")
        lines.append("")
    if not any(auto_lists.values()):
        lines += ["（本次范围内没有可解析的链接/文件/合并转发卡片）", ""]

    body_start = timeline_md.find("## 数据概览与注意事项")
    body = timeline_md[body_start:] if body_start >= 0 else timeline_md
    lines += ["---", "", body]
    return "\n".join(lines)


def cmd_digest(args) -> dict:
    paths = tk.default_paths(args.chatlog_home)
    db_dir = tk.resolve_db_dir(args)
    data_dir = args.data_dir or paths["data_dir"]
    out_abs = os.path.abspath(args.out)
    if not os.path.isdir(db_dir):
        tk.die(f"数据库目录不存在: {db_dir}（请用 --db-key 指定数据库密钥后自动解密，或用 --db-dir 指定已有镜像目录）")

    start_ts = tk.parse_time(args.start)
    end_ts = tk.parse_time(args.end, is_end=True)
    if start_ts is None or end_ts is None or start_ts > end_ts:
        tk.die(f"时间范围无效: start={args.start}, end={args.end}")

    targets = resolve_targets(db_dir, args)
    talker = targets["talker"]
    context_span = max(0, int(getattr(args, "context_span", 3600)))
    context_count = max(0, int(getattr(args, "context_count", 4)))

    wide_rows = query_group_rows(db_dir, talker, start_ts - context_span, end_ts + context_span)
    contacts = tk.load_contact_map(db_dir)

    target_rows = []
    target_indices = []
    for idx, r in enumerate(wide_rows):
        if r["ts"] < start_ts or r["ts"] > end_ts:
            continue
        if targets["sender"] and r["sender"] != targets["sender"]:
            continue
        if args.keyword and args.keyword.lower() not in r["content"].lower():
            continue
        target_rows.append(r)
        target_indices.append(idx)

    image_rows = [r for r in target_rows if r["type"] == 3]
    img_manifest = []
    if image_rows:
        if not data_dir or not os.path.isdir(data_dir):
            tk.die(f"微信原始数据目录不存在: {data_dir}（图片解密需要，请用 --data-dir 指定；纯文字请去掉图片或修正路径）")
        img_manifest = export_target_images(db_dir, data_dir, args.out, image_rows, args)

    public_rows = []
    for r, wide_idx in zip(target_rows, target_indices):
        pub = clean_public_row(r, contacts)
        pub["context"] = collect_neighbors(wide_rows, wide_idx, contacts, targets["sender"], context_count, context_span)
        public_rows.append(pub)

    by_date = Counter(m["date"] for m in public_rows)
    by_type = Counter(str(m["type"]) for m in public_rows)
    qualities = Counter(m.get("imageQuality") for m in public_rows if m["type"] == 3)
    meta = {
        "talker": talker,
        "talkerName": targets["talkerName"],
        "sender": targets["sender"],
        "senderLabel": targets["senderLabel"],
        "start": dt.datetime.fromtimestamp(start_ts).strftime("%Y-%m-%d %H:%M:%S"),
        "end": dt.datetime.fromtimestamp(end_ts).strftime("%Y-%m-%d %H:%M:%S"),
        "generatedAt": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "contextCount": context_count,
        "stats": {
            "totalMessages": len(public_rows),
            "byDate": dict(sorted(by_date.items())),
            "byType": dict(sorted(by_type.items())),
            "totalImages": sum(qualities.values()),
            "imagesOriginal": qualities.get("original", 0),
            "imagesHd": qualities.get("hd", 0),
            "imagesThumbnail": qualities.get("thumbnail", 0),
            "imagesMissing": qualities.get("missing", 0),
            "quoteCount": sum(1 for m in public_rows if m.get("quote")),
            "mergedForwardCount": sum(1 for m in public_rows if m.get("items")),
            "linkCardCount": sum(1 for m in public_rows if m.get("url")),
            "timestampClusters": find_timestamp_clusters(public_rows, getattr(args, "cluster_threshold", 8)),
        },
    }

    os.makedirs(args.out, exist_ok=True)
    Path(os.path.join(args.out, "manifest.json")).write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    Path(os.path.join(args.out, "messages.json")).write_text(json.dumps(public_rows, ensure_ascii=False, indent=2), encoding="utf-8")

    txt_lines = []
    cur_day = None
    for m in public_rows:
        if m["date"] != cur_day:
            cur_day = m["date"]
            txt_lines.append(f"\n==================== {cur_day} ====================")
        txt_lines.append(f"{m['time'][11:]} {m['senderName']}({m['sender']})")
        if m["type"] == 3:
            txt_lines.append(f"[图片 {QUALITY_LABELS.get(m.get('imageQuality'), 'missing')}] {m.get('imageFile') or '未导出'}")
            if m.get("imageFile"):
                txt_lines.append(os.path.join(out_abs, m["imageFile"]))
        else:
            txt_lines.append(_render_message_body(m))
        txt_lines.append("")
    Path(args.out, "messages.txt").write_text("\n".join(txt_lines).strip() + "\n", encoding="utf-8")

    timeline_md = render_timeline_md(meta, public_rows, args.context_all, args.context_char_threshold)
    Path(args.out, "timeline.md").write_text(timeline_md, encoding="utf-8")

    auto_lists = collect_auto_links_and_files(public_rows)
    Path(os.path.join(args.out, "extracted_lists.json")).write_text(json.dumps(auto_lists, ensure_ascii=False, indent=2), encoding="utf-8")

    summarize_cmd = f"python3 -m wx_digest summarize --dir \"{os.path.abspath(args.out)}\" --use-chatlog-llm"
    report_md = render_report_without_llm(meta, public_rows, timeline_md, auto_lists, summarize_cmd)
    Path(args.out, "report.md").write_text(report_md, encoding="utf-8")

    summary = {
        "outDir": os.path.abspath(args.out),
        **{k: meta[k] for k in ("talker", "talkerName", "sender", "senderLabel", "start", "end")},
        "stats": meta["stats"],
        "files": {
            "report": os.path.join(os.path.abspath(args.out), "report.md"),
            "timeline": os.path.join(os.path.abspath(args.out), "timeline.md"),
            "messagesJson": os.path.join(os.path.abspath(args.out), "messages.json"),
            "messagesTxt": os.path.join(os.path.abspath(args.out), "messages.txt"),
        },
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))

    if getattr(args, "summarize", False):
        from . import llm

        llm.summarize_digest(
            args.out,
            base_url=getattr(args, "llm_base_url", None),
            api_key=getattr(args, "llm_api_key", None),
            model=getattr(args, "llm_model", None),
            api_format=getattr(args, "llm_api_format", "auto"),
            use_chatlog_llm=getattr(args, "use_chatlog_llm", False),
            chatlog_home=args.chatlog_home,
            batch_messages=getattr(args, "batch_messages", 10),
            batch_images=getattr(args, "batch_images", 8),
            extra_prompt=getattr(args, "prompt", "") or "",
        )
    return summary
