"""One-shot chat + image digest pipeline built on focused local modules.

Produces a deterministic, self-contained timeline (Markdown / JSON / TXT) with
decrypted images, quote/card/merged-forward expansion, nearby group context for
short replies, and batch-timestamp anomaly flags. Optional LLM vision summary is
delegated to wx_digest.llm.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

from . import bundle, db_source, image_keys, image_store, llm, messages
from .console import die, info
from .options import GlobalOptions


@dataclass(frozen=True)
class DigestOptions:
    talker: str
    out: str
    sender: str | None = None
    start: str = "yesterday"
    end: str = "today"
    keyword: str | None = None
    context_count: int = 4
    context_span: int = 3600
    context_char_threshold: int = 30
    context_all: bool = False
    cluster_threshold: int = 8
    allow_thumbs: bool = True
    keep_wxgf: bool = False
    first: bool = False
    summarize: bool = False
    use_chatlog_llm: bool = False
    llm_base_url: str | None = None
    llm_api_key: str | None = None
    llm_model: str | None = None
    llm_api_format: str = "auto"
    batch_messages: int = 10
    batch_images: int = 8
    max_image_height: int = 6000
    max_image_mb: float = 3.5
    timeout: int = 240
    prompt: str = ""


def _options_from_namespace(args) -> DigestOptions:
    return DigestOptions(
        talker=args.talker,
        out=args.out,
        sender=args.sender,
        start=args.start,
        end=args.end,
        keyword=args.keyword,
        context_count=args.context_count,
        context_span=args.context_span,
        context_char_threshold=args.context_char_threshold,
        context_all=args.context_all,
        cluster_threshold=args.cluster_threshold,
        allow_thumbs=args.allow_thumbs,
        keep_wxgf=args.keep_wxgf,
        first=args.first,
        summarize=args.summarize,
        use_chatlog_llm=args.use_chatlog_llm,
        llm_base_url=args.llm_base_url,
        llm_api_key=args.llm_api_key,
        llm_model=args.llm_model,
        llm_api_format=args.llm_api_format,
        batch_messages=args.batch_messages,
        batch_images=args.batch_images,
        max_image_height=args.max_image_height,
        max_image_mb=args.max_image_mb,
        timeout=args.timeout,
        prompt=args.prompt,
    )


def register_cli(subparsers) -> None:
    p = subparsers.add_parser(
        "digest",
        help="一键生成指定群/人的图文汇总底稿（时间线+解密图片+上下文+卡片/合并转发展开）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--talker", required=True, help="群名/联系人昵称/备注/wxid/chatroom id（模糊匹配多个时会列出候选）")
    p.add_argument("--sender", default=None, help="只看某人的发言（昵称/备注/wxid）；不传则导出该群全体成员")
    p.add_argument("--start", default="yesterday", help="开始时间：YYYY-MM-DD、'YYYY-MM-DD HH:MM'、today/yesterday（可带 HH:MM）。默认昨天")
    p.add_argument("--end", default="today", help="结束时间（仅给日期默认包含到当天 23:59:59）。默认今天")
    p.add_argument("--keyword", default=None, help="只保留正文包含该关键词的目标发言（上下文仍按原群顺序匹配）")
    p.add_argument("--context-count", type=int, default=4, help="每条目标发言最多附带前后各几条其他群友发言（写入 JSON 及短消息 Markdown）")
    p.add_argument("--context-span", type=int, default=3600, help="查找周边上下文的最大时间窗口（秒）")
    p.add_argument("--context-char-threshold", type=int, default=30, help="正文长度不超过该字符数时在 Markdown 中自动展开上下文")
    p.add_argument("--context-all", action="store_true", help="在 Markdown 中对所有消息都展开上下文折叠块")
    p.add_argument("--cluster-threshold", type=int, default=8, help="同一秒消息数达到该值时标记为疑似批量转发/同步时间簇")
    p.add_argument("--no-thumbs", action="store_false", dest="allow_thumbs", default=True, help="禁用缩略图回退（只要原图/高清图，缺失标为 missing）")
    p.add_argument("--keep-wxgf", action="store_true", help="保留 wxgf 中间文件")
    p.add_argument("--out", required=True, help="输出目录（建议放在仓库的 output/ 下，已被 .gitignore 忽略）")
    p.add_argument("--first", action="store_true", help="名称模糊匹配多个候选时直接取第一个")
    p.add_argument("--summarize", action="store_true", help="导出后立即调用多模态大模型生成 summary.md 并合成完整 report.md")
    llm.add_llm_options(p)
    p.set_defaults(func=_run_cli)


def _run_cli(global_options: GlobalOptions, args) -> None:
    cmd_digest(global_options, _options_from_namespace(args))


def _looks_like_id(s: str) -> bool:
    return bool(re.match(r"^[A-Za-z0-9_@.\-]{4,64}$", s))


def resolve_targets(db_dir: str, *, talker_query: str, sender_query: str | None, first: bool) -> dict:
    contacts = messages.load_contact_map(db_dir)
    rooms = messages.list_chatrooms(db_dir)
    merged = {**contacts, **rooms}

    talker = talker_query
    if talker not in merged and not talker.endswith("@chatroom"):
        talker = messages.resolve_entity(talker_query, merged, "聊天对象", first)
    talker_name = (contacts.get(talker) or rooms.get(talker, {})).get("display", talker)

    sender_wxid = None
    sender_label = "全部成员"
    if sender_query:
        sender_wxid = sender_query
        sender_label = sender_query
        if sender_wxid not in contacts:
            try:
                sender_wxid = messages.resolve_entity(sender_query, contacts, "联系人", first)
            except messages.TargetNotFoundError:
                if _looks_like_id(sender_query):
                    sender_wxid = sender_query
                else:
                    raise
        c = contacts.get(sender_wxid, {})
        sender_label = c.get("display") or sender_query

    return {
        "talker": talker,
        "talkerName": talker_name,
        "sender": sender_wxid,
        "senderLabel": sender_label,
    }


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


def cmd_digest(global_options: GlobalOptions, opts: DigestOptions) -> dict:
    db_dir = db_source.resolve_db_dir(
        chatlog_home=global_options.chatlog_home,
        data_dir=global_options.data_dir,
        db_dir=global_options.db_dir,
        db_key=global_options.db_key,
        db_cache_dir=global_options.db_cache_dir,
        on_progress=info,
    )
    data_dir = db_source.resolve_data_dir(
        chatlog_home=global_options.chatlog_home,
        data_dir=global_options.data_dir,
    )
    if not os.path.isdir(db_dir):
        die(f"数据库目录不存在: {db_dir}（请用 --db-key 指定数据库密钥后自动解密，或用 --db-dir 指定已有镜像目录）")

    start_ts = messages.parse_time(opts.start)
    end_ts = messages.parse_time(opts.end, is_end=True)
    if start_ts is None or end_ts is None or start_ts > end_ts:
        die(f"时间范围无效: start={opts.start}, end={opts.end}")

    targets = resolve_targets(
        db_dir,
        talker_query=opts.talker,
        sender_query=opts.sender,
        first=opts.first,
    )
    talker = targets["talker"]
    context_span = max(0, int(opts.context_span))
    context_count = max(0, int(opts.context_count))

    wide_rows = messages.query_messages(
        db_dir,
        talker,
        start_ts=start_ts - context_span,
        end_ts=end_ts + context_span,
    )
    contacts = messages.load_contact_map(db_dir)

    target_rows = []
    target_indices = []
    for idx, r in enumerate(wide_rows):
        if r["ts"] < start_ts or r["ts"] > end_ts:
            continue
        if targets["sender"] and r["sender"] != targets["sender"]:
            continue
        if opts.keyword and opts.keyword.lower() not in r["content"].lower():
            continue
        target_rows.append(r)
        target_indices.append(idx)

    image_rows = [r for r in target_rows if r["type"] == 3]
    if image_rows:
        if not data_dir or not os.path.isdir(data_dir):
            die(f"微信原始数据目录不存在: {data_dir}（图片解密需要，请用 --data-dir 指定；纯文字请去掉图片或修正路径）")
        key = image_keys.resolve_image_keys(
            data_dir,
            aes_key=global_options.aes_key,
            xor_key=global_options.xor_key,
            wxid=global_options.wxid,
            force_recompute=False,
            verification_db_dir=db_dir,
        )
        items = image_store.export_for_digest(
            db_dir,
            data_dir,
            opts.out,
            image_rows,
            key.aes,
            key.xor,
            allow_thumbs=opts.allow_thumbs,
            keep_wxgf=opts.keep_wxgf,
        )
        by_key = {tuple(it.msg_key): it for it in items if it.msg_key is not None}
        for row in image_rows:
            it = by_key.get(tuple(row["_key"]))
            if it:
                row["imageFile"] = it.rel_file
                row["imageQuality"] = it.quality
                row["imageStatus"] = it.status

    public_rows = []
    for r, wide_idx in zip(target_rows, target_indices):
        pub = bundle.public_row(r, contacts)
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
            "timestampClusters": find_timestamp_clusters(public_rows, opts.cluster_threshold),
        },
    }

    summarize_cmd = f"python3 -m wx_digest summarize --dir \"{os.path.abspath(opts.out)}\" --use-chatlog-llm"
    files = bundle.DigestBundle(opts.out).write(
        meta=meta,
        public_rows=public_rows,
        context_all=opts.context_all,
        context_char_threshold=opts.context_char_threshold,
        summarize_cmd=summarize_cmd,
    )

    summary = {
        "outDir": os.path.abspath(opts.out),
        **{k: meta[k] for k in ("talker", "talkerName", "sender", "senderLabel", "start", "end")},
        "stats": meta["stats"],
        "files": files,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))

    if opts.summarize:
        llm.summarize_digest(
            opts.out,
            base_url=opts.llm_base_url,
            api_key=opts.llm_api_key,
            model=opts.llm_model,
            api_format=opts.llm_api_format,
            use_chatlog_llm=opts.use_chatlog_llm,
            chatlog_home=global_options.chatlog_home,
            batch_messages=opts.batch_messages,
            batch_images=opts.batch_images,
            max_height=opts.max_image_height,
            max_bytes=int(opts.max_image_mb * 1024 * 1024),
            extra_prompt=opts.prompt or "",
            timeout=opts.timeout,
        )
    return summary
