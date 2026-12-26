"""CLI commands for search, rooms, keygen, export-*, decrypt-dat, decrypt-db.

Each command owns its option definitions and receives explicit parameters at
its core function; only the small `_run_*` wrappers at the registration seam
touch the argparse namespace.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil

from . import db_crypto, db_source, image_keys, image_store, messages
from .console import die, info
from .options import GlobalOptions


def _db_dir(g: GlobalOptions) -> str:
    return db_source.resolve_db_dir(
        chatlog_home=g.chatlog_home,
        data_dir=g.data_dir,
        db_dir=g.db_dir,
        db_key=g.db_key,
        db_keys_file=getattr(g, "db_keys_file", None),
        db_cache_dir=g.db_cache_dir,
        on_progress=info,
    )


def _data_dir(g: GlobalOptions) -> str:
    return db_source.resolve_data_dir(chatlog_home=g.chatlog_home, data_dir=g.data_dir)


def _verification_db_dir(g: GlobalOptions) -> str:
    return db_source.resolve_verification_db_dir(
        chatlog_home=g.chatlog_home,
        data_dir=g.data_dir,
        db_dir=g.db_dir,
        db_key=g.db_key,
        db_keys_file=getattr(g, "db_keys_file", None),
        db_cache_dir=g.db_cache_dir,
    )


def _resolve_image_key(
    g: GlobalOptions,
    *,
    force_recompute: bool = False,
    scan_memory: bool = False,
    verification_db_dir: str | None = None,
) -> image_keys.ImageKey:
    if g.aes_key:
        return image_keys.resolve_image_keys(
            "",
            aes_key=g.aes_key,
            xor_key=g.xor_key,
            wxid=g.wxid,
            force_recompute=force_recompute,
            scan_memory=scan_memory,
        )
    data_dir = _data_dir(g)
    if verification_db_dir is None:
        verification_db_dir = _verification_db_dir(g)
    return image_keys.resolve_image_keys(
        data_dir,
        aes_key=None,
        xor_key=g.xor_key,
        wxid=g.wxid,
        force_recompute=force_recompute,
        scan_memory=scan_memory,
        verification_db_dir=verification_db_dir,
    )


def _keygen_record(key: image_keys.ImageKey) -> dict:
    rec = {
        "aes_key": key.aes_text,
        "aes_key_bytes_hex": key.aes.hex(),
        "aes_key_for_chatlog_img_key": key.aes.hex(),
        "xor_key": key.xor,
        "xor_key_hex": f"0x{key.xor:02x}",
    }
    if key.kvcomm_code is not None:
        rec["kvcomm_code"] = key.kvcomm_code
    if key.wxid_used is not None:
        rec["wxid_used"] = key.wxid_used
    if key.verified_md5_files is not None:
        rec["verified_md5_files"] = key.verified_md5_files
    if key.verified_at is not None:
        rec["verified_at"] = key.verified_at
    if key.verified_by is not None:
        rec["verified_by"] = key.verified_by
    if key.origin == "manual":
        rec["from_manual"] = True
    elif key.origin == "cache":
        rec["from_cache"] = True
    return rec


def run_search(g: GlobalOptions, keyword: str, *, limit: int = 20) -> None:
    db_dir = _db_dir(g)
    ql = keyword.lower()
    contacts = messages.load_contact_map(db_dir)
    rooms = messages.list_chatrooms(db_dir)

    c_hits = [
        m
        for m in contacts.values()
        if not m["username"].endswith("@chatroom")
        and (ql in m["username"].lower() or ql in m["nick"].lower() or ql in m["remark"].lower())
    ]
    r_hits = [
        m
        for m in rooms.values()
        if ql in m["username"].lower() or ql in m["display"].lower() or ql in m["nick"].lower() or ql in m["remark"].lower()
    ]

    print(f"=== 匹配联系人 ({len(c_hits)} 条) ===")
    for m in c_hits[:limit]:
        print(f"{m['username']}\t昵称: {m['nick']}\t备注: {m['remark']}")
    print(f"\n=== 匹配群聊 ({len(r_hits)} 条) ===")
    for m in r_hits[:limit]:
        print(f"{m['username']}\t群名: {m['display']}")


def run_rooms(g: GlobalOptions, *, keyword: str | None = None) -> None:
    db_dir = _db_dir(g)
    rooms = messages.list_chatrooms(db_dir)
    kw = (keyword or "").lower()
    rows = [
        m
        for m in rooms.values()
        if not kw or kw in m["username"].lower() or kw in m["display"].lower() or kw in m["nick"].lower()
    ]
    rows.sort(key=lambda m: m["display"])
    for m in rows:
        print(f"{m['username']}\t{m['display']}")


def run_keygen(
    g: GlobalOptions,
    *,
    recompute: bool = False,
    scan_memory: bool = False,
    write_chatlog_config: bool = False,
) -> dict:
    key = _resolve_image_key(g, force_recompute=recompute, scan_memory=scan_memory)
    rec = _keygen_record(key)
    print(json.dumps(rec, ensure_ascii=False, indent=2))
    if write_chatlog_config:
        cfg_path = os.path.join(g.chatlog_home, "chatlog-server.json")
        if not os.path.exists(cfg_path):
            die(f"找不到 chatlog 配置文件 {cfg_path}")
        with open(cfg_path, encoding="utf-8") as f:
            cfg = json.load(f)
        bak = cfg_path + ".bak-toolkit-" + dt.datetime.now().strftime("%Y%m%d%H%M%S")
        shutil.copyfile(cfg_path, bak)
        cfg["img_key"] = rec["aes_key_for_chatlog_img_key"]
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.chmod(cfg_path, 0o600)
        info(f"已将 img_key 写入 {cfg_path}（原文件备份: {bak}）。重启 chatlog 服务后生效。")
    return rec


def run_export_chat(
    g: GlobalOptions,
    *,
    talker_query: str,
    sender_query: str | None = None,
    start: str | None = None,
    end: str | None = None,
    keyword: str | None = None,
    fmt: str = "txt",
    limit: int = 0,
    out: str = "./wechat_export",
    first: bool = False,
) -> dict:
    db_dir = _db_dir(g)
    talker, talker_name = messages.resolve_talker(db_dir, talker_query, first)
    contacts = messages.load_contact_map(db_dir)
    group_nicks = messages.load_group_nicknames(db_dir, talker)

    sender_wxid = None
    sender_label = "全部成员"
    if sender_query:
        sender_wxid, sender_label = messages.resolve_sender_in_chat(
            db_dir,
            talker,
            sender_query,
            contacts=contacts,
            group_nicks=group_nicks,
            take_first=first,
        )

    start_ts = messages.parse_time(start)
    end_ts = messages.parse_time(end, is_end=True)
    raw_rows = messages.query_messages(
        db_dir,
        talker,
        sender=sender_wxid,
        start_ts=start_ts,
        end_ts=end_ts,
        keyword=keyword,
        limit=limit,
        skip_empty=True,
    )
    info(f"匹配消息行数: {len(raw_rows)}，正在生成导出文件...")

    formatted = []
    for r in raw_rows:
        rec = {
            "time": r["time"],
            "date": r["date"],
            "talker": talker,
            "talkerName": talker_name,
            "sender": r["sender"],
            "senderName": messages.group_display_name(contacts, group_nicks, r["sender"]),
            "type": r["type"],
            "subType": r["subType"],
            "server_id": r["serverId"],
            "content": r["content"],
        }
        for k in ("reply", "quote", "url", "file_size", "items"):
            if k in r:
                rec[k] = r[k]
        if group_nicks.get(r["sender"]):
            rec["groupNickname"] = group_nicks[r["sender"]]
        formatted.append(rec)

    os.makedirs(out, exist_ok=True)
    t_safe = re.sub(r'[\\/:*?"<>|]', "_", talker_name)
    s_safe = re.sub(r'[\\/:*?"<>|]', "_", sender_label)
    d1 = formatted[0]["date"].replace("-", "") if formatted else (start or "").replace("-", "")
    d2 = formatted[-1]["date"].replace("-", "") if formatted else (end or "").replace("-", "")
    base = f"{t_safe}_{s_safe}_聊天记录_{d1}-{d2}"

    written = []
    if fmt in ("txt", "both"):
        txt_path = os.path.join(out, base + ".txt")
        lines = []
        cur_day = None
        for rec in formatted:
            if rec["date"] != cur_day:
                lines.append(f"\n==================== {rec['date']} ====================")
                cur_day = rec["date"]
            lines.append(f"{rec['senderName']}({rec['sender']})  {rec['time'][5:]}")
            lines.append(rec["content"])
            lines.append("")
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        written.append(txt_path)
    if fmt in ("json", "both"):
        json_path = os.path.join(out, base + ".json")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(formatted, f, ensure_ascii=False, indent=2)
        written.append(json_path)

    summary = {
        "talker": talker,
        "talkerName": talker_name,
        "sender": sender_wxid,
        "messages": len(formatted),
        "files": written,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def run_export_images(
    g: GlobalOptions,
    *,
    talker_query: str,
    sender_query: str | None = None,
    start: str | None = None,
    end: str | None = None,
    out: str,
    first: bool = False,
    allow_thumbs: bool = True,
    keep_wxgf: bool = False,
    flatten: bool = False,
) -> dict:
    db_dir = _db_dir(g)
    data_dir = _data_dir(g)
    talker, talker_name = messages.resolve_talker(db_dir, talker_query, first)
    contacts = messages.load_contact_map(db_dir)
    group_nicks = messages.load_group_nicknames(db_dir, talker)
    sender_wxid = None
    if sender_query:
        sender_wxid, _ = messages.resolve_sender_in_chat(
            db_dir,
            talker,
            sender_query,
            contacts=contacts,
            group_nicks=group_nicks,
            take_first=first,
        )

    key = _resolve_image_key(g, verification_db_dir=db_dir)
    info(f"使用已验证图片密钥: aes={key.aes_text or key.aes.hex()} (bytes={key.aes!r}), xor={hex(key.xor)}")

    start_ts, end_ts = messages.parse_time(start), messages.parse_time(end, is_end=True)
    msgs = messages.query_messages(
        db_dir,
        talker,
        sender=sender_wxid,
        start_ts=start_ts,
        end_ts=end_ts,
        type_filter=3,
    )
    info(f"该条件下图片消息数: {len(msgs)}")

    items = image_store.export_for_cli(
        db_dir,
        data_dir,
        out,
        msgs,
        key.aes,
        key.xor,
        allow_thumbs=allow_thumbs,
        keep_wxgf=keep_wxgf,
        flatten=flatten,
    )
    manifest = [
        {
            "idx": it.idx,
            "time": it.time,
            "server_id": it.server_id,
            "sender": it.sender,
            "source_dat": it.source_dat,
            "quality": it.quality,
            "status": it.status,
            "file": it.file,
        }
        for it in items
    ]
    mpath = os.path.join(out, "index.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    ok_items = [m for m in manifest if m["status"] == "ok"]
    summary = {
        "talker": talker,
        "talkerName": talker_name,
        "total_image_messages": len(msgs),
        "matched_dat_on_disk": sum(1 for it in items if it.source_dat is not None),
        "exported_images": len(ok_items),
        "original_or_hd": sum(1 for m in ok_items if m["quality"] in ("original", "hd")),
        "thumbnails": sum(1 for m in ok_items if m["quality"] == "thumbnail"),
        "manifest": mpath,
        "out_dir": os.path.abspath(out),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def run_decrypt_dat(
    g: GlobalOptions,
    *,
    inputs: list[str],
    out: str,
    include_thumbs: bool = False,
    keep_wxgf: bool = False,
) -> dict:
    key = _resolve_image_key(g)
    files = []
    for inp in inputs:
        if os.path.isdir(inp):
            for root, _, names in os.walk(inp):
                for n in names:
                    if n.endswith(".dat") and (include_thumbs or not n.endswith("_t.dat")):
                        files.append(os.path.join(root, n))
        elif os.path.isfile(inp):
            files.append(inp)
    info(f"待解密 .dat 文件数: {len(files)}")
    items = image_store.decrypt_dat_files(files, out, key.aes, key.xor, keep_wxgf=keep_wxgf)
    ok = sum(1 for it in items if it.status == "ok")
    summary = {"total": len(files), "ok": ok, "failed": len(files) - ok, "out_dir": os.path.abspath(out)}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def _rel_hint_for_file(src: str) -> str:
    parent = os.path.basename(os.path.dirname(src))
    grand = os.path.basename(os.path.dirname(os.path.dirname(src)))
    if grand == "db_storage":
        return f"{parent}/{os.path.basename(src)}"
    return os.path.basename(src)


def _decrypt_one_strict(src: str, dst: str, ring: db_source.KeyRing, rel_hint: str, wal: str | None = None) -> dict:
    candidates, _strict = ring.candidates_for(rel_hint)
    if not candidates:
        raise db_source.DbKeyMissingError(f"{rel_hint} 在 --db-keys-file / 自动密钥源中没有对应密钥，也未提供默认 --db-key")
    last_err: Exception | None = None
    for key in candidates:
        try:
            return db_crypto.decrypt_db_file(src, dst, key, wal_src=wal)
        except db_crypto.DbCryptoError as e:
            last_err = e
    raise db_source.DbKeyRejectedError(f"{rel_hint} 数据库密钥被拒绝或源数据库损坏: {last_err}") from last_err


def run_decrypt_db(g: GlobalOptions, *, input_path: str, out: str, wal: str | None = None) -> dict:
    ring = db_source.resolve_key_ring(
        chatlog_home=g.chatlog_home,
        db_key=g.db_key,
        db_keys_file=getattr(g, "db_keys_file", None),
    )
    src = os.path.abspath(os.path.expanduser(input_path))
    out_abs = os.path.abspath(os.path.expanduser(out))
    if not os.path.exists(src):
        raise db_crypto.DbCryptoError(f"输入路径不存在: {src}")
    if wal and not os.path.isfile(wal):
        raise db_crypto.DbCryptoError(f"--wal 指定的 WAL 文件不存在: {wal}")

    if os.path.isfile(src):
        dst = os.path.join(out_abs, os.path.basename(src)) if os.path.isdir(out_abs) else out_abs
        r = _decrypt_one_strict(src, dst, ring, _rel_hint_for_file(src), wal=wal)
        summary = {"mode": "file", "files": 1, "detail": r}
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return summary

    if wal:
        raise db_crypto.DbCryptoError("--wal 仅用于单文件解密模式，目录模式会自动查找各库的 -wal")

    out_root = out_abs
    os.makedirs(out_root, mode=0o700, exist_ok=True)
    os.chmod(out_root, 0o700)
    rels = []
    for root, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for f in sorted(files):
            if f.endswith(".db") and not f.startswith("."):
                rels.append(os.path.relpath(os.path.join(root, f), src).replace(os.sep, "/"))
    rels.sort()
    if not rels:
        raise db_crypto.DbCryptoError(f"目录下未找到 .db 数据库文件: {src}")

    total_pages = 0
    plain_count = 0
    out_real = os.path.realpath(out_root)
    for rel in rels:
        dst_path = os.path.join(out_root, rel)
        parent = os.path.dirname(dst_path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        if os.path.realpath(parent) != out_real:
            os.chmod(parent, 0o700)
        info(f"解密数据库 {rel}")
        r = _decrypt_one_strict(os.path.join(src, rel), dst_path, ring, rel)
        total_pages += r["pages"]
        if r["plain_passthrough"]:
            plain_count += 1
    summary = {
        "mode": "directory",
        "out_dir": out_root,
        "files": len(rels),
        "plain_passthrough_files": plain_count,
        "total_pages": total_pages,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def _run_search(g: GlobalOptions, args) -> None:
    run_search(g, args.keyword, limit=args.limit)


def _run_rooms(g: GlobalOptions, args) -> None:
    run_rooms(g, keyword=args.keyword)


def _run_keygen(g: GlobalOptions, args) -> None:
    run_keygen(
        g,
        recompute=args.recompute,
        scan_memory=args.scan_memory,
        write_chatlog_config=args.write_chatlog_config,
    )


def _run_export_chat(g: GlobalOptions, args) -> None:
    run_export_chat(
        g,
        talker_query=args.talker,
        sender_query=args.sender,
        start=args.start,
        end=args.end,
        keyword=args.keyword,
        fmt=args.format,
        limit=args.limit,
        out=args.out,
        first=args.first,
    )


def _run_export_images(g: GlobalOptions, args) -> None:
    run_export_images(
        g,
        talker_query=args.talker,
        sender_query=args.sender,
        start=args.start,
        end=args.end,
        out=args.out,
        first=args.first,
        allow_thumbs=args.allow_thumbs,
        keep_wxgf=args.keep_wxgf,
        flatten=args.flat,
    )


def _run_decrypt_dat(g: GlobalOptions, args) -> None:
    run_decrypt_dat(
        g,
        inputs=args.input,
        out=args.out,
        include_thumbs=args.include_thumbs,
        keep_wxgf=args.keep_wxgf,
    )


def _run_decrypt_db(g: GlobalOptions, args) -> None:
    run_decrypt_db(g, input_path=args.input, out=args.out, wal=args.wal)


def register_cli(subparsers) -> None:
    s = subparsers.add_parser("search", help="按关键词搜索联系人或群聊（显示 wxid / chatroom id）")
    s.add_argument("keyword")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(func=_run_search)

    r = subparsers.add_parser("rooms", help="列出群聊 ID 与群名（支持 --keyword 过滤）")
    r.add_argument("--keyword", default=None)
    r.set_defaults(func=_run_rooms)

    k = subparsers.add_parser("keygen", help="从本地 kvcomm 自动推导并验证图片 AES/XOR 密钥（缓存于 ~/.cache/wx-digest）")
    k.add_argument("--recompute", action="store_true", help="忽略缓存重新计算")
    k.add_argument("--scan-memory", action="store_true", help="kvcomm 失败时启用 lldb 内存扫描兜底（需 SIP 关闭且微信已打开大图）")
    k.add_argument("--write-chatlog-config", action="store_true", help="可选：把验证后的 img_key 写入 chatlog-server.json（自动备份）")
    k.set_defaults(func=_run_keygen)

    c = subparsers.add_parser(
        "export-chat",
        help="导出指定群/人的聊天记录为 TXT/JSON（纯文字/卡片简写，不解密图片）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    c.add_argument("--talker", required=True)
    c.add_argument("--sender", default=None)
    c.add_argument("--start", default=None, help="开始时间（支持 YYYY-MM-DD、today/yesterday/前天/上周、24h/7d、N天前）")
    c.add_argument("--end", default=None, help="结束时间（仅给日期/星期/月默认包含到期末 23:59:59）")
    c.add_argument("--keyword", default=None)
    c.add_argument("--format", choices=["txt", "json", "both"], default="txt")
    c.add_argument("--limit", type=int, default=0)
    c.add_argument("--out", default="./wechat_export")
    c.add_argument("--first", action="store_true")
    c.set_defaults(func=_run_export_chat)

    e = subparsers.add_parser(
        "export-images",
        help="导出指定群/人在时间段内的图片并解密成 JPG",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    e.add_argument("--talker", required=True)
    e.add_argument("--sender", default=None)
    e.add_argument("--start", default=None)
    e.add_argument("--end", default=None)
    e.add_argument("--out", required=True)
    e.add_argument("--first", action="store_true")
    e.add_argument("--allow-thumbs", action="store_true", default=True)
    e.add_argument("--no-thumbs", action="store_false", dest="allow_thumbs")
    e.add_argument("--keep-wxgf", action="store_true")
    e.add_argument("--flat", action="store_true")
    e.set_defaults(func=_run_export_images)

    d = subparsers.add_parser(
        "decrypt-dat",
        help="批量解密指定的 .dat 文件或目录为 JPG/PNG（支持 V4Format1/2 与 legacy XOR）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    d.add_argument("input", nargs="+")
    d.add_argument("--out", required=True)
    d.add_argument("--include-thumbs", action="store_true")
    d.add_argument("--keep-wxgf", action="store_true")
    d.set_defaults(func=_run_decrypt_dat)

    db = subparsers.add_parser(
        "decrypt-db",
        help="把加密的 SQLCipher 4 数据库（含已提交 WAL）解密为明文 SQLite 文件",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    db.add_argument("input", help="单个 .db 文件路径，或包含 .db 的目录（如微信原始 db_storage）")
    db.add_argument("--out", required=True, help="输出文件路径（单文件模式）或输出目录（目录模式）")
    db.add_argument("--wal", default=None, help="可选：显式指定 -wal 路径（默认自动读取 <input>-wal，仅单文件模式）")
    db.set_defaults(func=_run_decrypt_db)
