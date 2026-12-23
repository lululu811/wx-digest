"""Local message store, contact/chatroom lookup, target resolution, and parsing.

Owns the SQLite shard layout, `Name2Id` mapping, zstd decode, message-content
formatting, identity matching, and stable chronological merge. Callers only
choose the selection (talker, sender, range, type, keyword, limit) and receive
consistent ordered message records.
"""

from __future__ import annotations

import datetime as dt
import glob
import hashlib
import html
import os
import re
import shutil
import sqlite3
import subprocess

from . import db_source

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


class TargetResolutionError(Exception):
    def __init__(self, kind: str, query: str, message: str):
        super().__init__(message)
        self.kind = kind
        self.query = query


class TargetNotFoundError(TargetResolutionError):
    def __init__(self, kind: str, query: str):
        super().__init__(kind, query, f"找不到{kind}: '{query}'（可先用 search 子命令查询准确名称或 ID）")


class TargetAmbiguousError(TargetResolutionError):
    def __init__(self, kind: str, query: str, matches: list[tuple[str, dict]]):
        super().__init__(
            kind,
            query,
            f"'{query}' 匹配到 {len(matches)} 个{kind}，请用精确名称或 ID 指定（或加 --first 取第一个）",
        )
        self.matches = matches


def parse_time(s: str | None, is_end: bool = False) -> int | None:
    if not s:
        return None
    s = s.strip()
    m_kw = re.match(r"^(today|yesterday|今天|昨天)(?:\s+(\d{1,2}:\d{2}(?::\d{2})?))?$", s, re.I)
    if m_kw:
        base_day = dt.date.today()
        kw = m_kw.group(1).lower()
        if kw in ("yesterday", "昨天"):
            base_day -= dt.timedelta(days=1)
        clock = m_kw.group(2)
        if clock:
            parts = [int(x) for x in clock.split(":")]
            while len(parts) < 3:
                parts.append(0)
            d = dt.datetime.combine(base_day, dt.time(parts[0], parts[1], parts[2]))
        else:
            d = dt.datetime.combine(base_day, dt.time(23, 59, 59) if is_end else dt.time(0, 0, 0))
        return int(d.timestamp())
    if s.isdigit() and len(s) >= 10:
        return int(s[:10])
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            d = dt.datetime.strptime(s, fmt)
            if fmt == "%Y-%m-%d" and is_end:
                d = d.replace(hour=23, minute=59, second=59)
            return int(d.timestamp())
        except ValueError:
            continue
    raise ValueError(f"无法解析时间格式: {s}（支持 YYYY-MM-DD、'YYYY-MM-DD HH:MM'、today/yesterday [HH:MM]）")


def load_contact_map(db_dir: str) -> dict:
    con = db_source.open_ro(os.path.join(db_dir, "contact", "contact.db"))
    try:
        rows = con.execute("SELECT username, nick_name, remark FROM contact").fetchall()
        return {u: {"username": u, "nick": n or "", "remark": r or "", "display": (r or n or u)} for u, n, r in rows}
    finally:
        con.close()


def list_chatrooms(db_dir: str) -> dict:
    contacts = load_contact_map(db_dir)
    usernames = set(u for u in contacts if u.endswith("@chatroom"))
    chatroom_db = os.path.join(db_dir, "contact", "contact.db")
    con = db_source.open_ro(chatroom_db)
    try:
        for (u,) in con.execute("SELECT username FROM chat_room"):
            if u:
                usernames.add(u)
    except sqlite3.Error:
        pass
    finally:
        con.close()
    sess_db = os.path.join(db_dir, "session", "session.db")
    if os.path.exists(sess_db):
        con = db_source.open_ro(sess_db)
        try:
            for (u,) in con.execute("SELECT username FROM SessionTable WHERE username LIKE '%@chatroom'"):
                usernames.add(u)
        except sqlite3.Error:
            pass
        finally:
            con.close()
    out = {}
    for u in usernames:
        c = contacts.get(u, {})
        disp = c.get("display") or u
        out[u] = {"username": u, "nick": c.get("nick", ""), "remark": c.get("remark", ""), "display": disp}
    return out


def resolve_entity(query: str, items: dict, kind: str, take_first: bool = False) -> str:
    if query in items:
        return query
    exact, fuzzy = [], []
    ql = query.lower()
    for uid, m in items.items():
        nick = (m.get("nick") or "").lower()
        rem = (m.get("remark") or "").lower()
        disp = (m.get("display") or "").lower()
        if ql in (nick, rem, disp):
            exact.append(uid)
        elif ql in nick or ql in rem or ql in disp or ql in uid.lower():
            fuzzy.append(uid)
    chosen = exact or fuzzy
    if not chosen:
        raise TargetNotFoundError(kind, query)
    if len(chosen) > 1 and not take_first:
        raise TargetAmbiguousError(kind, query, [(uid, items[uid]) for uid in chosen])
    return chosen[0]


def clean_wxid(wxid: str) -> str:
    w = wxid.strip()
    if not w:
        return w
    if w.lower().startswith("wxid_"):
        m = re.match(r"^(wxid_[^_]+)", w, re.I)
        return m.group(1) if m else w
    m = re.match(r"^(.+)_([a-zA-Z0-9]{4})$", w)
    return m.group(1) if m else w


def message_table_name(talker: str) -> str:
    return "Msg_" + hashlib.md5(talker.encode("utf-8")).hexdigest()


def iter_message_dbs(db_dir: str):
    msg_dir = os.path.join(db_dir, "message")
    files = []
    for p in glob.glob(os.path.join(msg_dir, "message_*.db")):
        if re.match(r"^message_\d+\.db$", os.path.basename(p)):
            files.append(p)
    return sorted(files)


def zstd_decompress(b: bytes) -> bytes:
    if not b or b[:4] != ZSTD_MAGIC:
        return b
    try:
        from compression import zstd  # type: ignore  # Python 3.14+

        return zstd.decompress(b)
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore

        return zstandard.ZstdDecompressor().decompress(b)
    except ImportError:
        pass
    zstd_bin = shutil.which("zstd") or ("/opt/homebrew/bin/zstd" if os.path.exists("/opt/homebrew/bin/zstd") else None)
    if zstd_bin:
        r = subprocess.run([zstd_bin, "-d", "-c"], input=b, capture_output=True, timeout=60)
        if r.returncode == 0:
            return r.stdout
    raise RuntimeError("无法解压 zstd 内容，请安装 zstandard 或系统 zstd CLI（brew install zstd）")


def read_msg_content(mc, cc) -> str:
    raw = None
    if mc:
        raw = mc if isinstance(mc, bytes) else str(mc).encode("utf-8", errors="ignore")
    elif cc:
        raw = cc if isinstance(cc, bytes) else bytes(cc)
    if raw is None:
        return ""
    if raw[:4] == ZSTD_MAGIC:
        try:
            raw = zstd_decompress(raw)
        except Exception:
            pass
    elif cc and not mc:
        try:
            raw = zstd_decompress(raw)
        except Exception:
            pass
    try:
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return str(raw)


def _xml_tag(s: str, tag: str) -> str:
    m = re.search(rf"<{tag}>(.*?)</{tag}>", s, re.S)
    return html.unescape(m.group(1).strip()) if m else ""


def _strip_inner_xml(s: str) -> str:
    s = s.strip()
    if s.startswith("<msg") or s.startswith("<?xml") or s.startswith("<"):
        t = _xml_tag(s, "title") or _xml_tag(s, "des")
        return t if t else "[图片/卡片消息]"
    return s


def format_message(lt: int, sender_user: str, text: str, self_wxid: str | None = None):
    t = lt % 4294967296
    st = lt >> 32
    content = text or ""
    extra = {}
    if t == 1:
        prefix = sender_user + ":"
        if prefix in content[:60] and content.startswith(prefix):
            content = content[len(prefix):].lstrip("\n")
        else:
            content = re.sub(r"^[^\s:]{5,40}:\n", "", content, count=1) if ":\n" in content[:45] else content
        return content, extra
    if t == 3:
        return "[图片]", extra
    if t == 34:
        return "[语音]", extra
    if t == 43:
        return "[视频]", extra
    if t == 47:
        return "[表情]", extra
    if t == 48:
        return "[位置]", extra
    if t == 49:
        if st == 57 or "<refermsg>" in content:
            ref = re.search(r"<refermsg>(.*?)</refermsg>", content, re.S)
            qtxt, qwho = "", ""
            if ref:
                qtxt = html.unescape(_xml_tag(ref.group(1), "content"))
                qwho = _xml_tag(ref.group(1), "displayname")
                qtxt = _strip_inner_xml(qtxt)
            my_reply = _xml_tag(content, "title") or _xml_tag(content, "des") or content[:200]
            extra = {"reply": my_reply, "quote": {"sender": qwho, "content": qtxt}}
            return f"[引用] {qwho}: {qtxt} => {my_reply}" if qtxt else f"[回复] {my_reply}", extra
        title = _xml_tag(content, "title")
        des = _xml_tag(content, "des")
        label = {5: "链接/文章", 4: "视频号/链接", 6: "文件", 19: "聊天记录合并", 33: "小程序"}.get(st, "卡片")
        label_txt = title or des or ""
        url = _xml_tag(content, "url")
        if st not in (19, 33) and url and "waerrpage" not in url and "mmsupport-bin/readtemplate" not in url:
            extra["url"] = url
        if st == 6:
            fsize = _xml_tag(content, "totallen")
            if fsize and fsize.isdigit():
                extra["file_size"] = int(fsize)
        if st == 19:
            rec_m = re.search(r"<recorditem[^>]*>(.*?)</recorditem>", content, re.S)
            rec_xml = rec_m.group(1) if rec_m else content
            items = []
            for dm in re.finditer(r"<dataitem\b([^>]*)>(.*?)</dataitem>", rec_xml, re.S | re.I):
                attrs_s, blk = dm.group(1), dm.group(2)
                am = re.search(r"\bdatatype=[\"']([^\"']+)[\"']", attrs_s, re.I)
                dtype = (am.group(1) if am else "") or _xml_tag(blk, "datatype") or _xml_tag(blk, "dataType")
                dtitle = _xml_tag(blk, "datatitle") or _xml_tag(blk, "dataTitle") or _xml_tag(blk, "datadesc")
                sname = _xml_tag(blk, "sourcename")
                tmap = {"1": "文本", "2": "图片", "3": "语音", "4": "视频", "5": "链接", "6": "位置", "8": "文件", "14": "名片", "19": "嵌套聊天记录"}
                tlabel = tmap.get(dtype, f"类型{dtype}" if dtype else "项目")
                txt = f"[{tlabel}] {dtitle}".rstrip() if dtitle else f"[{tlabel}]"
                if sname and sname not in txt:
                    txt += f"（来自 {sname}）"
                items.append(txt)
            extra["items"] = items
            if items:
                label_txt = f"{label_txt}（{len(items)} 项）".strip()
        return f"[{label}] {label_txt}".rstrip(), extra
    if t in (10000, 10002):
        return "", {}
    clean = re.sub(r"<[^>]+>", "", content).strip()
    return f"[类型{t}/{st}] {clean[:200]}".rstrip(), extra


def query_messages(
    db_dir: str,
    talker: str,
    *,
    sender: str | None = None,
    start_ts: int | None = None,
    end_ts: int | None = None,
    type_filter: int | None = None,
    keyword: str | None = None,
    limit: int = 0,
    skip_empty: bool = False,
) -> list[dict]:
    """Return formatted message records across all shards, sorted by time then local_id."""
    tname = message_table_name(talker)
    kw = keyword.lower() if keyword else None
    rows_out: list[dict] = []
    for db in iter_message_dbs(db_dir):
        con = db_source.open_ro(db)
        try:
            if not con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tname,)).fetchone():
                continue
            id_map = {r[0]: r[1] for r in con.execute("SELECT rowid, user_name FROM Name2Id")}
            name_to_id = {v: k for k, v in id_map.items()}
            clauses = []
            params: list = []
            if start_ts is not None:
                clauses.append("create_time >= ?")
                params.append(start_ts)
            if end_ts is not None:
                clauses.append("create_time <= ?")
                params.append(end_ts)
            if sender:
                sid = name_to_id.get(sender)
                if sid is None:
                    continue
                clauses.append("real_sender_id = ?")
                params.append(sid)
            if type_filter is not None:
                clauses.append("(local_type % 4294967296) = ?")
                params.append(type_filter)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            sql = (
                "SELECT local_id, server_id, local_type, real_sender_id, create_time, message_content, compress_content "
                f"FROM {tname} {where} ORDER BY create_time ASC, local_id ASC"
            )
            shard_name = os.path.basename(db)
            for r in con.execute(sql, params):
                lt = r[2] % 4294967296
                if lt in (10000, 10002):
                    continue
                if type_filter is not None and lt != type_filter:
                    continue
                u = id_map.get(r[3], str(r[3]))
                txt = read_msg_content(r[5], r[6])
                content, extra = format_message(r[2], u, txt)
                if skip_empty and not content:
                    continue
                if kw is not None and kw not in content.lower():
                    continue
                ts = dt.datetime.fromtimestamp(r[4])
                rec = {
                    "_key": (shard_name, r[0]),
                    "localId": r[0],
                    "serverId": r[1],
                    "ts": r[4],
                    "time": ts.strftime("%Y-%m-%d %H:%M:%S"),
                    "date": ts.strftime("%Y-%m-%d"),
                    "talker": talker,
                    "sender": u,
                    "type": lt,
                    "subType": r[2] >> 32,
                    "content": content,
                }
                rec.update(extra)
                rows_out.append(rec)
        finally:
            con.close()
    rows_out.sort(key=lambda x: (x["ts"], x["localId"]))
    if limit and limit > 0:
        rows_out = rows_out[:limit]
    return rows_out
