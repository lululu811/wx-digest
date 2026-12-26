"""Local message store, contact/chatroom lookup, target resolution, and parsing.

Owns the SQLite shard layout, `Name2Id` mapping, zstd decode, message-content
formatting, group-nickname extraction (`chat_room.ext_buffer`), identity matching,
time parsing, and stable chronological merge. Callers only choose the selection
(talker, sender, range, type, keyword, limit) and receive consistent ordered
message records.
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
import xml.etree.ElementTree as ET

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


def _day_ts(day: dt.date, is_end: bool) -> int:
    clock = dt.time(23, 59, 59) if is_end else dt.time(0, 0, 0)
    return int(dt.datetime.combine(day, clock).timestamp())


def _shift_months_first_day(base_day: dt.date, months_delta: int) -> dt.date:
    idx = base_day.year * 12 + (base_day.month - 1) + months_delta
    y, m = divmod(idx, 12)
    return dt.date(y, m + 1, 1)


def _shift_months_same_day(day: dt.date, months_delta: int) -> dt.date:
    first = _shift_months_first_day(day, months_delta)
    next_first = _shift_months_first_day(day, months_delta + 1)
    last_dom = (next_first - dt.timedelta(days=1)).day
    return dt.date(first.year, first.month, min(day.day, last_dom))


def parse_time(s: str | None, is_end: bool = False, now: dt.datetime | None = None) -> int | None:
    """解析绝对时间、ISO-8601、Unix 秒、相对时长（30m/24h/7d/2w/1mo）与自然语言（前天/上周/3天前等）。"""
    if not s:
        return None
    raw = s.strip()
    if not raw:
        return None
    now_dt = now or dt.datetime.now()
    today = now_dt.date()

    # Unix 秒时间戳
    if raw.isdigit() and len(raw) >= 10:
        return int(raw[:10])

    # ISO-8601（含 T 分隔或时区偏移）
    if "T" in raw:
        try:
            return int(dt.datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp())
        except ValueError:
            pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M"):
        try:
            return int(dt.datetime.strptime(raw, fmt).timestamp())
        except ValueError:
            continue
    for fmt in ("%Y-%m-%d", "%Y/%m/%d"):
        try:
            return _day_ts(dt.datetime.strptime(raw, fmt).date(), is_end)
        except ValueError:
            continue

    low = raw.lower()
    if low in ("now", "现在"):
        return int(now_dt.timestamp())

    # 去掉“昨天下午/晚上”一类时段尾巴（仅用于关键字匹配）
    cleaned_zh = raw
    for suffix in ("早上", "上午", "中午", "下午", "晚上", "傍晚"):
        if cleaned_zh.endswith(suffix):
            cleaned_zh = cleaned_zh[: -len(suffix)].strip()
            break
    low_zh = cleaned_zh.lower()

    # 带可选时刻的“今天/昨天/前天”
    m_kw = re.match(r"^(today|yesterday|今天|昨日|昨天|前天)(?:\s+(\d{1,2}:\d{2}(?::\d{2})?))?$", cleaned_zh, re.I)
    if m_kw:
        kw = m_kw.group(1).lower()
        offset = 1 if kw in ("yesterday", "昨天", "昨日") else (2 if kw == "前天" else 0)
        target_day = today - dt.timedelta(days=offset)
        clock = m_kw.group(2)
        if clock:
            parts = [int(x) for x in clock.split(":")]
            while len(parts) < 3:
                parts.append(0)
            d = dt.datetime.combine(target_day, dt.time(parts[0], parts[1], parts[2]))
            return int(d.timestamp())
        return _day_ts(target_day, is_end)

    if low_zh in ("大前天",):
        return _day_ts(today - dt.timedelta(days=3), is_end)

    monday_this_week = today - dt.timedelta(days=today.weekday())
    if low_zh in ("本周", "这周", "this week", "this_week"):
        if is_end:
            return int(
                dt.datetime.combine(monday_this_week + dt.timedelta(days=6), dt.time(23, 59, 59)).timestamp()
            )
        return _day_ts(monday_this_week, False)
    if low_zh in ("上周", "last week", "last_week", "last-week"):
        last_monday = monday_this_week - dt.timedelta(days=7)
        if is_end:
            return int(dt.datetime.combine(monday_this_week - dt.timedelta(days=1), dt.time(23, 59, 59)).timestamp())
        return _day_ts(last_monday, False)

    first_this_month = _shift_months_first_day(today, 0)
    if low_zh in ("本月", "这月", "this month", "this_month"):
        if is_end:
            next_month = _shift_months_first_day(today, 1)
            end_dt = dt.datetime.combine(next_month, dt.time(0, 0, 0)) - dt.timedelta(seconds=1)
            return int(end_dt.timestamp())
        return _day_ts(first_this_month, False)
    if low_zh in ("上个月", "last month", "last_month", "last-month"):
        prev_first = _shift_months_first_day(today, -1)
        if is_end:
            end_dt = dt.datetime.combine(first_this_month, dt.time(0, 0, 0)) - dt.timedelta(seconds=1)
            return int(end_dt.timestamp())
        return _day_ts(prev_first, False)

    if low_zh == "近一周":
        return int((now_dt - dt.timedelta(days=7)).timestamp())
    if low_zh in ("近一月", "近一个月"):
        return int((now_dt - dt.timedelta(days=30)).timestamp())

    # 中文 N 天/小时/分钟/周/月前
    for pattern, unit in (
        (r"^(\d+)\s*(?:天|日)前$", "day"),
        (r"^(\d+)\s*小时前$", "hour"),
        (r"^(\d+)\s*分钟前$", "minute"),
        (r"^(\d+)\s*周前$", "week"),
        (r"^(\d+)\s*个?月前$", "month"),
    ):
        m = re.match(pattern, cleaned_zh)
        if m:
            n = int(m.group(1))
            if unit == "day":
                return _day_ts(today - dt.timedelta(days=n), is_end)
            if unit == "hour":
                return int((now_dt - dt.timedelta(hours=n)).timestamp())
            if unit == "minute":
                return int((now_dt - dt.timedelta(minutes=n)).timestamp())
            if unit == "week":
                return int((now_dt - dt.timedelta(weeks=n)).timestamp())
            return _day_ts(_shift_months_same_day(today, -n), is_end)

    # 紧凑时长：30s / 30m / 24h / 7d / 2w / 1mo
    m_dur = re.match(r"^(\d+)(mo|s|m|h|d|w)$", low)
    if m_dur:
        n = int(m_dur.group(1))
        unit = m_dur.group(2)
        delta = {
            "s": dt.timedelta(seconds=n),
            "m": dt.timedelta(minutes=n),
            "h": dt.timedelta(hours=n),
            "d": dt.timedelta(days=n),
            "w": dt.timedelta(weeks=n),
            "mo": dt.timedelta(days=n * 30),
        }[unit]
        return int((now_dt - delta).timestamp())

    raise ValueError(
        f"无法解析时间格式: {s}（支持 YYYY-MM-DD、'YYYY-MM-DD HH:MM'、ISO-8601、"
        "today/yesterday/今天/昨天/前天/上周/上个月、30m/24h/7d/1mo、3天前/2小时前）"
    )





def _table_columns(con: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {r[1] for r in con.execute(f'PRAGMA table_info("{table}")')}
    except sqlite3.Error:
        return set()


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

    session_titles: dict[str, str] = {}
    sess_db = os.path.join(db_dir, "session", "session.db")
    if os.path.exists(sess_db):
        con = db_source.open_ro(sess_db)
        try:
            for (u,) in con.execute("SELECT username FROM SessionTable WHERE username LIKE '%@chatroom'"):
                usernames.add(u)
        except sqlite3.Error:
            pass
        try:
            for u, title in con.execute(
                "SELECT username, session_title FROM SessionNoContactInfoTable "
                "WHERE username LIKE '%@chatroom' AND session_title IS NOT NULL AND session_title != ''"
            ):
                if u and u.endswith("@chatroom"):
                    session_titles[u] = title
                    usernames.add(u)
        except sqlite3.Error:
            pass
        finally:
            con.close()

    out = {}
    for u in usernames:
        c = contacts.get(u, {})
        disp = c.get("display") or u
        if (not disp or disp == u) and session_titles.get(u):
            disp = session_titles[u]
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


def resolve_talker(db_dir: str, talker_query: str, take_first: bool = False) -> tuple[str, str]:
    contacts = load_contact_map(db_dir)
    rooms = list_chatrooms(db_dir)
    merged = {**contacts, **rooms}
    if talker_query in merged or talker_query.endswith("@chatroom"):
        talker = talker_query
    else:
        talker = resolve_entity(talker_query, merged, "聊天对象", take_first)
    name = (rooms.get(talker) or contacts.get(talker, {})).get("display", talker)
    return talker, name


# ---- 群昵称（chat_room.ext_buffer / room_data protobuf）与成员身份 ----


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int] | None:
    val = 0
    shift = 0
    p = pos
    while p < len(buf) and shift <= 63:
        b = buf[p]
        p += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, p
        shift += 7
    return None


def _proto_len_fields(buf: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    n = len(buf)
    while pos < n:
        tag_res = _decode_varint(buf, pos)
        if tag_res is None:
            break
        tag, pos = tag_res
        field_no, wt = tag >> 3, tag & 7
        if wt == 0:
            r = _decode_varint(buf, pos)
            if r is None:
                break
            _, pos = r
        elif wt == 1:
            pos += 8
        elif wt == 2:
            r = _decode_varint(buf, pos)
            if r is None:
                break
            size, pos = r
            if size < 0 or pos + size > n:
                break
            out.append((field_no, buf[pos : pos + size]))
            pos += size
        elif wt == 5:
            pos += 4
        else:
            break
        if pos > n:
            break
    return out


def _proto_string_fields(buf: bytes) -> list[tuple[int, str]]:
    out = []
    for fno, payload in _proto_len_fields(buf):
        if not (1 <= len(payload) <= 256):
            continue
        try:
            text = payload.decode("utf-8").strip()
        except UnicodeDecodeError:
            continue
        if not text or any(ch < " " or ord(ch) == 0x7F for ch in text):
            continue
        out.append((fno, text))
    return out


def _is_strong_username_hint(value: str) -> bool:
    return value.startswith("wxid_") or value.endswith("@chatroom") or value.startswith("gh_") or "@" in value


def _looks_like_username(value: str) -> bool:
    v = value.strip()
    if not v:
        return False
    if _is_strong_username_hint(v):
        return True
    if not (6 <= len(v) <= 32) or any(ch.isspace() for ch in v):
        return False
    first, rest = v[0], v[1:]
    if not first.isascii() or not first.isalpha():
        return False
    return all(ch.isascii() and (ch.isalnum() or ch in "_-") for ch in rest)


def parse_group_nickname_map(ext_buffer: bytes, member_usernames: set[str] | None = None) -> dict[str, str]:
    """从 chat_room.ext_buffer / room_data 二进制解析 `成员 wxid -> 群名片`。"""
    out: dict[str, str] = {}
    if not ext_buffer:
        return out
    for _, chunk in _proto_len_fields(ext_buffer):
        strings = _proto_string_fields(chunk)
        if not strings:
            continue
        username = None
        if member_usernames:
            for _, val in strings:
                if val in member_usernames:
                    username = val
                    break
        if username is None:
            for fno in (1, 4):
                hit = next((v for f, v in strings if f == fno and _looks_like_username(v)), None)
                if hit:
                    username = hit
                    break
        if username is None:
            username = next(
                (v for _, v in strings if _is_strong_username_hint(v)),
                None,
            ) or next((v for _, v in strings if _looks_like_username(v)), None)
        if not username or username in out:
            continue

        best_nick = None
        best_score = -10**9
        for fno, val in strings:
            # 微信 4.x ext_buffer 成员块中 field 2 为群名片；field 4 常是邀请人/群主 wxid
            if fno != 2:
                continue
            v = val.strip()
            if (
                not v
                or v == username
                or _is_strong_username_hint(v)
                or "\n" in v
                or "\r" in v
                or len(v) > 64
            ):
                continue
            score = (20 if not _looks_like_username(v) else 0) + max(0, 32 - len(v))
            if score > best_score:
                best_score = score
                best_nick = v
        if best_nick:
            out[username] = best_nick
    return out


def _group_member_usernames(con: sqlite3.Connection, chatroom: str) -> set[str]:
    cr_cols = _table_columns(con, "chat_room")
    cm_cols = _table_columns(con, "chatroom_member")
    c_cols = _table_columns(con, "contact")
    if not (cr_cols and cm_cols and c_cols) or "id" not in cr_cols:
        return set()
    key_col = "username" if "username" in cr_cols else ("chat_room_name" if "chat_room_name" in cr_cols else None)
    if not key_col or not {"room_id", "member_id"} <= cm_cols or not {"id", "username"} <= c_cols:
        return set()
    try:
        row = con.execute(f'SELECT id FROM chat_room WHERE "{key_col}" = ? LIMIT 1', (chatroom,)).fetchone()
        if not row:
            return set()
        rows = con.execute(
            "SELECT c.username FROM chatroom_member cm LEFT JOIN contact c ON c.id = cm.member_id WHERE cm.room_id = ?",
            (row[0],),
        ).fetchall()
        return {r[0] for r in rows if r and r[0]}
    except sqlite3.Error:
        return set()


def _group_ext_buffers(con: sqlite3.Connection, chatroom: str) -> list[bytes]:
    cols = _table_columns(con, "chat_room")
    key_col = "username" if "username" in cols else ("chat_room_name" if "chat_room_name" in cols else ("name" if "name" in cols else None))
    if not key_col:
        return []
    out: list[bytes] = []
    for blob_col in ("ext_buffer", "room_data"):
        if blob_col not in cols:
            continue
        try:
            row = con.execute(f'SELECT "{blob_col}" FROM chat_room WHERE "{key_col}" = ? LIMIT 1', (chatroom,)).fetchone()
            if row and isinstance(row[0], (bytes, bytearray)) and row[0]:
                b = bytes(row[0])
                if b not in out:
                    out.append(b)
        except sqlite3.Error:
            continue
    return out


def load_group_nicknames(db_dir: str, chatroom: str) -> dict[str, str]:
    if not chatroom or "@chatroom" not in chatroom:
        return {}
    cdb = os.path.join(db_dir, "contact", "contact.db")
    if not os.path.isfile(cdb):
        return {}
    con = db_source.open_ro(cdb)
    try:
        members = _group_member_usernames(con, chatroom)
        merged: dict[str, str] = {}
        for buf in _group_ext_buffers(con, chatroom):
            for uid, nick in parse_group_nickname_map(buf, members or None).items():
                merged.setdefault(uid, nick)
        return merged
    except sqlite3.Error:
        return {}
    finally:
        con.close()


def group_display_name(contacts: dict, group_nicks: dict, username: str) -> str:
    c = contacts.get(username) or {}
    remark = c.get("remark") or ""
    nick = c.get("nick") or ""
    return remark or group_nicks.get(username) or nick or username


def resolve_sender_in_chat(
    db_dir: str,
    talker: str,
    sender_query: str,
    *,
    contacts: dict | None = None,
    group_nicks: dict | None = None,
    take_first: bool = False,
) -> tuple[str, str]:
    """按 wxid / 备注 / 昵称 / 群名片解析群内发言人，返回 `(wxid, 展示名)`。"""
    contacts = contacts if contacts is not None else load_contact_map(db_dir)
    if group_nicks is None:
        group_nicks = load_group_nicknames(db_dir, talker)

    candidates: dict[str, dict] = {}
    for uid, c in contacts.items():
        if uid.endswith("@chatroom"):
            continue
        candidates[uid] = {**c, "groupNick": group_nicks.get(uid, "")}
    for uid, gnick in group_nicks.items():
        if uid not in candidates:
            candidates[uid] = {"username": uid, "nick": "", "remark": "", "display": gnick, "groupNick": gnick}

    def _label(uid: str, fallback: str) -> str:
        return group_display_name(contacts, group_nicks, uid) if uid in contacts else (group_nicks.get(uid) or fallback)

    if sender_query in candidates or sender_query in contacts:
        return sender_query, _label(sender_query, sender_query)

    ql = sender_query.lower()
    exact, fuzzy = [], []
    for uid, m in candidates.items():
        fields = [(m.get(k) or "").lower() for k in ("nick", "remark", "display", "groupNick")]
        fields = [f for f in fields if f]
        if ql in fields:
            exact.append(uid)
        elif any(ql in f for f in fields) or ql in uid.lower():
            fuzzy.append(uid)
    chosen = exact or fuzzy
    if chosen:
        if len(chosen) > 1 and not take_first:
            raise TargetAmbiguousError("发言人", sender_query, [(uid, candidates[uid]) for uid in chosen])
        uid = chosen[0]
        return uid, _label(uid, sender_query)

    # 未按名字匹配到时：仅对 wxid_ 形态或在 Name2Id 中真实存在的账号回退，
    # 避免把拼错的英文昵称当成 ID 静默导出 0 条结果。
    if sender_query.startswith("wxid_"):
        return sender_query, group_nicks.get(sender_query) or sender_query
    for mdb in iter_message_dbs(db_dir):
        con = db_source.open_ro(mdb)
        try:
            if not _table_columns(con, "Name2Id"):
                continue
            hit = con.execute("SELECT 1 FROM Name2Id WHERE user_name = ? LIMIT 1", (sender_query,)).fetchone()
            if hit:
                return sender_query, group_nicks.get(sender_query) or sender_query
        except sqlite3.Error:
            continue
        finally:
            con.close()
    raise TargetNotFoundError("发言人", sender_query)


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


def _el_text(el: ET.Element | None) -> str:
    if el is None:
        return ""
    return "".join(el.itertext()).strip()


def _child_text(el: ET.Element | None, *names: str) -> str:
    if el is None:
        return ""
    lowered = {n.lower() for n in names}
    for child in list(el):
        if child.tag.lower() in lowered:
            t = _el_text(child)
            if t:
                return t
    return ""


def _parse_xml(s: str) -> ET.Element | None:
    try:
        return ET.fromstring(s)
    except (ET.ParseError, ValueError):
        return None


def _strip_inner_xml(s: str) -> str:
    s = s.strip()
    if s.startswith("<msg") or s.startswith("<?xml") or s.startswith("<"):
        t = _xml_tag(s, "title") or _xml_tag(s, "des")
        return t if t else "[图片/卡片消息]"
    return s


_RECORD_TYPE_MAP = {
    "1": "文本",
    "2": "图片",
    "3": "语音",
    "4": "视频",
    "5": "链接",
    "6": "位置",
    "8": "文件",
    "14": "名片",
    "17": "链接",
    "19": "嵌套聊天记录",
}


def _record_item_from_el(item: ET.Element) -> str:
    attrs_dtype = item.attrib.get("datatype") or item.attrib.get("dataType") or ""
    dtype = (attrs_dtype or _child_text(item, "datatype", "dataType") or "").strip()
    title = _child_text(item, "datatitle", "dataTitle", "datadesc", "datafmt")
    sname = _child_text(item, "sourcename", "datasrcname")
    fileext = item.attrib.get("fileext") or _child_text(item, "fileext")

    tlabel = _RECORD_TYPE_MAP.get(dtype, f"类型{dtype}" if dtype else "项目")
    if dtype in ("6", "5") and (fileext or re.search(r"\.[A-Za-z0-9]{2,5}$", title)):
        tlabel = "文件"

    txt = f"[{tlabel}] {title}".rstrip() if title else f"[{tlabel}]"
    if sname and sname not in txt:
        txt += f"（来自 {sname}）"
    return txt


def _parse_record_items_from_str(rec_xml: str) -> list[str]:
    for candidate in (rec_xml, html.unescape(rec_xml)):
        root = _parse_xml(candidate)
        if root is not None:
            items = [_record_item_from_el(el) for el in root.iter() if el.tag.lower() == "dataitem"]
            if items:
                return items
    out = []
    for dm in re.finditer(r"<dataitem\b([^>]*)>(.*?)</dataitem>", html.unescape(rec_xml), re.S | re.I):
        attrs_s, blk = dm.group(1), html.unescape(dm.group(2))
        am = re.search(r"\bdatatype=[\"']([^\"']+)[\"']", attrs_s, re.I)
        dtype = (am.group(1) if am else "") or _xml_tag(blk, "datatype") or _xml_tag(blk, "dataType")
        dtitle = _xml_tag(blk, "datatitle") or _xml_tag(blk, "dataTitle") or _xml_tag(blk, "datadesc")
        sname = _xml_tag(blk, "sourcename")
        tlabel = _RECORD_TYPE_MAP.get(dtype, f"类型{dtype}" if dtype else "项目")
        txt = f"[{tlabel}] {dtitle}".rstrip() if dtitle else f"[{tlabel}]"
        if sname and sname not in txt:
            txt += f"（来自 {sname}）"
        out.append(txt)
    return out


def _parse_record_items(content: str, appmsg_el: ET.Element | None) -> list[str]:
    if appmsg_el is not None:
        for child in list(appmsg_el):
            if child.tag.lower() != "recorditem":
                continue
            if len(list(child)):
                # recorditem 内直接是未转义的 XML 子节点
                items = [_record_item_from_el(el) for el in child.iter() if el.tag.lower() == "dataitem"]
                if items:
                    return items
            txt = _el_text(child)
            if txt:
                items = _parse_record_items_from_str(txt)
                if items:
                    return items

    rec_m = re.search(r"<recorditem[^>]*>(.*?)</recorditem>", content, re.S | re.I)
    rec_raw = rec_m.group(1) if rec_m else content
    return _parse_record_items_from_str(rec_raw)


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
        root = _parse_xml(content)
        appmsg_el = None
        if root is not None:
            if root.tag.lower() == "appmsg":
                appmsg_el = root
            else:
                appmsg_el = next((c for c in list(root) if c.tag.lower() == "appmsg"), None)
                if appmsg_el is None:
                    appmsg_el = root.find(".//appmsg")

        if st == 57 or "<refermsg>" in content:
            ref_el = None
            if appmsg_el is not None:
                ref_el = next((c for c in list(appmsg_el) if c.tag.lower() == "refermsg"), None)
            if ref_el is None and root is not None:
                ref_el = root.find(".//refermsg")

            if ref_el is not None:
                # ET itertext 已完成一次实体反转义，不再重复 unescape
                qtxt = _child_text(ref_el, "content")
                qwho = _child_text(ref_el, "displayname")
            else:
                ref_m = re.search(r"<refermsg>(.*?)</refermsg>", content, re.S)
                qtxt, qwho = "", ""
                if ref_m:
                    qtxt = _xml_tag(ref_m.group(1), "content")  # _xml_tag 内部已 unescape 一次
                    qwho = _xml_tag(ref_m.group(1), "displayname")
            qtxt = _strip_inner_xml(qtxt)

            my_reply = ""
            if appmsg_el is not None:
                my_reply = _child_text(appmsg_el, "title") or _child_text(appmsg_el, "des")
            my_reply = my_reply or _xml_tag(content, "title") or _xml_tag(content, "des") or content[:200]
            extra = {"reply": my_reply, "quote": {"sender": qwho, "content": qtxt}}
            return f"[引用] {qwho}: {qtxt} => {my_reply}" if qtxt else f"[回复] {my_reply}", extra

        title = (_child_text(appmsg_el, "title") if appmsg_el is not None else "") or _xml_tag(content, "title")
        des = (_child_text(appmsg_el, "des") if appmsg_el is not None else "") or _xml_tag(content, "des")
        label = {5: "链接/文章", 4: "视频号/链接", 6: "文件", 19: "聊天记录合并", 33: "小程序"}.get(st, "卡片")
        label_txt = title or des or ""
        url = (_child_text(appmsg_el, "url") if appmsg_el is not None else "") or _xml_tag(content, "url")
        if st not in (19, 33) and url and "waerrpage" not in url and "mmsupport-bin/readtemplate" not in url:
            extra["url"] = url
        if st == 6:
            fsize = (_child_text(appmsg_el, "totallen") if appmsg_el is not None else "") or _xml_tag(content, "totallen")
            if fsize and fsize.isdigit():
                extra["file_size"] = int(fsize)
        if st == 19:
            items = _parse_record_items(content, appmsg_el)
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
    local_id: int | None = None,
    server_id: int | None = None,
    limit: int = 0,
    offset: int = 0,
    desc: bool = False,
    skip_empty: bool = False,
) -> list[dict]:
    """Return formatted message records across shards, sorted by (create_time, local_id) asc (or desc).

    System message types (10000/10002) are excluded in SQL WHERE. Only when every
    row-filtering condition is inside SQL (`keyword is None` and `not skip_empty`) do
    we push down per-shard `LIMIT (offset + limit)` (exact for union top-K), so system
    rows can never consume page slots or cause premature `has_more=False`.
    """
    if type_filter in (10000, 10002):
        return []
    tname = message_table_name(talker)
    kw = keyword.lower() if keyword else None
    can_push_limit = bool(limit and limit > 0) and kw is None and not skip_empty
    sql_limit = (int(offset) + int(limit)) if can_push_limit else None
    rows_out: list[dict] = []
    for db in iter_message_dbs(db_dir):
        con = db_source.open_ro(db)
        try:
            if not con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tname,)).fetchone():
                continue
            id_map = {r[0]: r[1] for r in con.execute("SELECT rowid, user_name FROM Name2Id")}
            name_to_id = {v: k for k, v in id_map.items()}
            clauses = ["(local_type % 4294967296) NOT IN (10000, 10002)"]
            params: list = []
            if start_ts is not None:
                clauses.append("create_time >= ?")
                params.append(start_ts)
            if end_ts is not None:
                clauses.append("create_time <= ?")
                params.append(end_ts)
            if local_id is not None:
                clauses.append("local_id = ?")
                params.append(local_id)
            if server_id is not None:
                clauses.append("server_id = ?")
                params.append(server_id)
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
            direction = "DESC" if desc else "ASC"
            sql = (
                "SELECT local_id, server_id, local_type, real_sender_id, create_time, message_content, compress_content "
                f"FROM {tname} {where} ORDER BY create_time {direction}, local_id {direction}"
            )
            if sql_limit is not None:
                sql += " LIMIT ?"
                params.append(sql_limit)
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
    if desc:
        rows_out.sort(key=lambda x: (-x["ts"], -x["localId"]))
    else:
        rows_out.sort(key=lambda x: (x["ts"], x["localId"]))
    if offset and offset > 0:
        rows_out = rows_out[offset:]
    if limit and limit > 0:
        rows_out = rows_out[:limit]
    return rows_out
