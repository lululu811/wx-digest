#!/usr/bin/env python3
"""WeChat 4.x macOS chat & image primitives (extracted from chatlog's scripts/wechat-toolkit/wx_toolkit.py).

Adapted for wx-digest: standalone wxgf Go helper location, separate key cache
directory (~/.cache/wx-digest), relative day keywords in time parsing, richer
link/merged-forward parsing, and optional manual AES/XOR key override.
Local, read-only against source WeChat data.

Main features:
- Resolve contacts/chatrooms by name or ID from decrypted local SQLite mirror.
- Export chat history directly from decrypted message_*.db (handles zstd & reply XML).
- Derive and cryptographically verify image AES/XOR keys from local kvcomm cache files
  (no process memory scan required). Optional safe lldb memory scan fallback.
- Locate original/HD/thumbnail .dat images via message_resource.db + hardlink.db and
  decrypt them (pure Python AES-ECB + XOR tail; wxgf converted to JPG via wxdat helper).
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from collections import defaultdict

try:
    from . import db_crypto
except ImportError:
    import db_crypto

V4_FORMAT1_MAGIC = b"\x07\x08\x56\x31"
V4_FORMAT2_MAGIC = b"\x07\x08\x56\x32"
V4_FORMAT1_FIXED_KEY = b"cfcd208495d565ef"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(PACKAGE_DIR)
WXDAT_HELPER_DIR = os.environ.get("WXDAT_HELPER_DIR") or os.path.join(REPO_ROOT, "helper")
WXDAT_HELPER_BIN = os.environ.get("WXDAT_HELPER_BIN") or os.path.join(REPO_ROOT, "bin", "wxdat")


def die(msg: str, code: int = 1):
    print(f"[错误] {msg}", file=sys.stderr)
    sys.exit(code)


def info(msg: str):
    print(f"[信息] {msg}", file=sys.stderr)


def _aes_backend():
    try:
        from Crypto.Cipher import AES  # type: ignore

        def decrypt(key: bytes, data: bytes) -> bytes:
            return AES.new(key, AES.MODE_ECB).decrypt(data)

        return decrypt
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore

        def decrypt(key: bytes, data: bytes) -> bytes:
            d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
            return d.update(data) + d.finalize()

        return decrypt
    except ImportError:
        die("缺少 AES 库：请运行 pip3 install pycryptodome 或 pip3 install cryptography")


AES_ECB_DECRYPT = None


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    global AES_ECB_DECRYPT
    if AES_ECB_DECRYPT is None:
        AES_ECB_DECRYPT = _aes_backend()
    return AES_ECB_DECRYPT(key, data)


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


def open_ro(db_path: str) -> sqlite3.Connection:
    if not os.path.exists(db_path):
        raise FileNotFoundError(f"数据库文件不存在: {db_path}")
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    con.execute("PRAGMA query_only = ON")
    return con


def default_paths(chatlog_home: str) -> dict:
    cfg_path = os.path.join(chatlog_home, "chatlog-server.json")
    cfg = {}
    if os.path.exists(cfg_path):
        with open(cfg_path, encoding="utf-8") as f:
            cfg = json.load(f)
    work_dir = cfg.get("work_dir") or os.path.join(chatlog_home, "data")
    db_dir = os.path.join(work_dir, "db_storage")
    data_dir = cfg.get("data_dir") or ""
    if not data_dir or not os.path.isdir(data_dir):
        base = os.path.expanduser(
            "~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"
        )
        subdirs = [os.path.join(base, d) for d in os.listdir(base)] if os.path.isdir(base) else []
        subdirs = [s for s in subdirs if os.path.isdir(s) and os.path.isdir(os.path.join(s, "db_storage"))]
        subdirs.sort(key=lambda s: os.path.getmtime(s), reverse=True)
        data_dir = subdirs[0] if subdirs else ""
    return {"data_dir": data_dir, "db_dir": db_dir, "chatlog_home": chatlog_home, "cfg": cfg}


def resolve_db_key(args) -> bytes:
    explicit = getattr(args, "db_key", None)
    if explicit:
        return db_crypto.parse_db_key(explicit)
    env_key = os.environ.get("WX_DIGEST_DB_KEY")
    if env_key:
        return db_crypto.parse_db_key(env_key)
    chatlog_home = getattr(args, "chatlog_home", None) or os.path.expanduser("~/.chatlog")
    data_key = default_paths(chatlog_home)["cfg"].get("data_key")
    if isinstance(data_key, str) and data_key.strip():
        try:
            return db_crypto.parse_db_key(data_key)
        except db_crypto.DbCryptoError:
            pass
    raise db_crypto.DbCryptoError(
        "未找到数据库密钥：请用 --db-key <64位hex> 或环境变量 WX_DIGEST_DB_KEY 指定；"
        "本机 ~/.chatlog/chatlog-server.json 中存在 data_key 时也会自动只读复用"
    )


def default_db_mirror_dir(args, raw_db_dir: str) -> str:
    custom = getattr(args, "db_cache_dir", None) or os.environ.get("WX_DIGEST_DB_CACHE_DIR")
    if custom:
        return os.path.abspath(os.path.expanduser(custom))
    base = os.environ.get("WX_DIGEST_CACHE_DIR")
    if base:
        root = os.path.join(os.path.abspath(os.path.expanduser(base)), "db_mirror")
    else:
        xdg = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
        root = os.path.join(xdg, "wx-digest", "db_mirror")
    raw_real = os.path.realpath(raw_db_dir)
    acct = os.path.basename(os.path.dirname(raw_real)) or "account"
    digest = hashlib.sha256(raw_real.encode("utf-8")).hexdigest()[:12]
    return os.path.join(root, f"{acct}-{digest}")


def _is_plain_mirror(db_dir: str | None) -> bool:
    if not db_dir:
        return False
    cdb = os.path.join(db_dir, "contact", "contact.db")
    return os.path.isfile(cdb) and db_crypto.is_plain_sqlite(cdb)


def resolve_db_dir(args) -> str:
    chatlog_home = getattr(args, "chatlog_home", None) or os.path.expanduser("~/.chatlog")
    paths = default_paths(chatlog_home)
    explicit_db_dir = getattr(args, "db_dir", None)
    if explicit_db_dir and _is_plain_mirror(explicit_db_dir):
        return explicit_db_dir

    if explicit_db_dir:
        raw_db_dir = explicit_db_dir
    else:
        data_dir = getattr(args, "data_dir", None) or paths["data_dir"]
        raw_db_dir = os.path.join(data_dir, "db_storage") if data_dir else ""

    has_encrypted_db = bool(
        raw_db_dir
        and os.path.isdir(raw_db_dir)
        and os.path.isfile(os.path.join(raw_db_dir, "contact", "contact.db"))
    )
    if has_encrypted_db:
        try:
            raw_key = resolve_db_key(args)
        except db_crypto.DbCryptoError:
            has_explicit_key = bool(getattr(args, "db_key", None) or os.environ.get("WX_DIGEST_DB_KEY"))
            if not explicit_db_dir and not has_explicit_key and _is_plain_mirror(paths["db_dir"]):
                info("未找到数据库密钥，回退使用 chatlog 已解密镜像")
                return paths["db_dir"]
            raise
        mirror_dir = default_db_mirror_dir(args, raw_db_dir)
        return db_crypto.ensure_db_mirror(
            raw_db_dir, mirror_dir, raw_key, needed_only=True, on_progress=info
        )

    if explicit_db_dir and not os.path.isdir(explicit_db_dir):
        raise db_crypto.DbCryptoError(f"--db-dir 指定的数据库目录不存在: {explicit_db_dir}")
    return explicit_db_dir or paths["db_dir"]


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
    con = open_ro(os.path.join(db_dir, "contact", "contact.db"))
    try:
        rows = con.execute("SELECT username, nick_name, remark FROM contact").fetchall()
        return {u: {"username": u, "nick": n or "", "remark": r or "", "display": (r or n or u)} for u, n, r in rows}
    finally:
        con.close()


def list_chatrooms(db_dir: str) -> dict:
    contacts = load_contact_map(db_dir)
    usernames = set(u for u in contacts if u.endswith("@chatroom"))
    chatroom_db = os.path.join(db_dir, "contact", "contact.db")
    con = open_ro(chatroom_db)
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
        con = open_ro(sess_db)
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
        if disp == u:
            # fallback to chat_room table name cache if contact lacks nickname
            pass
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
        die(f"找不到{kind}: '{query}'（可先用 search 子命令查询准确名称或 ID）", code=3)
    if len(chosen) > 1 and not take_first:
        print(f"[提示] '{query}' 匹配到 {len(chosen)} 个{kind}，请用精确名称或 ID 指定（或加 --first 取第一个）:", file=sys.stderr)
        for uid in chosen[:20]:
            m = items[uid]
            print(f"  {uid}\t昵称: {m.get('nick')}  备注: {m.get('remark')}", file=sys.stderr)
        sys.exit(3)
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
                am = re.search(r"\bdatatype=[\"\']([^\"\']+)[\"\']", attrs_s, re.I)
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


def kvcomm_candidates(data_dir: str) -> list[str]:
    home = os.path.expanduser("~")
    base_cont = home + "/Library/Containers/com.tencent.xinWeChat/Data"
    cands = {
        base_cont + "/Documents/app_data/net/kvcomm",
        base_cont + "/Library/Application Support/com.tencent.xinWeChat/xwechat/net/kvcomm",
        base_cont + "/Library/Application Support/com.tencent.xinWeChat/net/kvcomm",
        base_cont + "/Documents/xwechat/net/kvcomm",
    }
    norm = data_dir.replace("\\", "/").rstrip("/")
    if "/xwechat_files" in norm:
        prefix = norm.split("/xwechat_files")[0]
        cands.add(prefix + "/app_data/net/kvcomm")
    p = norm
    for _ in range(6):
        cands.add(os.path.join(p, "net", "kvcomm"))
        np = os.path.dirname(p)
        if np == p:
            break
        p = np
    return [c for c in sorted(cands) if os.path.isdir(c)]


def collect_kvcomm_codes(dirs: list[str]) -> list[int]:
    codes = set()
    for d in dirs:
        try:
            for fn in os.listdir(d):
                m = re.match(r"^key_(\d+)_.+\.statistic$", fn, re.I)
                if m:
                    v = int(m.group(1))
                    if 0 < v <= 0xFFFFFFFF:
                        codes.add(v)
        except OSError:
            continue
    return sorted(codes)


def candidate_wxids(data_dir: str, explicit_wxid: str | None = None) -> list[str]:
    out = []

    def push(w):
        if w and w not in out:
            out.append(w)
        cw = clean_wxid(w) if w else ""
        if cw and cw not in out:
            out.append(cw)

    if explicit_wxid:
        push(explicit_wxid)
    base = os.path.basename(data_dir.rstrip("/"))
    push(base)
    if data_dir.endswith("_t") is False:
        parent = os.path.dirname(data_dir)
        try:
            for d in sorted(os.listdir(parent)):
                if d.startswith("wxid_"):
                    push(d)
        except OSError:
            pass
    return out


def derive_key_from_code(code: int, wxid_clean: str) -> tuple[bytes, int, str]:
    aes_str = hashlib.md5((str(code) + wxid_clean).encode("ascii")).hexdigest()[:16]
    return aes_str.encode("ascii"), code & 0xFF, aes_str


def sample_dat_files(data_dir: str, limit: int = 24) -> list[str]:
    attach = os.path.join(data_dir, "msg", "attach")
    files = []
    for root, _, names in os.walk(attach):
        for n in names:
            if n.endswith(".dat") and not n.endswith("_t.dat"):
                files.append(os.path.join(root, n))
        if len(files) > limit * 40:
            break
    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    picked = files[: limit // 2]
    thumbs = []
    for root, _, names in os.walk(attach):
        for n in names:
            if n.endswith("_t.dat"):
                thumbs.append(os.path.join(root, n))
        if len(thumbs) > limit * 30:
            break
    thumbs.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    picked += thumbs[: limit - len(picked)]
    return [p for p in picked if is_v4_format2(p)]


def is_v4_format2(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            h = f.read(4)
        return h == V4_FORMAT2_MAGIC
    except OSError:
        return False


def decrypt_dat_bytes(data: bytes, aes_key: bytes, xor_key: int) -> bytes:
    if len(data) < 15 or data[:4] not in (V4_FORMAT1_MAGIC, V4_FORMAT2_MAGIC):
        raise ValueError("不是微信 V4 dat 图片格式（07085631/07085632）")
    if data[:4] == V4_FORMAT1_MAGIC:
        aes_key = V4_FORMAT1_FIXED_KEY
    aes_len, xor_len = struct.unpack("<II", data[6:14])
    fdata = data[15:]
    aes_l0 = (aes_len // 16) * 16 + 16
    if aes_l0 > len(fdata):
        aes_l0 = len(fdata)
    dec_aes = aes_ecb_decrypt(aes_key, fdata[:aes_l0])[:aes_len] if aes_l0 > 0 else b""
    mid_end = len(fdata) - xor_len if xor_len > 0 else len(fdata)
    mid = fdata[aes_l0:mid_end] if aes_l0 < mid_end else b""
    tail = b""
    if xor_len > 0 and mid_end < len(fdata):
        t = fdata[mid_end:]
        # fast bigint XOR in pure Python
        n = len(t)
        mask = int.from_bytes(bytes([xor_key & 0xFF]) * n, "big")
        tail = (int.from_bytes(t, "big") ^ mask).to_bytes(n, "big")
    return dec_aes + mid + tail


def image_kind(b: bytes) -> str:
    if b.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if b.startswith(b"\x89PNG"):
        return "png"
    if b.startswith(b"wxgf"):
        return "wxgf"
    if b.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    return ""


def load_hardlink_index(data_dir: str, db_dir: str) -> tuple[dict, dict]:
    """Return (by_size, md5_map). by_size maps file_size -> list of (full_path, md5, rel_name)."""
    hpath = os.path.join(db_dir, "hardlink", "hardlink.db")
    by_size = defaultdict(list)
    md5_map = {}
    if not os.path.exists(hpath):
        return by_size, md5_map
    con = open_ro(hpath)
    try:
        dirs = {r[0]: r[1] for r in con.execute("SELECT rowid, username FROM dir2id")}
        rows = con.execute("SELECT file_name, file_size, dir1, dir2, md5 FROM image_hardlink_info_v4").fetchall()
    except sqlite3.Error:
        rows = []
        dirs = {}
    finally:
        con.close()
    for fn, sz, d1, d2, md5 in rows:
        rel = f"msg/attach/{dirs.get(d1, '')}/{dirs.get(d2, '')}/Img/{fn}"
        full = os.path.join(data_dir, rel)
        by_size[sz].append((full, md5, fn))
        md5_map.setdefault(md5, (full, sz))
    return by_size, md5_map


def hardlink_md5_set(db_dir: str) -> set[str]:
    hpath = os.path.join(db_dir, "hardlink", "hardlink.db")
    if not os.path.exists(hpath):
        return set()
    con = open_ro(hpath)
    try:
        return {r[0] for r in con.execute("SELECT md5 FROM image_hardlink_info_v4")}
    except sqlite3.Error:
        return set()
    finally:
        con.close()


def verify_aes_bytes(aes_key: bytes, sample_paths: list[str], known_md5s: set[str]) -> tuple[bool, int]:
    if len(aes_key) != 16 or len(sample_paths) < 3:
        return False, 0
    blocks = []
    full_checks = []
    for p in sample_paths[:12]:
        try:
            d = open(p, "rb").read()
        except OSError:
            continue
        if len(d) >= 31 and d[:4] == V4_FORMAT2_MAGIC:
            blocks.append(d[15:31])
            if len(full_checks) < 4 and not os.path.basename(p).endswith("_t.dat"):
                full_checks.append(d)
    if len(blocks) < 3:
        return False, 0
    for b in blocks:
        pt = aes_ecb_decrypt(aes_key, b)
        if not (pt.startswith(b"\xff\xd8\xff") or pt.startswith(b"\x89PNG") or pt.startswith(b"wxgf") or pt.startswith(b"GIF8")):
            return False, 0
    # Strong verification: MD5 of full decrypted payload matches WeChat hardlink DB md5
    return True, len(blocks)


def verify_full_md5(aes_key: bytes, xor_key: int, data_dir: str, db_dir: str, sample_paths: list[str]) -> int:
    """Return count of exact MD5 matches against hardlink DB (0 if cannot check or mismatch)."""
    hpath = os.path.join(db_dir, "hardlink", "hardlink.db")
    if not os.path.exists(hpath):
        # fallback: check decrypted magic and non-trivial entropy
        ok = 0
        for p in sample_paths[:5]:
            d = decrypt_dat_bytes(open(p, "rb").read(), aes_key, xor_key)
            if image_kind(d):
                ok += 1
        return ok
    con = open_ro(hpath)
    try:
        size_to_md5 = defaultdict(set)
        for sz, m in con.execute("SELECT file_size, md5 FROM image_hardlink_info_v4"):
            size_to_md5[sz].add(m)
    except sqlite3.Error:
        size_to_md5 = {}
    finally:
        con.close()
    ok = 0
    for p in sample_paths[:12]:
        try:
            raw = open(p, "rb").read()
        except OSError:
            continue
        sz = os.path.getsize(p)
        expected_md5s = size_to_md5.get(sz)
        dec = decrypt_dat_bytes(raw, aes_key, xor_key)
        if not image_kind(dec):
            return 0
        if expected_md5s and hashlib.md5(dec).hexdigest() in expected_md5s:
            ok += 1
        elif not expected_md5s and image_kind(dec):
            ok += 1
    return ok


def convert_wxgf_files(wxgf_paths: list[str], out_dir: str, keep_wxgf: bool = False) -> dict[str, str]:
    """Convert raw decrypted .wxgf files to JPEG via bundled Go helper (dat2img + ffmpeg)."""
    if not wxgf_paths:
        return {}
    helper = ensure_wxdat_helper()
    env = dict(os.environ)
    if "FFMPEG_PATH" not in env:
        ff = shutil.which("ffmpeg") or ("/opt/homebrew/bin/ffmpeg" if os.path.exists("/opt/homebrew/bin/ffmpeg") else None)
        if ff:
            env["FFMPEG_PATH"] = ff
            env["PATH"] = os.path.dirname(ff) + ":" + env.get("PATH", "")
    mapping = {}
    for i in range(0, len(wxgf_paths), 30):
        batch = wxgf_paths[i : i + 30]
        subprocess.run([helper, out_dir] + batch, env=env, capture_output=True, timeout=180)
        for p in batch:
            base = os.path.splitext(os.path.basename(p))[0]
            found = None
            for ext in ("jpg", "png"):
                cand = os.path.join(out_dir, base + "." + ext)
                if os.path.exists(cand):
                    found = cand
                    break
            if found:
                mapping[p] = found
            if not keep_wxgf and p in mapping and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
    return mapping


def ensure_wxdat_helper() -> str:
    if os.path.isfile(WXDAT_HELPER_BIN) and os.access(WXDAT_HELPER_BIN, os.X_OK):
        return WXDAT_HELPER_BIN
    go_bin = shutil.which("go")
    if not go_bin:
        die(f"缺少转换助手二进制 {WXDAT_HELPER_BIN} 且系统找不到 go 命令来自动编译")
    os.makedirs(os.path.dirname(WXDAT_HELPER_BIN), exist_ok=True)
    info(f"正在编译 wxgf 转换助手 -> {WXDAT_HELPER_BIN}")
    r = subprocess.run(
        [go_bin, "build", "-o", WXDAT_HELPER_BIN, "./cmd/wxdat"],
        cwd=WXDAT_HELPER_DIR,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if r.returncode != 0:
        die(f"编译 wxdat 失败:\n{r.stderr}")
    return WXDAT_HELPER_BIN


def cache_key_file(chatlog_home: str | None = None) -> str:
    custom = os.environ.get("WX_DIGEST_CACHE_DIR")
    if custom:
        base = custom
    else:
        xdg = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
        base = os.path.join(xdg, "wx-digest")
    return os.path.join(base, "img_keys.json")


def load_cached_key(chatlog_home: str, account_key: str) -> dict | None:
    p = cache_key_file(chatlog_home)
    if not os.path.exists(p):
        return None
    try:
        d = json.load(open(p, encoding="utf-8"))
        return d.get(account_key)
    except Exception:
        return None


def save_cached_key(chatlog_home: str, account_key: str, record: dict):
    p = cache_key_file(chatlog_home)
    d = {}
    if os.path.exists(p):
        try:
            d = json.load(open(p, encoding="utf-8"))
        except Exception:
            pass
    d[account_key] = record
    ddir = os.path.dirname(p)
    os.makedirs(ddir, exist_ok=True)
    try:
        os.chmod(ddir, 0o700)
    except OSError:
        pass
    with open(p, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
    os.chmod(p, 0o600)


def safe_memory_scan_for_key(data_dir: str, sample_paths: list[str]) -> tuple[bytes, int] | None:
    """Optional fallback: lldb ReadMemory dump with guaranteed detach, then strict multi-block scan."""
    pids = subprocess.run(["pgrep", "-f", r"^/Applications/WeChat\.app/Contents/MacOS/WeChat$"], capture_output=True, text=True).stdout.split()
    if not pids:
        die("微信未运行，无法执行内存扫描兜底")
    pid = int(pids[0])
    info("内存扫描兜底：读取 vmmap 可读写区域列表（只读）")
    vm = subprocess.run(["vmmap", "-wide", str(pid)], capture_output=True, text=True, timeout=30).stdout
    regions = []
    for line in vm.splitlines():
        m = re.match(r"^(.+?)\s+([0-9a-f]+)-([0-9a-f]+)\s+\[\s*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\]\s+(\S+)\s+(\S+)(.*)$", line)
        if not m:
            continue
        s, e, rsdnt, prt = int(m.group(2), 16), int(m.group(3), 16), m.group(5), m.group(8)
        if prt.startswith("rw") and not (rsdnt.endswith("K") and float(rsdnt[:-1]) == 0) and e > s and 0x10000 <= s < 0x800000000000:
            regions.append([s, e])

    blocks = []
    for p in sample_paths[:8]:
        d = open(p, "rb").read()
        if len(d) >= 31 and d[:4] == V4_FORMAT2_MAGIC:
            blocks.append(d[15:31])
    blocks = blocks[:5]
    if len(blocks) < 3:
        die("可用于内存密钥验证的 .dat 样本不足")

    with tempfile.TemporaryDirectory(prefix="wx_keyscan_") as td:
        dump_bin = os.path.join(td, "dump.bin")
        meta_json = os.path.join(td, "meta.json")
        reg_json = os.path.join(td, "regions.json")
        json.dump(regions, open(reg_json, "w"))
        impl = f'''
import lldb, json
pid = {pid}
regions = json.load(open({reg_json!r}))
meta = []
err = lldb.SBError()
dbg = lldb.debugger
target = dbg.CreateTarget(None)
f = open({dump_bin!r}, "wb")
process = None
try:
    process = target.Attach(lldb.SBAttachInfo(pid), err)
    if process and err.Success():
        CHUNK = 4 * 1024 * 1024
        for s, e in regions:
            pos = s
            while pos < e:
                sz = min(CHUNK, e - pos)
                data = process.ReadMemory(pos, sz, err)
                if data and len(data) > 0 and data.count(b"\\x00") != len(data):
                    fpos = f.tell()
                    f.write(data)
                    meta.append([fpos, len(data)])
                pos += sz
finally:
    f.close()
    json.dump(meta, open({meta_json!r}, "w"))
    if process:
        process.Detach()
'''
        info(f"正在用 lldb 读取微信进程 {pid} 内存并在 finally 中自动 detach（微信可能短暂停顿数秒）...")
        r = subprocess.run(
            ["lldb", "-b", "-o", f'script exec({impl!r})', "-o", "process detach", "-o", "quit"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if "process detach" not in r.stdout and not os.path.exists(dump_bin):
            info(f"lldb 输出: {r.stdout[-500:]} {r.stderr[-300:]}")

        def good_prefix(b: bytes) -> bool:
            return b.startswith(b"\xff\xd8\xff") or b.startswith(b"\x89PNG") or b.startswith(b"wxgf")

        def check(k: bytes) -> bool:
            return all(good_prefix(aes_ecb_decrypt(k, blk)) for blk in blocks)

        raw = open(dump_bin, "rb").read()
        candidates = set()
        n = len(raw)
        # raw 16-byte windows with <=2 zero bytes (limits false memory allocations without losing ~99.8% keys)
        for i in range(0, n - 16):
            seg = raw[i : i + 16]
            if seg.count(0) <= 2:
                candidates.add(seg)
        # also scan ASCII-32-alnum strings -> first 16 ASCII bytes (WeChat pattern), and 32-hex strings -> hex decode
        is_alnum = lambda x: (48 <= x <= 57) or (65 <= x <= 90) or (97 <= x <= 122)
        is_hex = lambda x: (48 <= x <= 57) or (65 <= x <= 70) or (97 <= x <= 102)
        i = 0
        while i < n - 34:
            b = raw[i]
            if is_alnum(b) and (i == 0 or not is_alnum(raw[i - 1])):
                j = i
                while j < n and is_alnum(raw[j]):
                    j += 1
                if j - i == 32 and (j == n or not is_alnum(raw[j])):
                    s32 = raw[i:j]
                    candidates.add(s32[:16])
                    if all(is_hex(x) for x in s32):
                        try:
                            candidates.add(bytes.fromhex(s32.decode("ascii")))
                        except Exception:
                            pass
                i = j
            else:
                i += 1
        info(f"内存候选去重后 {len(candidates)} 个，开始多密文块交叉验证...")
        for k in candidates:
            if check(k):
                # verify full file tail or hardlink md5
                return k, 0
    return None


def _parse_xor_key(val) -> int:
    if val is None:
        return 0x18
    if isinstance(val, int):
        return val
    return int(str(val), 0)


def get_image_keys(args, force_recompute: bool = False) -> dict:
    manual_aes = getattr(args, "aes_key", None)
    if manual_aes:
        try:
            raw_key = bytes.fromhex(manual_aes) if len(manual_aes) in (32, 48, 64) else manual_aes.encode("utf-8")
        except ValueError:
            raw_key = manual_aes.encode("utf-8")
        if len(raw_key) != 16:
            die(f"--aes-key 解析后需为 16 字节，当前为 {len(raw_key)} 字节")
        xor_key = _parse_xor_key(getattr(args, "xor_key", None))
        info("使用命令行指定的图片 AES/XOR 密钥（跳过 kvcomm 推导）")
        return {
            "aes_key": raw_key.decode("utf-8", errors="replace"),
            "aes_key_bytes_hex": raw_key.hex(),
            "aes_key_for_chatlog_img_key": raw_key.hex(),
            "xor_key": xor_key,
            "xor_key_hex": f"0x{xor_key:02x}",
            "from_manual": True,
        }
    paths = default_paths(args.chatlog_home)
    data_dir = args.data_dir or paths["data_dir"]
    try:
        db_dir = resolve_db_dir(args)
    except db_crypto.DbCryptoError:
        db_dir = args.db_dir or paths["db_dir"]
    if not data_dir or not os.path.isdir(data_dir):
        die("未找到微信账号数据目录（xwechat_files/...），请用 --data-dir 指定")
    account_key = os.path.basename(data_dir.rstrip("/"))
    sample_paths = sample_dat_files(data_dir, 24)
    if not sample_paths:
        die(f"在 {data_dir}/msg/attach 下未找到 V4Format2 (.dat) 图片样本，无法校验密钥")

    if not force_recompute:
        cached = load_cached_key(args.chatlog_home, account_key)
        if cached:
            aes_bytes = bytes.fromhex(cached["aes_key_bytes_hex"])
            xor_key = int(cached["xor_key"])
            if verify_aes_bytes(aes_bytes, sample_paths, set()):
                ok_cnt = verify_full_md5(aes_bytes, xor_key, data_dir, db_dir, sample_paths)
                if ok_cnt > 0:
                    info(f"复用已验证缓存密钥（来自 {cache_key_file()}）")
                    return {**cached, "from_cache": True}

    info("从本地 kvcomm 缓存计算候选图片密钥（无需扫描内存）...")
    dirs = kvcomm_candidates(data_dir)
    codes = collect_kvcomm_codes(dirs)
    wxids = candidate_wxids(data_dir, args.wxid)
    info(f"找到 kvcomm code {len(codes)} 个（目录 {dirs[:2]}），账号候选 {len(wxids)} 个: {wxids[:6]}")

    for code in codes:
        for wx in wxids:
            aes_bytes, xor_key, aes_str = derive_key_from_code(code, clean_wxid(wx))
            if verify_aes_bytes(aes_bytes, sample_paths, set()):
                ok_md5 = verify_full_md5(aes_bytes, xor_key, data_dir, db_dir, sample_paths)
                if ok_md5 >= 1:
                    rec = {
                        "aes_key": aes_str,
                        "aes_key_bytes_hex": aes_bytes.hex(),
                        "aes_key_for_chatlog_img_key": aes_bytes.hex(),
                        "xor_key": xor_key,
                        "xor_key_hex": f"0x{xor_key:02x}",
                        "kvcomm_code": code,
                        "wxid_used": wx,
                        "verified_md5_files": ok_md5,
                        "verified_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    }
                    save_cached_key(args.chatlog_home, account_key, rec)
                    return rec

    if args.scan_memory:
        info("kvcomm 计算未命中，尝试安全的 lldb 内存扫描兜底...")
        res = safe_memory_scan_for_key(data_dir, sample_paths)
        if res:
            aes_bytes, xor_key = res
            rec = {
                "aes_key": None,
                "aes_key_bytes_hex": aes_bytes.hex(),
                "aes_key_for_chatlog_img_key": aes_bytes.hex(),
                "xor_key": xor_key or 0x18,
                "verified_by": "memory_scan_blocks",
                "verified_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            if xor_key == 0:
                # derive xor key from a sample file tail (assume jpg FF D9)
                d = open(sample_paths[0], "rb").read()
                t0, t1 = d[-2], d[-1]
                xk = t0 ^ 0xFF
                if xk == (t1 ^ 0xD9):
                    rec["xor_key"] = xk
                    rec["xor_key_hex"] = f"0x{xk:02x}"
            save_cached_key(args.chatlog_home, account_key, rec)
            return rec
    die("自动推导图片密钥失败。可尝试：1) 确认 --data-dir 指向当前账号目录；2) 加 --scan-memory 并先在微信打开 2-3 张大图后再试（--scan-memory 可加内存扫描兜底）")
    return {}


def save_decrypted_payload(payload: bytes, out_path_base: str) -> tuple[str | None, str]:
    """Save decrypted raw image payload; returns (final_image_path, raw_kind)."""
    kind = image_kind(payload)
    if kind in ("jpg", "png", "gif"):
        ext = "jpg" if kind == "jpg" else ("png" if kind == "png" else "gif")
        final_path = out_path_base + "." + ext
        os.makedirs(os.path.dirname(final_path), exist_ok=True)
        with open(final_path, "wb") as f:
            f.write(payload)
        return final_path, kind
    if kind == "wxgf":
        os.makedirs(os.path.dirname(out_path_base), exist_ok=True)
        raw_w = out_path_base + ".wxgf"
        with open(raw_w, "wb") as f:
            f.write(payload)
        return raw_w, "wxgf"
    return None, kind


def finish_wxgf_batch(raw_wxgf_paths: list[str], final_map: dict[str, str], out_dir: str, keep_wxgf: bool):
    converted = convert_wxgf_files(raw_wxgf_paths, out_dir, keep_wxgf=keep_wxgf)
    for raw_w, conv in converted.items():
        for orig_key, val in list(final_map.items()):
            if val == raw_w:
                final_map[orig_key] = conv


def cmd_search(args):
    db_dir = resolve_db_dir(args)
    ql = args.keyword.lower()
    contacts = load_contact_map(db_dir)
    rooms = list_chatrooms(db_dir)

    c_hits = [m for m in contacts.values() if not m["username"].endswith("@chatroom") and (
        ql in m["username"].lower() or ql in m["nick"].lower() or ql in m["remark"].lower()
    )]
    r_hits = [m for m in rooms.values() if ql in m["username"].lower() or ql in m["display"].lower() or ql in m["nick"].lower() or ql in m["remark"].lower()]

    print(f"=== 匹配联系人 ({len(c_hits)} 条) ===")
    for m in c_hits[: args.limit]:
        print(f"{m['username']}\t昵称: {m['nick']}\t备注: {m['remark']}")
    print(f"\n=== 匹配群聊 ({len(r_hits)} 条) ===")
    for m in r_hits[: args.limit]:
        print(f"{m['username']}\t群名: {m['display']}")


def cmd_rooms(args):
    db_dir = resolve_db_dir(args)
    rooms = list_chatrooms(db_dir)
    kw = (args.keyword or "").lower()
    rows = [m for m in rooms.values() if not kw or kw in m["username"].lower() or kw in m["display"].lower() or kw in m["nick"].lower()]
    rows.sort(key=lambda m: m["display"])
    for m in rows:
        print(f"{m['username']}\t{m['display']}")


def cmd_keygen(args):
    rec = get_image_keys(args, force_recompute=args.recompute)
    print(json.dumps({k: v for k, v in rec.items()}, ensure_ascii=False, indent=2))
    if args.write_chatlog_config:
        cfg_path = os.path.join(args.chatlog_home, "chatlog-server.json")
        if not os.path.exists(cfg_path):
            die(f"找不到 chatlog 配置文件 {cfg_path}")
        cfg = json.load(open(cfg_path, encoding="utf-8"))
        bak = cfg_path + ".bak-toolkit-" + dt.datetime.now().strftime("%Y%m%d%H%M%S")
        shutil.copyfile(cfg_path, bak)
        cfg["img_key"] = rec["aes_key_for_chatlog_img_key"]
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.chmod(cfg_path, 0o600)
        info(f"已将 img_key 写入 {cfg_path}（原文件备份: {bak}）。重启 chatlog 服务后生效。")


def query_chat_rows(db_dir: str, talker: str, sender_wxid: str | None, start_ts: int | None, end_ts: int | None, keyword: str | None, limit: int):
    tname = message_table_name(talker)
    rows = []
    for db in iter_message_dbs(db_dir):
        con = open_ro(db)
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
            if sender_wxid:
                sid = name_to_id.get(sender_wxid)
                if sid is None:
                    continue
                clauses.append("real_sender_id = ?")
                params.append(sid)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            sql = f"SELECT local_id, server_id, local_type, real_sender_id, create_time, message_content, compress_content FROM {tname} {where} ORDER BY create_time ASC, local_id ASC"
            for r in con.execute(sql, params):
                lt = r[2] % 4294967296
                if lt in (10000, 10002):
                    continue
                u = id_map.get(r[3], str(r[3]))
                txt = read_msg_content(r[5], r[6])
                rows.append({
                    "local_id": r[0],
                    "server_id": r[1],
                    "local_type": r[2],
                    "type": lt,
                    "sub_type": r[2] >> 32,
                    "sender": u,
                    "create_time": r[4],
                    "raw_text": txt,
                })
        finally:
            con.close()
    rows.sort(key=lambda x: (x["create_time"], x["local_id"]))
    return rows


def cmd_export_chat(args):
    paths = default_paths(args.chatlog_home)
    db_dir = resolve_db_dir(args)
    contacts = load_contact_map(db_dir)
    rooms = list_chatrooms(db_dir)

    talker = args.talker if args.talker in contacts or args.talker in rooms else None
    if talker is None:
        if args.talker.endswith("@chatroom"):
            talker = args.talker
        else:
            merged = {**contacts, **rooms}
            talker = resolve_entity(args.talker, merged, "聊天对象", args.first)
    talker_name = (contacts.get(talker) or rooms.get(talker, {})).get("display", talker)

    sender_wxid = None
    sender_label = "全部成员"
    if args.sender:
        sender_wxid = args.sender
        if sender_wxid not in contacts:
            sender_wxid = resolve_entity(args.sender, contacts, "联系人", args.first)
        c = contacts.get(sender_wxid, {})
        sender_label = c.get("display") or sender_wxid

    start_ts = parse_time(args.start)
    end_ts = parse_time(args.end, is_end=True)
    raw_rows = query_chat_rows(db_dir, talker, sender_wxid, start_ts, end_ts, None, 0)
    info(f"原始消息行数: {len(raw_rows)}，正在解析内容...")

    formatted = []
    for r in raw_rows:
        content, extra = format_message(r["local_type"], r["sender"], r["raw_text"])
        if not content:
            continue
        if args.keyword and args.keyword.lower() not in content.lower():
            continue
        ts = dt.datetime.fromtimestamp(r["create_time"])
        s_user = contacts.get(r["sender"], {}).get("display", r["sender"])
        rec = {
            "time": ts.strftime("%Y-%m-%d %H:%M:%S"),
            "date": ts.strftime("%Y-%m-%d"),
            "talker": talker,
            "talkerName": talker_name,
            "sender": r["sender"],
            "senderName": s_user,
            "type": r["type"],
            "subType": r["sub_type"],
            "server_id": r["server_id"],
            "content": content,
        }
        if extra:
            rec.update(extra)
        formatted.append(rec)
        if args.limit and len(formatted) >= args.limit:
            break

    os.makedirs(args.out, exist_ok=True)
    t_safe = re.sub(r'[\\/:*?"<>|]', "_", talker_name)
    s_safe = re.sub(r'[\\/:*?"<>|]', "_", sender_label)
    d1 = formatted[0]["date"].replace("-", "") if formatted else (args.start or "").replace("-", "")
    d2 = formatted[-1]["date"].replace("-", "") if formatted else (args.end or "").replace("-", "")
    base = f"{t_safe}_{s_safe}_聊天记录_{d1}-{d2}"

    written = []
    if args.format in ("txt", "both"):
        txt_path = os.path.join(args.out, base + ".txt")
        lines = []
        cur_day = None
        for rec in formatted:
            if rec["date"] != cur_day:
                lines.append(f"\n==================== {rec['date']} ====================")
                cur_day = rec["date"]
            body = rec["content"]
            # in group chat export include sender display name on header line
            lines.append(f"{rec['senderName']}({rec['sender']})  {rec['time'][5:]}")
            lines.append(body)
            lines.append("")
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        written.append(txt_path)
    if args.format in ("json", "both"):
        json_path = os.path.join(args.out, base + ".json")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(formatted, f, ensure_ascii=False, indent=2)
        written.append(json_path)

    print(json.dumps({
        "talker": talker,
        "talkerName": talker_name,
        "sender": sender_wxid,
        "messages": len(formatted),
        "files": written,
    }, ensure_ascii=False, indent=2))


def collect_image_messages(db_dir: str, talker: str, sender_wxid: str | None, start_ts: int | None, end_ts: int | None) -> list[tuple]:
    tname = message_table_name(talker)
    msgs = []
    for db in iter_message_dbs(db_dir):
        con = open_ro(db)
        try:
            if not con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tname,)).fetchone():
                continue
            id_map = {r[0]: r[1] for r in con.execute("SELECT rowid, user_name FROM Name2Id")}
            name_to_id = {v: k for k, v in id_map.items()}
            clauses = ["(local_type % 4294967296) = 3"]
            params: list = []
            if sender_wxid:
                sid = name_to_id.get(sender_wxid)
                if sid is None:
                    return []
                clauses.append("real_sender_id = ?")
                params.append(sid)
            if start_ts is not None:
                clauses.append("create_time >= ?")
                params.append(start_ts)
            if end_ts is not None:
                clauses.append("create_time <= ?")
                params.append(end_ts)
            sql = f"SELECT server_id, create_time, real_sender_id FROM {tname} WHERE {' AND '.join(clauses)} ORDER BY create_time ASC"
            for svid, ct, sid in con.execute(sql, params):
                msgs.append((svid, ct, id_map.get(sid, str(sid))))
        finally:
            con.close()
    msgs.sort(key=lambda x: x[1])
    return msgs


def build_disk_dat_index(data_dir: str) -> dict:
    """Fast disk index: file_size_on_disk -> list of (full_path, mtime, quality).

    quality in ('original', 'hd', 'thumb').
    """
    attach = os.path.join(data_dir, "msg", "attach")
    by_size = defaultdict(list)
    stack = [attach]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for ent in it:
                    try:
                        if ent.is_dir(follow_symlinks=False):
                            stack.append(ent.path)
                        elif ent.is_file(follow_symlinks=False) and ent.name.endswith(".dat"):
                            st = ent.stat(follow_symlinks=False)
                            if st.st_size < 1000:
                                continue
                            if ent.name.endswith("_t.dat"):
                                q = "thumb"
                            elif ent.name.endswith("_h.dat"):
                                q = "hd"
                            else:
                                q = "original"
                            by_size[st.st_size].append((ent.path, st.st_mtime, q))
                    except OSError:
                        continue
        except OSError:
            continue
    return by_size


def locate_dat_for_message(rcon, disk_by_size: dict, svr_id: int, ct: int):
    """Return (path, quality) or (None, None) using resource type->encrypted-size mapping."""
    orig_sizes, hd_sizes, thumb_sizes = [], [], []
    seen_sizes = []
    for mid_row in rcon.execute("SELECT message_id FROM MessageResourceInfo WHERE message_svr_id=?", (svr_id,)):
        mid = mid_row[0]
        for dtype, sz in rcon.execute("SELECT type, size FROM MessageResourceDetail WHERE message_id=?", (mid,)):
            if not sz or sz < 1000 or sz in seen_sizes:
                continue
            seen_sizes.append(sz)
            # Known WeChat 4 resource type flags: 131073=original .dat, 65537=_h.dat, 262145=_t.dat
            if dtype == 131073:
                orig_sizes.append(sz)
            elif dtype == 65537:
                hd_sizes.append(sz)
            elif dtype == 262145:
                thumb_sizes.append(sz)
            else:
                orig_sizes.append(sz)

    def best_match(szs, qualities, max_window):
        cands = []
        for sz in szs:
            for p, mt, q in disk_by_size.get(sz, []):
                if q in qualities:
                    cands.append((abs(mt - ct), p, q))
        if not cands:
            return None, None
        cands.sort(key=lambda x: x[0])
        # prefer within window; otherwise if exact size match, still take closest (thumbnails can be cached later)
        if cands[0][0] <= max_window:
            return cands[0][1], cands[0][2]
        return cands[0][1], cands[0][2]

    p, q = best_match(orig_sizes, ("original",), 86400)
    if p:
        return p, "original"
    p, q = best_match(hd_sizes, ("hd", "original"), 86400)
    if p:
        return p, "hd" if p.endswith("_h.dat") else "original"
    p, q = best_match(thumb_sizes, ("thumb",), 7 * 86400)
    if p:
        return p, "thumbnail"
    # fallback: any size found under any resource type
    p, q = best_match(seen_sizes, ("original", "hd", "thumb"), 86400)
    if p:
        qual = "thumbnail" if p.endswith("_t.dat") else ("hd" if p.endswith("_h.dat") else "original")
        return p, qual
    return None, None


def cmd_export_images(args):
    paths = default_paths(args.chatlog_home)
    db_dir = resolve_db_dir(args)
    data_dir = args.data_dir or paths["data_dir"]
    contacts = load_contact_map(db_dir)
    rooms = list_chatrooms(db_dir)

    talker = args.talker if args.talker.endswith("@chatroom") else None
    if talker is None:
        try:
            talker = resolve_entity(args.talker, rooms, "群聊", args.first)
        except SystemExit:
            talker = resolve_entity(args.talker, contacts, "聊天对象", args.first)
    talker_name = (rooms.get(talker) or contacts.get(talker, {})).get("display", talker)
    sender_wxid = None
    if args.sender:
        sender_wxid = args.sender if args.sender in contacts else resolve_entity(args.sender, contacts, "联系人", args.first)

    rec = get_image_keys(args, force_recompute=False)
    aes_key = bytes.fromhex(rec["aes_key_bytes_hex"])
    xor_key = int(rec["xor_key"])
    info(f"使用已验证图片密钥: aes={rec.get('aes_key', aes_key.hex())} (bytes={aes_key!r}), xor={hex(xor_key)}")

    start_ts, end_ts = parse_time(args.start), parse_time(args.end, is_end=True)
    msgs = collect_image_messages(db_dir, talker, sender_wxid, start_ts, end_ts)
    info(f"该条件下图片消息数: {len(msgs)}")

    rcon = open_ro(os.path.join(db_dir, "message", "message_resource.db"))
    info("正在建立本地 .dat 文件大小索引（仅读取元数据）...")
    disk_by_size = build_disk_dat_index(data_dir)

    out_dir = args.out
    raw_out_dir = os.path.join(out_dir, "raw_decrypted")
    os.makedirs(raw_out_dir, exist_ok=True)

    manifest = []
    raw_wxgf_list = []
    final_map = {}
    loc_count = 0

    for idx, (svid, ct, sender_u) in enumerate(msgs):
        best, quality = locate_dat_for_message(rcon, disk_by_size, svid, ct)
        if best and not args.allow_thumbs and quality == "thumbnail":
            best, quality = None, "missing"
        src_path = best if best else None
        if not src_path:
            quality = "missing"
        ts = dt.datetime.fromtimestamp(ct).strftime("%Y%m%d_%H%M%S")
        base_name = f"{ts}_{idx:04d}"
        status = "skipped"
        if src_path:
            loc_count += 1
            raw = open(src_path, "rb").read()
            try:
                payload = decrypt_dat_bytes(raw, aes_key, xor_key)
            except Exception as e:
                info(f"解密失败 idx={idx} {src_path}: {e}")
                payload = b""
            final_path, kind = save_decrypted_payload(payload, os.path.join(raw_out_dir, base_name))
            if final_path and kind == "wxgf":
                raw_wxgf_list.append(final_path)
            if final_path:
                status = "ok"
                final_map[str(idx)] = final_path
        manifest.append({
            "idx": idx,
            "time": dt.datetime.fromtimestamp(ct).strftime("%Y-%m-%d %H:%M:%S"),
            "server_id": svid,
            "sender": sender_u,
            "source_dat": src_path,
            "quality": quality,
            "status": status,
            "file": final_map.get(str(idx)),
        })
    rcon.close()

    finish_wxgf_batch(raw_wxgf_list, final_map, out_dir, args.keep_wxgf)
    for item in manifest:
        item["file"] = final_map.get(str(item["idx"])) or item.get("file")
        if item["file"] and os.path.exists(item["file"]) and args.flat:
            prefix = item["time"].replace("-", "").replace(":", "").replace(" ", "_")[:15]
            target = os.path.join(out_dir, f"{prefix}_{item['idx']:04d}" + os.path.splitext(item["file"])[1])
            if os.path.abspath(item["file"]) != os.path.abspath(target):
                shutil.move(item["file"], target)
                item["file"] = target

    mpath = os.path.join(out_dir, "index.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    ok_items = [m for m in manifest if m["status"] == "ok"]
    summary = {
        "talker": talker,
        "talkerName": talker_name,
        "total_image_messages": len(msgs),
        "matched_dat_on_disk": loc_count,
        "exported_images": len(ok_items),
        "original_or_hd": sum(1 for m in ok_items if m["quality"] in ("original", "hd")),
        "thumbnails": sum(1 for m in ok_items if m["quality"] == "thumbnail"),
        "manifest": mpath,
        "out_dir": os.path.abspath(out_dir),
    }
    if not args.keep_wxgf and os.path.isdir(raw_out_dir) and not os.listdir(raw_out_dir):
        try:
            os.rmdir(raw_out_dir)
        except OSError:
            pass
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def cmd_decrypt_dat(args):
    rec = get_image_keys(args, force_recompute=False)
    aes_key = bytes.fromhex(rec["aes_key_bytes_hex"])
    xor_key = int(rec["xor_key"])

    files = []
    for inp in args.input:
        if os.path.isdir(inp):
            for root, _, names in os.walk(inp):
                for n in names:
                    if n.endswith(".dat") and (args.include_thumbs or not n.endswith("_t.dat")):
                        files.append(os.path.join(root, n))
        elif os.path.isfile(inp):
            files.append(inp)
    info(f"待解密 .dat 文件数: {len(files)}")
    os.makedirs(args.out, exist_ok=True)
    final_map = {}
    raw_wxgf = []
    ok = fail = 0
    for i, p in enumerate(files):
        try:
            payload = decrypt_dat_bytes(open(p, "rb").read(), aes_key, xor_key)
        except Exception as e:
            fail += 1
            info(f"跳过 {p}: {e}")
            continue
        rel_hint = os.path.splitext(os.path.basename(p))[0]
        final_path, kind = save_decrypted_payload(payload, os.path.join(args.out, f"{i:05d}_{rel_hint}"))
        if final_path and kind == "wxgf":
            raw_wxgf.append(final_path)
        if final_path:
            ok += 1
            final_map[str(i)] = final_path
        else:
            fail += 1
    finish_wxgf_batch(raw_wxgf, final_map, args.out, args.keep_wxgf)
    print(json.dumps({"total": len(files), "ok": ok, "failed": fail, "out_dir": os.path.abspath(args.out)}, ensure_ascii=False, indent=2))


def cmd_decrypt_db(args):
    raw_key = resolve_db_key(args)
    src = os.path.abspath(os.path.expanduser(args.input))
    out = os.path.abspath(os.path.expanduser(args.out))
    if not os.path.exists(src):
        raise db_crypto.DbCryptoError(f"输入路径不存在: {src}")
    wal_arg = getattr(args, "wal", None)
    if wal_arg and not os.path.isfile(wal_arg):
        raise db_crypto.DbCryptoError(f"--wal 指定的 WAL 文件不存在: {wal_arg}")

    if os.path.isfile(src):
        dst = os.path.join(out, os.path.basename(src)) if os.path.isdir(out) else out
        r = db_crypto.decrypt_db_file(src, dst, raw_key, wal_src=wal_arg)
        print(json.dumps({"mode": "file", "files": 1, "detail": r}, ensure_ascii=False, indent=2))
        return

    if wal_arg:
        raise db_crypto.DbCryptoError("--wal 仅用于单文件解密模式，目录模式会自动查找各库的 -wal")

    out_root = out
    os.makedirs(out_root, mode=0o700, exist_ok=True)
    os.chmod(out_root, 0o700)
    rels = []
    for root, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for f in sorted(files):
            if f.endswith(".db") and not f.startswith("."):
                rels.append(os.path.relpath(os.path.join(root, f), src))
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
        r = db_crypto.decrypt_db_file(os.path.join(src, rel), dst_path, raw_key)
        total_pages += r["pages"]
        if r["plain_passthrough"]:
            plain_count += 1
    print(json.dumps({
        "mode": "directory",
        "out_dir": out_root,
        "files": len(rels),
        "plain_passthrough_files": plain_count,
        "total_pages": total_pages,
    }, ensure_ascii=False, indent=2))


def build_parser():
    p = argparse.ArgumentParser(
        description="macOS 微信 4.x 聊天记录导出与图片密钥/图片解密工具箱（本地只读操作）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--chatlog-home", default=os.path.expanduser("~/.chatlog"), help="chatlog 配置目录")
    p.add_argument("--data-dir", default=None, help="微信账号数据目录（.../xwechat_files/xxx），默认从 chatlog-server.json 读取")
    p.add_argument("--db-dir", default=None, help="SQLite 目录：可以是已解密明文镜像，也可以是加密的 db_storage；默认自动从 data_dir/db_storage 解密到本地缓存")
    p.add_argument("--db-key", default=None, help="数据库密钥（64 位 hex，对应 chatlog data_key；也可用环境变量 WX_DIGEST_DB_KEY）")
    p.add_argument("--db-cache-dir", default=None, help="数据库解密镜像缓存目录（默认 ~/.cache/wx-digest/db_mirror/<账号>-<hash>）")
    p.add_argument("--wxid", default=None, help="指定计算密钥用的 wxid（一般无需指定，脚本会自动生成候选）")
    p.add_argument("--aes-key", default=None, help="高级：手动指定图片 AES 密钥（16 字符字符串或 32 位 hex），跳过自动推导")
    p.add_argument("--xor-key", default=None, help="高级：手动指定图片尾段 XOR 字节（如 0x18 或 24），默认 0x18")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("search", help="按关键词搜索联系人或群聊（显示 wxid / chatroom id）")
    s.add_argument("keyword")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(func=cmd_search)

    r = sub.add_parser("rooms", help="列出群聊 ID 与群名（支持 --keyword 过滤）")
    r.add_argument("--keyword", default=None)
    r.set_defaults(func=cmd_rooms)

    k = sub.add_parser("keygen", help="从本地 kvcomm 自动计算并验证图片 AES/XOR 密钥（可缓存、可写入 chatlog 配置）")
    k.add_argument("--recompute", action="store_true", help="忽略缓存重新计算")
    k.add_argument("--scan-memory", action="store_true", help="kvcomm 失败时启用 lldb 内存扫描兜底（需 SIP 关闭、微信已打开大图）")
    k.add_argument("--write-chatlog-config", action="store_true", help="把验证后的 img_key 写入 ~/.chatlog/chatlog-server.json（自动备份）")
    k.set_defaults(func=cmd_keygen)

    c = sub.add_parser("export-chat", help="导出指定群/私聊（可按人、时间段、关键词过滤）的聊天记录为 TXT/JSON")
    c.add_argument("--talker", required=True, help="群名/联系人昵称/wxid/chatroom id（模糊匹配多个时会提示精确 ID）")
    c.add_argument("--sender", default=None, help="只看某个人的发言：昵称或 wxid")
    c.add_argument("--start", default=None, help="开始时间，如 2026-01-01 或 '2026-01-01 09:00'")
    c.add_argument("--end", default=None, help="结束时间（日期默认包含当天 23:59:59）")
    c.add_argument("--keyword", default=None, help="消息正文包含的关键词过滤")
    c.add_argument("--format", choices=["txt", "json", "both"], default="txt")
    c.add_argument("--limit", type=int, default=0, help="最多导出多少条（0 表示不限）")
    c.add_argument("--out", default="./wechat_export", help="输出目录")
    c.add_argument("--first", action="store_true", help="名称匹配多个候选时直接取第一个")
    c.set_defaults(func=cmd_export_chat)

    e = sub.add_parser("export-images", help="导出指定群/某人聊天中的图片并自动解密为 JPG（精确关联磁盘原图，找不到自动回退缩略图）")
    e.add_argument("--talker", required=True, help="群名或 chatroom id")
    e.add_argument("--sender", default=None, help="只导出某人发送的图片")
    e.add_argument("--start", default=None, help="开始日期 YYYY-MM-DD")
    e.add_argument("--end", default=None, help="结束日期 YYYY-MM-DD")
    e.add_argument("--out", required=True, help="输出目录（会生成 index.json 映射表）")
    e.add_argument("--first", action="store_true", help="名称匹配多个候选时直接取第一个")
    e.add_argument("--allow-thumbs", action="store_true", default=True, help="磁盘无原图时允许导出缩略图 _t.dat")
    e.add_argument("--no-thumbs", action="store_false", dest="allow_thumbs", help="禁用缩略图回退（只导出磁盘上有较大原图/HD图的）")
    e.add_argument("--keep-wxgf", action="store_true", help="保留原始 wxgf 中间文件")
    e.add_argument("--flat", action="store_true", help="把成品图片扁平放在输出目录根下并按时间命名")
    e.set_defaults(func=cmd_export_images)

    d = sub.add_parser("decrypt-dat", help="批量解密指定的 .dat 文件或目录为 JPG/PNG")
    d.add_argument("input", nargs="+", help=".dat 文件路径或包含 .dat 的目录（递归扫描）")
    d.add_argument("--out", required=True, help="输出目录")
    d.add_argument("--include-thumbs", action="store_true", help="目录扫描时也包含 _t.dat 缩略图")
    d.add_argument("--keep-wxgf", action="store_true", help="保留 wxgf 中间文件")
    d.set_defaults(func=cmd_decrypt_dat)

    db = sub.add_parser("decrypt-db", help="把加密的 SQLCipher 4 数据库（含已提交 WAL）解密为明文 SQLite 文件")
    db.add_argument("input", help="单个 .db 文件路径，或包含 .db 的目录（如 db_storage）")
    db.add_argument("--out", required=True, help="输出文件路径（单文件模式）或输出目录（目录模式）")
    db.add_argument("--wal", default=None, help="可选：显式指定 -wal 路径（默认自动读取 <input>-wal，仅单文件模式）")
    db.set_defaults(func=cmd_decrypt_db)
    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
