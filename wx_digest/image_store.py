"""Decrypt WeChat `.dat` images and own the image-output lifecycle.

This module concentrates the key-fetch → locate → decrypt → save → wxgf-convert
loop shared by `digest`, `export-images`, and `decrypt-dat`. Image lookup prefers
exact resource MD5 (`packed_info` → `hardlink.db` / `msg/attach/<md5(chat)>/...`)
and falls back to resource-detail size tiers + mtime proximity. Callers receive
structured `ImageExportItem` results and never handle raw wxgf staging internals.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import db_source
from .console import info

V4_FORMAT1_MAGIC = b"\x07\x08\x56\x31"
V4_FORMAT2_MAGIC = b"\x07\x08\x56\x32"
V4_FORMAT1_FIXED_KEY = b"cfcd208495d565ef"
PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(PACKAGE_DIR)

_PACKED_MD5_MARKER = b"\x12\x22\x0a\x20"
_HEX32_RE = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")


class ImageExportError(RuntimeError):
    pass


@dataclass
class ImageExportItem:
    idx: int
    msg_key: tuple[str, int] | None
    local_id: int | None
    time: str
    server_id: int
    sender: str
    source_dat: str | None
    quality: str
    status: str
    file: str | None = None
    rel_file: str | None = None


def _wxdat_paths() -> tuple[str, str]:
    helper_dir = os.environ.get("WXDAT_HELPER_DIR") or os.path.join(REPO_ROOT, "helper")
    helper_bin = os.environ.get("WXDAT_HELPER_BIN") or os.path.join(REPO_ROOT, "bin", "wxdat")
    return helper_dir, helper_bin


_AES_ECB_DECRYPT = None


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
    except ImportError as e:
        raise ImageExportError("缺少 AES 库：请运行 pip3 install pycryptodome 或 pip3 install cryptography") from e


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    global _AES_ECB_DECRYPT
    if _AES_ECB_DECRYPT is None:
        _AES_ECB_DECRYPT = _aes_backend()
    return _AES_ECB_DECRYPT(key, data)


def is_v4_format2(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            h = f.read(4)
        return h == V4_FORMAT2_MAGIC
    except OSError:
        return False


def _legacy_xor_key(data: bytes) -> int | None:
    """从已知图片 magic 头反推 legacy 单字节 XOR 密钥（无 15 字节头）。"""
    if len(data) < 4:
        return None
    for magic in (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"wxgf", b"RIFF", b"BM"):
        m = magic[0] ^ data[0]
        if len(magic) == 2 and (data[1] ^ m) == magic[1]:
            return m
        if len(magic) >= 3 and (data[1] ^ m) == magic[1] and (data[2] ^ m) == magic[2]:
            return m
    return None


def decrypt_legacy_xor(data: bytes, xor_key: int | None = None) -> bytes:
    k = xor_key if xor_key is not None else _legacy_xor_key(data)
    if k is None:
        raise ValueError("无法识别 legacy XOR .dat 的图片文件头")
    return bytes(b ^ (k & 0xFF) for b in data)


def decrypt_dat_bytes(data: bytes, aes_key: bytes, xor_key: int, *, allow_legacy_xor: bool = False) -> bytes:
    if len(data) >= 15 and data[:4] in (V4_FORMAT1_MAGIC, V4_FORMAT2_MAGIC):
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
            n = len(t)
            mask = int.from_bytes(bytes([xor_key & 0xFF]) * n, "big")
            tail = (int.from_bytes(t, "big") ^ mask).to_bytes(n, "big")
        return dec_aes + mid + tail
    if allow_legacy_xor and len(data) >= 4:
        return decrypt_legacy_xor(data, xor_key=None)
    raise ValueError("不是微信 V4 dat 图片格式（07085631/07085632）")


def image_kind(b: bytes) -> str:
    if b.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if b.startswith(b"\x89PNG"):
        return "png"
    if b.startswith(b"wxgf"):
        return "wxgf"
    if b.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(b) >= 12 and b[:4] == b"RIFF" and b[8:12] == b"WEBP":
        return "webp"
    if b.startswith(b"BM"):
        return "bmp"
    return ""


def quality_from_filename(path: str) -> str:
    name = os.path.basename(path)
    if name.endswith("_t.dat"):
        return "thumbnail"
    if name.endswith("_h.dat"):
        return "hd"
    return "original"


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


def build_disk_dat_index(data_dir: str) -> dict:
    """Fast disk index: file_size_on_disk -> list of (full_path, mtime, quality)."""
    attach = os.path.join(data_dir, "msg", "attach")
    by_size = {}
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
                            by_size.setdefault(st.st_size, []).append((ent.path, st.st_mtime, quality_from_filename(ent.name)))
                    except OSError:
                        continue
        except OSError:
            continue
    return by_size


class _LazyDiskSizeIndex:
    """只在精确路径查找失败时才遍历 msg/attach 建 size 索引。"""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self._by_size: dict | None = None

    def get(self, size: int) -> list:
        if self._by_size is None:
            self._by_size = build_disk_dat_index(self.data_dir)
        return self._by_size.get(size, [])


def extract_md5_from_packed_info(blob: bytes | None) -> str | None:
    if not blob or not isinstance(blob, (bytes, bytearray)):
        return None
    raw = bytes(blob)
    pos = raw.find(_PACKED_MD5_MARKER)
    if pos >= 0:
        start = pos + len(_PACKED_MD5_MARKER)
        chunk = raw[start : start + 32]
        if len(chunk) == 32 and all(chr(c) in "0123456789abcdefABCDEF" for c in chunk):
            return chunk.decode("ascii").lower()
    m = _HEX32_RE.search(raw)
    return m.group(0).decode("ascii").lower() if m else None


def _cols(con: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {r[1] for r in con.execute(f'PRAGMA table_info("{table}")')}
    except sqlite3.Error:
        return set()


def _extract_filename_from_packed_info(blob: bytes | None) -> str | None:
    if not blob:
        return None
    m = re.search(rb"([^\x00-\x1f/\\:\*\?\"<>|]{1,180}\.(?:pdf|docx?|xlsx?|pptx?|zip|mp4|mov|txt|csv|jpg|png|dat))\b", bytes(blob), re.I)
    if m:
        try:
            return m.group(1).decode("utf-8")
        except UnicodeDecodeError:
            return None
    return None


def _month_names_around(unix_ts: int) -> list[str]:
    """精确的上月/当月/下月 `YYYY-MM`（避免 ±31 天跨月跳月）。"""
    d = dt.datetime.fromtimestamp(unix_ts)
    idx = d.year * 12 + (d.month - 1)
    out = []
    for delta in (-1, 0, 1):
        y, m = divmod(idx + delta, 12)
        out.append(f"{y:04d}-{m + 1:02d}")
    return out


class ResourceIndex:
    """Reads message_resource.db + hardlink.db read-only to locate exact image files."""

    def __init__(self, rcon: sqlite3.Connection, data_dir: str, db_dir: str | None):
        self.rcon = rcon
        self.data_dir = data_dir
        self.attach_root = os.path.join(data_dir, "msg", "attach")
        self.info_cols = _cols(rcon, "MessageResourceInfo")
        self.detail_cols = _cols(rcon, "MessageResourceDetail")
        c2id_cols = _cols(rcon, "ChatName2Id")
        self.has_chat_map = bool(c2id_cols) and "user_name" in c2id_cols
        self.chat_id_col = "id" if "id" in c2id_cols else "rowid"
        self._chat_id_cache: dict[str, int | None] = {}
        self.db_dir = db_dir
        self._hcon: sqlite3.Connection | None = None
        self._hcon_tried = False
        self._hcache: dict[str, list[str]] = {}

    def close(self) -> None:
        if self._hcon is not None:
            try:
                self._hcon.close()
            except sqlite3.Error:
                pass
            self._hcon = None
        try:
            self.rcon.close()
        except sqlite3.Error:
            pass

    def _chat_id(self, talker: str) -> int | None:
        if not self.has_chat_map or "chat_id" not in self.info_cols:
            return None
        if talker in self._chat_id_cache:
            return self._chat_id_cache[talker]
        cid = None
        try:
            row = self.rcon.execute(
                f"SELECT {self.chat_id_col} FROM ChatName2Id WHERE user_name = ? LIMIT 1", (talker,)
            ).fetchone()
            if row:
                cid = int(row[0])
        except sqlite3.Error:
            cid = None
        self._chat_id_cache[talker] = cid
        return cid

    def resource_md5(
        self,
        *,
        talker: str | None,
        local_id: int | None,
        create_time: int,
        svr_id: int,
        lo32_type: int = 3,
    ) -> str:
        if "packed_info" not in self.info_cols:
            return ""
        has_type = "message_local_type" in self.info_cols
        has_ct = "message_create_time" in self.info_cols
        has_cid_col = "chat_id" in self.info_cols

        def run_query(where: list[str], params: list) -> list:
            sql = "SELECT packed_info FROM MessageResourceInfo WHERE " + " AND ".join(where)
            if has_ct:
                sql += " ORDER BY ABS(message_create_time - ?) LIMIT 10"
                params = params + [create_time]
            else:
                sql += " ORDER BY rowid DESC LIMIT 10"
            return list(self.rcon.execute(sql, tuple(params)))

        try:
            cid = self._chat_id(talker) if talker else None
            rows: list = []
            # 1) 最精确：本聊天 + local_id (+ 消息类型)，按时间接近度排序
            if cid is not None and local_id is not None and "message_local_id" in self.info_cols:
                where = ["chat_id = ?", "message_local_id = ?"]
                params: list = [cid, local_id]
                if has_type:
                    where.append("(message_local_type = ? OR message_local_type % 4294967296 = ?)")
                    params.extend([lo32_type, lo32_type])
                rows = run_query(where, params)

            # 2) 兜底：仅当 server_id 为有效非零正整数（排除未同步消息的 server_id=0！）
            if not rows and "message_svr_id" in self.info_cols and svr_id is not None and int(svr_id) > 0:
                where = ["message_svr_id = ?"]
                params = [int(svr_id)]
                if cid is not None and has_cid_col:
                    where.append("chat_id = ?")
                    params.append(cid)
                if has_type:
                    where.append("(message_local_type = ? OR message_local_type % 4294967296 = ?)")
                    params.extend([lo32_type, lo32_type])
                rows = run_query(where, params)

            for r in rows:
                md5 = extract_md5_from_packed_info(r[0])
                if md5:
                    return md5
        except sqlite3.Error:
            pass
        return ""

    def _ensure_hcon(self) -> sqlite3.Connection | None:
        if self._hcon is not None:
            return self._hcon
        if self._hcon_tried:
            return None
        self._hcon_tried = True
        hpath = os.path.join(self.db_dir, "hardlink", "hardlink.db") if self.db_dir else ""
        if hpath and os.path.isfile(hpath):
            try:
                self._hcon = db_source.open_ro(hpath)
            except (OSError, sqlite3.Error):
                self._hcon = None
        return self._hcon

    def hardlink_paths_for(self, md5: str) -> list[str]:
        """按 md5 定向查询 hardlink（带索引的 WHERE 查询，只缓存查过的 md5）。"""
        key = (md5 or "").strip().lower()
        if not key:
            return []
        if key in self._hcache:
            return self._hcache[key]

        out: list[str] = []
        hcon = self._ensure_hcon()
        if hcon is not None:
            try:
                cols = _cols(hcon, "image_hardlink_info_v4")
                d2_cols = _cols(hcon, "dir2id")
                has_dir2id = "username" in d2_cols
                if "md5" in cols and "file_name" in cols:
                    if has_dir2id and {"dir1", "dir2"} <= cols:
                        sql = (
                            "SELECT h.file_name, COALESCE(d1.username, ''), COALESCE(d2.username, '') "
                            "FROM image_hardlink_info_v4 h "
                            "LEFT JOIN dir2id d1 ON d1.rowid = h.dir1 "
                            "LEFT JOIN dir2id d2 ON d2.rowid = h.dir2 "
                            "WHERE h.md5 IN (?, ?) ORDER BY h.rowid DESC LIMIT 20"
                        )
                        rows = hcon.execute(sql, (key, key.upper())).fetchall()
                    else:
                        sql = "SELECT file_name FROM image_hardlink_info_v4 WHERE md5 IN (?, ?) ORDER BY rowid DESC LIMIT 20"
                        rows = [(r[0], "", "") for r in hcon.execute(sql, (key, key.upper())).fetchall()]
                    for fname, d1, d2 in rows:
                        fname = fname or ""
                        if not fname:
                            continue
                        candidates: list[str] = []
                        if "/" in fname or "\\" in fname:
                            rel = fname.replace("\\", "/").lstrip("/")
                            candidates.append(os.path.normpath(os.path.join(self.attach_root, rel)))
                        else:
                            if d1 and d2:
                                candidates.append(os.path.join(self.attach_root, d1, d2, "Img", fname))
                                candidates.append(os.path.join(self.attach_root, d1, d2, fname))
                            if d1:
                                candidates.append(os.path.join(self.attach_root, d1, "Img", fname))
                                candidates.append(os.path.join(self.attach_root, d1, fname))
                        if not fname.endswith(".dat"):
                            candidates = candidates + [p + ".dat" for p in candidates]
                        for p in candidates:
                            if p not in out:
                                out.append(p)
            except sqlite3.Error:
                out = []
        self._hcache[key] = out
        return out

    def exact_candidates(
        self,
        *,
        talker: str | None,
        local_id: int | None,
        create_time: int,
        svr_id: int,
        lo32_type: int = 3,
    ) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        seen: set[str] = set()

        def add(path: str):
            ap = os.path.abspath(path)
            if ap not in seen and os.path.isfile(ap):
                seen.add(ap)
                out.append((ap, quality_from_filename(ap)))

        md5 = self.resource_md5(
            talker=talker, local_id=local_id, create_time=create_time, svr_id=svr_id, lo32_type=lo32_type
        )
        if md5:
            for p in self.hardlink_paths_for(md5):
                add(p)
            if talker:
                chat_hash = hashlib.md5(talker.encode("utf-8")).hexdigest()
                chat_dir = os.path.join(self.attach_root, chat_hash)
                if os.path.isdir(chat_dir):
                    month_names = _month_names_around(create_time)
                    try:
                        others = sorted(
                            n for n in os.listdir(chat_dir)
                            if n not in month_names and os.path.isdir(os.path.join(chat_dir, n, "Img"))
                        )
                    except OSError:
                        others = []
                    for ym in month_names + others:
                        img_dir = os.path.join(chat_dir, ym, "Img")
                        for suffix in ("", "_h", "_t"):
                            add(os.path.join(img_dir, f"{md5}{suffix}.dat"))
        return out

    def size_candidates(
        self,
        svr_id: int,
        ct: int,
        disk_index: _LazyDiskSizeIndex,
        *,
        talker: str | None = None,
        local_id: int | None = None,
    ) -> list[tuple[str, str]]:
        orig_sizes, hd_sizes, thumb_sizes = [], [], []
        seen_sizes = []
        if "size" not in self.detail_cols or "type" not in self.detail_cols:
            return []
        # 优先沿用原有的 message_id 关联；无结果时回退尝试 resource_id 关联
        join_keys = [k for k in ("message_id", "resource_id") if k in self.info_cols and k in self.detail_cols]
        if not join_keys:
            return []

        where: list[str] = []
        params: list = []
        cid = self._chat_id(talker) if talker else None
        if cid is not None and local_id is not None and "chat_id" in self.info_cols and "message_local_id" in self.info_cols:
            where = ["chat_id = ?", "message_local_id = ?"]
            params = [cid, local_id]
        elif svr_id is not None and int(svr_id) > 0 and "message_svr_id" in self.info_cols:
            where = ["message_svr_id = ?"]
            params = [int(svr_id)]
            if cid is not None and "chat_id" in self.info_cols:
                where.append("chat_id = ?")
                params.append(cid)
        else:
            # 严禁用 server_id=0 全表匹配到别人的图片资源
            return []

        select_cols = ", ".join(join_keys)
        try:
            mid_rows = list(
                self.rcon.execute(f"SELECT {select_cols} FROM MessageResourceInfo WHERE {' AND '.join(where)}", tuple(params))
            )
        except sqlite3.Error:
            mid_rows = []
        for mid_row in mid_rows:
            details = []
            for k, val in zip(join_keys, mid_row):
                if val is None:
                    continue
                try:
                    details = list(
                        self.rcon.execute(f"SELECT type, size FROM MessageResourceDetail WHERE {k}=?", (val,))
                    )
                except sqlite3.Error:
                    details = []
                if details:
                    break
            for dtype, sz in details:
                if not sz or sz < 1000 or sz in seen_sizes:
                    continue
                seen_sizes.append(sz)
                if dtype == 131073:
                    orig_sizes.append(sz)
                elif dtype == 65537:
                    hd_sizes.append(sz)
                elif dtype == 262145:
                    thumb_sizes.append(sz)
                else:
                    orig_sizes.append(sz)

        out: list[tuple[str, str]] = []
        seen_paths: set[str] = set()

        def collect(szs, allowed_qualities):
            cands = []
            for sz in szs:
                for p, mt, q in disk_index.get(sz):
                    if q in allowed_qualities:
                        cands.append((abs(mt - ct), p, quality_from_filename(p)))
            cands.sort(key=lambda x: x[0])
            return cands

        tiers = [
            collect(orig_sizes, ("original",)),
            collect(hd_sizes, ("hd", "original")),
            collect(thumb_sizes, ("thumb", "thumbnail")),
        ]
        for tier in tiers:
            for _diff, p, qual in tier:
                ap = os.path.abspath(p)
                if ap not in seen_paths:
                    seen_paths.add(ap)
                    out.append((ap, qual))
        if not out:
            # 仅当三个明确档位都没匹配到磁盘文件时，才按 seen_sizes 粗匹配，避免跨图片同尺寸误配
            for _diff, p, qual in collect(seen_sizes, ("original", "hd", "thumb", "thumbnail")):
                ap = os.path.abspath(p)
                if ap not in seen_paths:
                    seen_paths.add(ap)
                    out.append((ap, qual))
        return out

    @staticmethod
    def _filter_thumbs(cands: list[tuple[str, str]], allow_thumbs: bool) -> list[tuple[str, str]]:
        if not allow_thumbs:
            return [(p, q) for p, q in cands if q != "thumbnail"]
        return cands


def locate_dat_for_message(rcon, disk_by_size: dict, svr_id: int, ct: int):
    """兼容旧签名：返回单个最佳 `(path, quality)`（供外部直接调用）。"""
    idx = _LazyDiskSizeIndex("")
    idx._by_size = disk_by_size
    resource_idx = ResourceIndex(rcon, "", None)
    cands = resource_idx.size_candidates(svr_id, ct, idx)
    return cands[0] if cands else (None, None)


def _ensure_wxdat_helper() -> str:
    helper_dir, helper_bin = _wxdat_paths()
    if os.path.isfile(helper_bin) and os.access(helper_bin, os.X_OK):
        return helper_bin
    go_bin = shutil.which("go")
    if not go_bin:
        raise ImageExportError(f"缺少转换助手二进制 {helper_bin} 且系统找不到 go 命令来自动编译")
    os.makedirs(os.path.dirname(helper_bin), exist_ok=True)
    info(f"正在编译 wxgf 转换助手 -> {helper_bin}")
    r = subprocess.run(
        [go_bin, "build", "-o", helper_bin, "./cmd/wxdat"],
        cwd=helper_dir,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if r.returncode != 0:
        raise ImageExportError(f"编译 wxdat 失败:\n{r.stderr}")
    return helper_bin


def _convert_wxgf_files(wxgf_paths: list[str], out_dir: str, keep_wxgf: bool = False) -> dict[str, str]:
    if not wxgf_paths:
        return {}
    try:
        helper = _ensure_wxdat_helper()
    except ImageExportError as e:
        info(str(e))
        return {}
    env = dict(os.environ)
    if "FFMPEG_PATH" not in env:
        ff = shutil.which("ffmpeg") or ("/opt/homebrew/bin/ffmpeg" if os.path.exists("/opt/homebrew/bin/ffmpeg") else None)
        if ff:
            env["FFMPEG_PATH"] = ff
            env["PATH"] = os.path.dirname(ff) + ":" + env.get("PATH", "")
    os.makedirs(out_dir, exist_ok=True)
    mapping = {}
    for i in range(0, len(wxgf_paths), 30):
        batch = wxgf_paths[i : i + 30]
        try:
            r = subprocess.run([helper, out_dir] + batch, env=env, capture_output=True, timeout=180)
        except (OSError, subprocess.TimeoutExpired) as e:
            info(f"wxgf 转换助手执行异常: {e}")
            r = None
        if r is not None and r.returncode != 0:
            err_tail = (r.stderr or b"").decode("utf-8", errors="replace")[-300:]
            info(f"wxgf 转换助手返回非零状态: {err_tail}")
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


def _save_decrypted_payload(payload: bytes, out_path_base: str) -> tuple[str | None, str]:
    kind = image_kind(payload)
    if kind in ("jpg", "png", "gif", "webp", "bmp"):
        final_path = out_path_base + "." + kind
        os.makedirs(os.path.dirname(final_path), exist_ok=True)
        with open(final_path, "wb") as f:
            f.write(payload)
        os.chmod(final_path, 0o600)
        return final_path, kind
    if kind == "wxgf":
        os.makedirs(os.path.dirname(out_path_base), exist_ok=True)
        raw_w = out_path_base + ".wxgf"
        with open(raw_w, "wb") as f:
            f.write(payload)
        os.chmod(raw_w, 0o600)
        return raw_w, "wxgf"
    return None, kind


def _rmdir_if_empty(path: str) -> None:
    try:
        if os.path.isdir(path) and not os.listdir(path):
            os.rmdir(path)
    except OSError:
        pass


def _stage_images(
    db_dir: str,
    data_dir: str,
    image_rows: list[dict],
    aes_key: bytes,
    xor_key: int,
    *,
    staging_dir: str,
    conversion_dir: str,
    allow_thumbs: bool,
    keep_wxgf: bool,
) -> list[ImageExportItem]:
    os.makedirs(staging_dir, exist_ok=True)
    rpath = os.path.join(db_dir, "message", "message_resource.db")
    try:
        rcon = db_source.open_ro(rpath)
    except (OSError, sqlite3.Error):
        rcon = None

    if rcon is None:
        info("message_resource.db 未在镜像中（可能缺少对应密钥），本次图片标记为 missing，继续生成其余内容")
        return [
            ImageExportItem(
                idx=idx,
                msg_key=tuple(row["_key"]) if row.get("_key") is not None else None,
                local_id=row.get("localId"),
                time=dt.datetime.fromtimestamp(row["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
                server_id=row["serverId"],
                sender=row.get("sender", ""),
                source_dat=None,
                quality="missing",
                status="missing",
            )
            for idx, row in enumerate(image_rows)
        ]

    items: list[ImageExportItem] = []
    resource_idx = ResourceIndex(rcon, data_dir, db_dir)
    try:
        disk_index = _LazyDiskSizeIndex(data_dir)
        tried_by_idx: dict[int, set[str]] = {}
        for idx, row in enumerate(image_rows):
            svid, ct = row["serverId"], row["ts"]
            talker = row.get("talker")
            local_id = row.get("localId")
            lo32_type = int(row.get("type") or 3)
            ts_str = dt.datetime.fromtimestamp(ct).strftime("%Y%m%d_%H%M%S")
            base_name = f"{ts_str}_{idx:04d}"
            staged = None
            quality = "missing"
            src_used = None
            had_error = False
            cand_counter = 0
            candidates: list[tuple[str, str]] = []
            tried: set[str] = set()
            tried_by_idx[idx] = tried

            def _tiers():
                exact_cands = resource_idx._filter_thumbs(
                    resource_idx.exact_candidates(
                        talker=talker, local_id=local_id, create_time=ct, svr_id=svid, lo32_type=lo32_type
                    ),
                    allow_thumbs,
                )
                candidates.extend(exact_cands)
                yield exact_cands
                size_cands = resource_idx._filter_thumbs(
                    resource_idx.size_candidates(svid, ct, disk_index, talker=talker, local_id=local_id),
                    allow_thumbs,
                )
                candidates.extend(size_cands)
                yield size_cands

            for tier in _tiers():
                for src_path, qual in tier:
                    my_idx = cand_counter
                    cand_counter += 1
                    tried.add(src_path)
                    if src_used is None:
                        src_used = src_path
                    try:
                        payload = decrypt_dat_bytes(Path(src_path).read_bytes(), aes_key, xor_key)
                        cand_staged, _kind = _save_decrypted_payload(
                            payload, os.path.join(staging_dir, f"{base_name}_c{my_idx:02d}")
                        )
                    except Exception as e:  # noqa: BLE001
                        had_error = True
                        info(f"图片候选解密/解析未通过，尝试下一候选 idx={idx}: {type(e).__name__}")
                        continue
                    if not cand_staged:
                        had_error = True
                        continue
                    staged = cand_staged
                    quality = qual
                    src_used = src_path
                    break
                if staged:
                    break

            status = "skipped"
            if staged:
                status = "ok"
            elif candidates:
                status = "error" if had_error else "missing"
                quality = "missing"
                if src_used is None:
                    src_used = candidates[0][0]

            msg_key = tuple(row["_key"]) if row.get("_key") is not None else None
            items.append(
                ImageExportItem(
                    idx=idx,
                    msg_key=msg_key,
                    local_id=local_id,
                    time=dt.datetime.fromtimestamp(ct).strftime("%Y-%m-%d %H:%M:%S"),
                    server_id=svid,
                    sender=row.get("sender", ""),
                    source_dat=src_used,
                    quality=quality,
                    status=status,
                    file=staged,
                )
            )

        # 统一批量转换 wxgf；未转成 JPG/PNG 的再补试尚未尝试过的非 wxgf 候选（如 JPEG 缩略图）
        raw_wxgf = [it.file for it in items if it.file and it.file.endswith(".wxgf")]
        converted = _convert_wxgf_files(raw_wxgf, conversion_dir, keep_wxgf=keep_wxgf)
        for it in items:
            if it.file and it.file in converted:
                it.file = converted[it.file]
                os.chmod(it.file, 0o600)

        for it in items:
            is_unconverted_wxgf = bool(it.file and it.file.endswith(".wxgf"))
            if it.file and not is_unconverted_wxgf:
                continue
            failed_wxgf_path = it.file if is_unconverted_wxgf else None
            if failed_wxgf_path and os.path.exists(failed_wxgf_path) and not keep_wxgf:
                try:
                    os.remove(failed_wxgf_path)
                except OSError:
                    pass
            prev_status = it.status
            it.file = None
            it.status = "error" if prev_status == "ok" else (prev_status or "missing")
            it.quality = "missing"

            row = image_rows[it.idx]
            ts = row["ts"]
            tried = tried_by_idx.get(it.idx, set())
            fb_pool: list[tuple[str, str]] = []
            seen_fb: set[str] = set()
            for pool in (
                resource_idx.exact_candidates(
                    talker=row.get("talker"), local_id=it.local_id, create_time=ts, svr_id=it.server_id
                ),
                resource_idx.size_candidates(
                    it.server_id, ts, disk_index, talker=row.get("talker"), local_id=it.local_id
                ),
            ):
                for p, q in pool:
                    if p not in seen_fb:
                        seen_fb.add(p)
                        fb_pool.append((p, q))
            if not allow_thumbs:
                fb_pool = [(p, q) for p, q in fb_pool if q != "thumbnail"]

            ts_str = dt.datetime.fromtimestamp(ts).strftime("%Y%m%d_%H%M%S")
            base_name = f"{ts_str}_{it.idx:04d}_fb"
            for fb_idx, (src_path, qual) in enumerate(fb_pool):
                if src_path in tried:
                    continue
                try:
                    payload = decrypt_dat_bytes(Path(src_path).read_bytes(), aes_key, xor_key)
                    if image_kind(payload) == "wxgf":
                        continue  # 本轮 wxgf 无法转换，只找可直接查看的 JPG/PNG
                    cand_staged, _kind = _save_decrypted_payload(
                        payload, os.path.join(staging_dir, f"{base_name}_{fb_idx:02d}")
                    )
                except Exception:  # noqa: BLE001
                    continue
                if cand_staged:
                    it.file = cand_staged
                    it.quality = qual
                    it.status = "ok"
                    it.source_dat = src_path
                    break
        return items
    finally:
        resource_idx.close()


def export_for_digest(
    db_dir: str,
    data_dir: str,
    out_dir: str,
    image_rows: list[dict],
    aes_key: bytes,
    xor_key: int,
    *,
    allow_thumbs: bool = True,
    keep_wxgf: bool = False,
) -> list[ImageExportItem]:
    """Decrypt target image rows into `<out>/images/`; returns structured results.

    Callers attach `rel_file` / `quality` / `status` to their own rows by
    `msg_key`; this module does not mutate caller rows.
    """
    image_dir = os.path.join(out_dir, "images")
    staging_dir = os.path.join(image_dir, "_tmp")
    items = _stage_images(
        db_dir,
        data_dir,
        image_rows,
        aes_key,
        xor_key,
        staging_dir=staging_dir,
        conversion_dir=staging_dir,
        allow_thumbs=allow_thumbs,
        keep_wxgf=keep_wxgf,
    )

    manifest = []
    for it in items:
        raw_kept = None
        if it.file and os.path.exists(it.file) and not it.file.endswith(".wxgf"):
            ext = os.path.splitext(it.file)[1].lower() or ".jpg"
            ts_compact = it.time.replace("-", "").replace(":", "").replace(" ", "_")
            final_name = f"{ts_compact}_{it.idx:04d}{ext}"
            dest = os.path.join(image_dir, final_name)
            if os.path.abspath(it.file) != os.path.abspath(dest):
                os.makedirs(image_dir, exist_ok=True)
                shutil.move(it.file, dest)
            os.chmod(dest, 0o600)
            it.file = dest
            it.rel_file = f"images/{final_name}"
        else:
            if it.file and keep_wxgf and os.path.exists(it.file):
                os.makedirs(image_dir, exist_ok=True)
                raw_dest = os.path.join(image_dir, os.path.basename(it.file))
                shutil.move(it.file, raw_dest)
                raw_kept = raw_dest
            it.file = None
            it.rel_file = None
            it.quality = "missing"
        rec = {
            "idx": it.idx,
            "msgKey": list(it.msg_key) if it.msg_key is not None else None,
            "localId": it.local_id,
            "time": it.time,
            "serverId": it.server_id,
            "sender": it.sender,
            "source_dat": it.source_dat,
            "quality": it.quality,
            "status": it.status,
            "file": it.file,
            "rel_file": it.rel_file,
        }
        if raw_kept:
            rec["rawWxgFile"] = raw_kept
        manifest.append(rec)

    # 清理 staging 中残留的中间文件（例如 keep_wxgf 时未转换成功的临时副本）
    if os.path.isdir(staging_dir):
        for name in os.listdir(staging_dir):
            fp = os.path.join(staging_dir, name)
            if os.path.isfile(fp) and not keep_wxgf:
                try:
                    os.remove(fp)
                except OSError:
                    pass
    _rmdir_if_empty(staging_dir)
    os.makedirs(image_dir, exist_ok=True)
    Path(image_dir, "index.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return items


def export_for_cli(
    db_dir: str,
    data_dir: str,
    out_dir: str,
    image_rows: list[dict],
    aes_key: bytes,
    xor_key: int,
    *,
    allow_thumbs: bool = True,
    keep_wxgf: bool = False,
    flatten: bool = False,
) -> list[ImageExportItem]:
    """Export images for `export-images`; caller owns `<out>/index.json` formatting."""
    raw_out_dir = os.path.join(out_dir, "raw_decrypted")
    items = _stage_images(
        db_dir,
        data_dir,
        image_rows,
        aes_key,
        xor_key,
        staging_dir=raw_out_dir,
        conversion_dir=out_dir,
        allow_thumbs=allow_thumbs,
        keep_wxgf=keep_wxgf,
    )
    for it in items:
        if it.file and os.path.exists(it.file) and flatten:
            prefix = it.time.replace("-", "").replace(":", "").replace(" ", "_")[:15]
            target = os.path.join(out_dir, f"{prefix}_{it.idx:04d}" + os.path.splitext(it.file)[1])
            if os.path.abspath(it.file) != os.path.abspath(target):
                shutil.move(it.file, target)
                it.file = target
        if it.file and os.path.exists(it.file) and not it.file.endswith(".wxgf"):
            os.chmod(it.file, 0o600)
        else:
            if not (keep_wxgf and it.file and os.path.exists(it.file)):
                it.file = None
            it.quality = "missing"
    if not keep_wxgf:
        _rmdir_if_empty(raw_out_dir)
    return items


def decrypt_dat_files(
    files: list[str],
    out_dir: str,
    aes_key: bytes,
    xor_key: int,
    *,
    keep_wxgf: bool = False,
) -> list[ImageExportItem]:
    """Decrypt standalone `.dat` files for `decrypt-dat` (V4 + legacy XOR); returns ok/failed items."""
    os.makedirs(out_dir, exist_ok=True)
    items: list[ImageExportItem] = []
    for idx, src in enumerate(files):
        it = ImageExportItem(
            idx=idx,
            msg_key=None,
            local_id=None,
            time="",
            server_id=0,
            sender="",
            source_dat=src,
            quality="",
            status="failed",
        )
        try:
            raw = Path(src).read_bytes()
            payload = decrypt_dat_bytes(raw, aes_key, xor_key, allow_legacy_xor=True)
        except Exception as e:  # noqa: BLE001
            info(f"跳过 {src}: {e}")
            items.append(it)
            continue
        rel_hint = os.path.splitext(os.path.basename(src))[0]
        staged, kind = _save_decrypted_payload(payload, os.path.join(out_dir, f"{idx:05d}_{rel_hint}"))
        if staged:
            it.status = "ok"
            it.file = staged
            it.quality = quality_from_filename(src)
        items.append(it)

    raw_wxgf = [it.file for it in items if it.file and it.file.endswith(".wxgf")]
    converted = _convert_wxgf_files(raw_wxgf, out_dir, keep_wxgf=keep_wxgf)
    for it in items:
        if it.file and it.file in converted:
            it.file = converted[it.file]
        elif it.file and it.file.endswith(".wxgf") and not keep_wxgf:
            it.file = None
            it.status = "failed"
        if it.file and os.path.exists(it.file):
            os.chmod(it.file, 0o600)
    return items
