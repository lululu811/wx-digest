"""SQLCipher 4（微信 4.x / WCDB）数据库快照解密与本地增量镜像。

算法参数与 WAL 回放规则移植自 WeFlow `crates/weflow-native/src/sqlcipher.rs`（Unlicense / 公共领域）：
- 页大小 4096，每页保留区 80 字节（16 字节 IV + 64 字节 HMAC-SHA512）
- 第 1 页前 16 字节为 KDF 盐，取代 SQLite 文件头
- enc_key = PBKDF2-HMAC-SHA512(raw_key_32B, salt, 256000, 32)
- mac_key = PBKDF2-HMAC-SHA512(enc_key, salt ^ 0x3a, 2, 32)
- AES-256-CBC 无填充解密；HMAC 覆盖 [start : pageSize-reserve+IV] || pgno_le32
- WAL 帧头为明文、帧数据为加密页；只回放校验链完整且已提交（commit != 0）的事务前缀
"""

from __future__ import annotations

import array
import fcntl
import hashlib
import hmac
import json
import os
import re
import sqlite3
import struct
import sys
import urllib.parse
from dataclasses import dataclass, field

PAGE_SIZE = 4096
SALT_SIZE = 16
IV_SIZE = 16
HMAC_SIZE = 64
RESERVE = IV_SIZE + HMAC_SIZE
KDF_ITER = 256_000
MAC_KDF_ITER = 2
SQLITE_MAGIC = b"SQLite format 3\x00"
ZERO_PAGE = bytes(PAGE_SIZE)
WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683
WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER = 24

_MANIFEST_NAME = ".manifest.json"
_MANIFEST_VERSION = 1


class DbCryptoError(RuntimeError):
    pass


def parse_db_key(hex_key: str) -> bytes:
    if not isinstance(hex_key, str):
        raise DbCryptoError("数据库密钥必须是 64 位十六进制字符串")
    text = hex_key.strip()
    if len(text) != 64:
        raise DbCryptoError(f"数据库密钥长度应为 64 个十六进制字符，当前为 {len(text)} 个")
    try:
        key = bytes.fromhex(text)
    except ValueError as e:
        raise DbCryptoError("数据库密钥包含非十六进制字符") from e
    if len(key) != 32:
        raise DbCryptoError("数据库密钥解码后必须为 32 字节")
    return key


_CBC_BACKEND = None


def _cbc_backend():
    global _CBC_BACKEND
    if _CBC_BACKEND is not None:
        return _CBC_BACKEND
    try:
        from Crypto.Cipher import AES  # type: ignore

        def decrypt_cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
            return AES.new(key, AES.MODE_CBC, iv).decrypt(data)

        _CBC_BACKEND = decrypt_cbc
        return _CBC_BACKEND
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore

        def decrypt_cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
            d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            return d.update(data) + d.finalize()

        _CBC_BACKEND = decrypt_cbc
        return _CBC_BACKEND
    except ImportError as e:
        raise DbCryptoError("缺少 AES 库：请运行 pip3 install pycryptodome 或 pip3 install cryptography") from e


class PageCipher:
    """一个加密数据库文件（以其 16 字节盐标识）的页密钥与派生参数。"""

    __slots__ = ("enc_key", "mac_key", "salt")

    def __init__(self, raw_key: bytes, salt: bytes):
        if len(raw_key) != 32:
            raise DbCryptoError("原始数据库密钥必须为 32 字节")
        if len(salt) != SALT_SIZE:
            raise DbCryptoError("数据库盐必须为 16 字节")
        self.salt = bytes(salt)
        self.enc_key = hashlib.pbkdf2_hmac("sha512", raw_key, self.salt, KDF_ITER, 32)
        mac_salt = bytes(b ^ 0x3A for b in self.salt)
        self.mac_key = hashlib.pbkdf2_hmac("sha512", self.enc_key, mac_salt, MAC_KDF_ITER, 32)

    def decrypt_page(self, pgno: int, page: bytes) -> bytes:
        if pgno < 1:
            raise DbCryptoError(f"非法页号: {pgno}")
        if len(page) != PAGE_SIZE:
            raise DbCryptoError(f"第 {pgno} 页长度不足 {PAGE_SIZE} 字节（{len(page)}）")
        if page == ZERO_PAGE:
            return ZERO_PAGE

        start = SALT_SIZE if pgno == 1 else 0
        body_end = PAGE_SIZE - RESERVE
        signed = page[start : body_end + IV_SIZE]
        stored_mac = page[body_end + IV_SIZE : body_end + IV_SIZE + HMAC_SIZE]
        mac = hmac.new(self.mac_key, signed, hashlib.sha512)
        mac.update(struct.pack("<I", pgno))
        if not hmac.compare_digest(mac.digest(), stored_mac):
            raise DbCryptoError(f"第 {pgno} 页 HMAC 校验失败：数据库密钥不正确或页面已损坏")

        iv = page[body_end : body_end + IV_SIZE]
        body = _cbc_backend()(self.enc_key, iv, page[start:body_end])
        out = bytearray(PAGE_SIZE)
        if pgno == 1:
            out[:SALT_SIZE] = SQLITE_MAGIC
        out[start:body_end] = body
        return bytes(out)


def _be32(b: bytes | memoryview) -> int:
    return int.from_bytes(b[:4], "big")


def _wal_checksum(data: bytes | memoryview, big_endian: bool, s0: int, s1: int) -> tuple[int, int]:
    n = (len(data) // 8) * 8
    view = data[:n]
    arr = array.array("I")
    arr.frombytes(view)
    if arr.itemsize != 4:
        vals = struct.unpack((">" if big_endian else "<") + f"{n // 4}I", view)
    else:
        if bool(sys.byteorder == "big") != big_endian:
            arr.byteswap()
        vals = arr
    mask = 0xFFFFFFFF
    for i in range(0, len(vals), 2):
        s0 = (s0 + vals[i] + s1) & mask
        s1 = (s1 + vals[i + 1] + s0) & mask
    return s0, s1


@dataclass
class WalOverlay:
    frames: int = 0
    db_pages: int | None = None
    pages: dict[int, int] = field(default_factory=dict)


def wal_overlay(wal: bytes | None, page_size: int = PAGE_SIZE) -> WalOverlay:
    """解析 WAL，返回最后一个完整已提交事务之前的页映射（pgno -> 页数据在 wal 中的偏移）。"""
    overlay = WalOverlay()
    if not wal or len(wal) < WAL_HEADER_SIZE or page_size != PAGE_SIZE:
        return overlay
    magic = _be32(wal[0:4])
    if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE):
        return overlay
    big_endian = (magic & 1) == 1
    if _be32(wal[8:12]) != page_size:
        return overlay
    s0, s1 = _wal_checksum(wal[:24], big_endian, 0, 0)
    if (s0, s1) != (_be32(wal[24:28]), _be32(wal[28:32])):
        return overlay

    salt0 = bytes(wal[16:20])
    salt1 = bytes(wal[20:24])
    frame_size = WAL_FRAME_HEADER + page_size
    pending: list[tuple[int, int]] = []
    committed: list[tuple[int, int]] = []
    db_pages = 0
    pos = WAL_HEADER_SIZE
    while pos + frame_size <= len(wal):
        fh = wal[pos : pos + WAL_FRAME_HEADER]
        if fh[8:12] != salt0 or fh[12:16] != salt1:
            break
        c0, c1 = _wal_checksum(fh[:8], big_endian, s0, s1)
        c0, c1 = _wal_checksum(wal[pos + WAL_FRAME_HEADER : pos + frame_size], big_endian, c0, c1)
        if (c0, c1) != (_be32(fh[16:20]), _be32(fh[20:24])):
            break
        s0, s1 = c0, c1
        pgno = _be32(fh[0:4])
        if pgno == 0:
            break
        pending.append((pgno, pos + WAL_FRAME_HEADER))
        commit = _be32(fh[4:8])
        if commit != 0:
            committed.extend(pending)
            pending.clear()
            db_pages = commit
        pos += frame_size

    if not committed:
        return overlay
    overlay.frames = len(committed)
    overlay.db_pages = db_pages
    for pgno, off in committed:
        overlay.pages[pgno] = off
    return overlay


def patch_header(page1: bytearray | bytes, total_pages: int) -> bytes:
    out = bytearray(page1[:PAGE_SIZE])
    if len(out) != PAGE_SIZE:
        raise DbCryptoError("第 1 页长度不足，无法修补 SQLite 文件头")
    out[28:32] = int(total_pages).to_bytes(4, "big")
    out[92:96] = out[24:28]
    out[18] = 1
    out[19] = 1
    return bytes(out)


def is_plain_sqlite(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(len(SQLITE_MAGIC)) == SQLITE_MAGIC
    except OSError:
        return False


def _connect_ro(path: str) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(os.path.abspath(path)) + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=30)
    con.execute("PRAGMA query_only = ON")
    return con


def _write_plain_via_backup(src: str, tmp_path: str) -> int:
    src_con = _connect_ro(src)
    dst_con = None
    try:
        dst_con = sqlite3.connect(tmp_path)
        src_con.backup(dst_con)
        pages = dst_con.execute("PRAGMA page_count").fetchone()[0]
        return int(pages or 0)
    finally:
        if dst_con is not None:
            dst_con.close()
        src_con.close()


def _check_decrypted_sqlite(path: str) -> None:
    con = _connect_ro(path)
    try:
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.DatabaseError as e:
        raise DbCryptoError(f"解密后的文件不是有效的 SQLite 数据库: {e}") from e
    finally:
        con.close()


def decrypt_db_file(
    src: str,
    dst: str,
    raw_key: bytes,
    wal_src: str | None = None,
    include_wal: bool = True,
) -> dict:
    """把单个 SQLCipher 4 数据库（连同已提交 WAL）解密成独立明文 SQLite 文件。

    若 `src` 本身已是明文 SQLite，则用 SQLite backup API 导出一致快照（不复制 -wal）。
    写入先落到同目录临时文件，校验通过并 fsync 后原子替换 `dst`，文件权限 0600。
    """
    if len(raw_key) != 32:
        raise DbCryptoError("原始数据库密钥必须为 32 字节")
    src_abs = os.path.abspath(src)
    dst_abs = os.path.abspath(dst)
    if not os.path.isfile(src_abs):
        raise DbCryptoError(f"数据库文件不存在: {src_abs}")
    dst_dir = os.path.dirname(dst_abs) or "."
    os.makedirs(dst_dir, exist_ok=True)

    if is_plain_sqlite(src_abs):
        tmp_path = f"{dst_abs}.tmp-{os.getpid()}"
        try:
            pages = _write_plain_via_backup(src_abs, tmp_path)
            _check_decrypted_sqlite(tmp_path)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, dst_abs)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise
        return {"path": dst_abs, "pages": pages, "wal_frames": 0, "plain_passthrough": True}

    wal_path = wal_src if wal_src is not None else (src_abs + "-wal" if include_wal else None)
    tmp_path = f"{dst_abs}.tmp-{os.getpid()}"
    last_changed = False

    for _ in range(3):
        try:
            st_before = os.stat(src_abs)
        except OSError as e:
            raise DbCryptoError(f"无法读取数据库文件 {src_abs}: {e}") from e
        main_pages = st_before.st_size // PAGE_SIZE
        if main_pages < 1:
            raise DbCryptoError(f"数据库文件小于一个完整页（{st_before.st_size} 字节）: {src_abs}")

        wal_bytes: bytes | None = None
        if wal_path:
            try:
                with open(wal_path, "rb") as wf:
                    wal_bytes = wf.read()
            except FileNotFoundError:
                wal_bytes = None
            except OSError as e:
                raise DbCryptoError(f"存在但无法读取 WAL 文件 {wal_path}: {e}") from e

        overlay = wal_overlay(wal_bytes)
        total_pages = max(1, overlay.db_pages if overlay.db_pages is not None else main_pages)

        try:
            with open(src_abs, "rb") as rf, open(tmp_path, "w+b") as out_f:
                os.chmod(tmp_path, 0o600)
                p1_enc = rf.read(PAGE_SIZE)
                if len(p1_enc) != PAGE_SIZE:
                    raise DbCryptoError(f"读取第 1 页失败: {src_abs}")
                if p1_enc == ZERO_PAGE:
                    cipher = PageCipher(raw_key, bytes(SALT_SIZE))
                    p1_plain = ZERO_PAGE
                else:
                    cipher = PageCipher(raw_key, p1_enc[:SALT_SIZE])
                    p1_plain = cipher.decrypt_page(1, p1_enc)

                out_f.write(p1_plain)
                pgno = 2
                while pgno <= main_pages:
                    chunk = rf.read(min(64, main_pages - pgno + 1) * PAGE_SIZE)
                    if len(chunk) < PAGE_SIZE:
                        break
                    full_pages = len(chunk) // PAGE_SIZE
                    for i in range(full_pages):
                        p = chunk[i * PAGE_SIZE : (i + 1) * PAGE_SIZE]
                        out_f.write(cipher.decrypt_page(pgno + i, p))
                    pgno += full_pages

                if total_pages * PAGE_SIZE > out_f.tell():
                    out_f.truncate(total_pages * PAGE_SIZE)

                for w_pgno, w_off in sorted(overlay.pages.items()):
                    if w_pgno < 1 or w_pgno > total_pages:
                        continue
                    frame_page = wal_bytes[w_off : w_off + PAGE_SIZE] if wal_bytes is not None else b""
                    dec = cipher.decrypt_page(w_pgno, frame_page)
                    if w_pgno == 1:
                        p1_plain = dec
                    else:
                        out_f.seek((w_pgno - 1) * PAGE_SIZE)
                        out_f.write(dec)

                out_f.seek(0)
                out_f.write(patch_header(p1_plain, total_pages))
                out_f.truncate(total_pages * PAGE_SIZE)
                out_f.flush()
                os.fsync(out_f.fileno())
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

        try:
            st_after = os.stat(src_abs)
        except OSError:
            st_after = None
        if st_after is None or (st_before.st_size, st_before.st_mtime_ns) != (st_after.st_size, st_after.st_mtime_ns):
            last_changed = True
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            continue

        try:
            _check_decrypted_sqlite(tmp_path)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dst_abs)
        return {"path": dst_abs, "pages": total_pages, "wal_frames": overlay.frames, "plain_passthrough": False}

    raise DbCryptoError(f"数据库在解密期间持续变动（checkpoint），多次重试未得到稳定快照: {src_abs}")


def needed_mirror_relpath(relpath: str) -> bool:
    norm = relpath.replace(os.sep, "/")
    if norm in ("contact/contact.db", "session/session.db", "hardlink/hardlink.db", "message/message_resource.db"):
        return True
    return re.fullmatch(r"message/message_\d+\.db", norm) is not None


def _file_sig(raw_path: str) -> list[int] | None:
    try:
        st = os.stat(raw_path)
    except OSError:
        return None
    sig = [int(st.st_size), int(st.st_mtime_ns)]
    try:
        wst = os.stat(raw_path + "-wal")
        sig.extend([int(wst.st_size), int(wst.st_mtime_ns)])
    except OSError:
        sig.extend([None, None])
    return sig


def _list_db_files(raw_db_dir: str, needed_only: bool) -> list[str]:
    out = []
    for root, dirs, files in os.walk(raw_db_dir):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for f in sorted(files):
            if not f.endswith(".db") or f.startswith("."):
                continue
            full = os.path.join(root, f)
            rel = os.path.relpath(full, raw_db_dir)
            if not needed_only or needed_mirror_relpath(rel):
                out.append(rel)
    return sorted(out)


def ensure_db_mirror(
    raw_db_dir: str,
    mirror_dir: str,
    raw_key: bytes,
    needed_only: bool = True,
    on_progress=None,
) -> str:
    """把加密 `db_storage` 中 wx-digest 需要的子集解密/同步到本地明文镜像目录，返回镜像路径。

    按源 `.db` 与 `-wal` 的 `(size, mtime_ns)` 及密钥指纹做增量复用；全程持有 `.lock` 文件锁，
    manifest 原子更新。源目录保持只读。
    """
    raw_abs = os.path.realpath(os.path.abspath(raw_db_dir))
    mirror_abs = os.path.abspath(mirror_dir)
    if not os.path.isdir(raw_abs):
        raise DbCryptoError(f"原始数据库目录不存在: {raw_abs}")
    if os.path.realpath(mirror_abs) == raw_abs:
        return raw_abs
    os.makedirs(mirror_abs, mode=0o700, exist_ok=True)
    os.chmod(mirror_abs, 0o700)

    lock_fd = os.open(os.path.join(mirror_abs, ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        manifest_path = os.path.join(mirror_abs, _MANIFEST_NAME)
        old_manifest = {}
        if os.path.isfile(manifest_path):
            try:
                with open(manifest_path, encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    old_manifest = loaded
            except (OSError, ValueError):
                old_manifest = {}

        key_fp = hashlib.sha256(raw_key).hexdigest()
        reusable_old = (
            old_manifest.get("version") == _MANIFEST_VERSION
            and old_manifest.get("source_dir") == raw_abs
            and old_manifest.get("key_fp") == key_fp
            and isinstance(old_manifest.get("files"), dict)
        )
        old_files = old_manifest["files"] if reusable_old else {}

        rels = _list_db_files(raw_abs, needed_only=needed_only)
        new_files: dict[str, list] = {}
        decrypted_count = 0
        reused_count = 0

        for rel in rels:
            src_path = os.path.join(raw_abs, rel)
            dst_path = os.path.join(mirror_abs, rel)
            sig = _file_sig(src_path)
            if sig is None:
                continue
            old_sig = old_files.get(rel)
            reusable = (
                old_sig is not None
                and list(old_sig) == sig
                and os.path.isfile(dst_path)
                and is_plain_sqlite(dst_path)
            )
            if reusable:
                reused_count += 1
            else:
                parent = os.path.dirname(dst_path)
                os.makedirs(parent, mode=0o700, exist_ok=True)
                os.chmod(parent, 0o700)
                if on_progress:
                    on_progress(f"解密数据库 {rel} -> 本地镜像")
                decrypt_db_file(src_path, dst_path, raw_key)
                decrypted_count += 1
            new_files[rel] = sig

        for old_rel in set(old_files) - set(new_files):
            stale = os.path.join(mirror_abs, old_rel)
            if os.path.isfile(stale):
                try:
                    os.remove(stale)
                except OSError:
                    pass
        for root, dirs, _ in os.walk(mirror_abs, topdown=False):
            for d in dirs:
                full = os.path.join(root, d)
                try:
                    if not os.listdir(full):
                        os.rmdir(full)
                except OSError:
                    pass

        manifest = {
            "version": _MANIFEST_VERSION,
            "source_dir": raw_abs,
            "key_fp": key_fp,
            "files": new_files,
        }
        mtmp = f"{manifest_path}.tmp-{os.getpid()}"
        with open(mtmp, "w", encoding="utf-8") as mf:
            json.dump(manifest, mf, ensure_ascii=False, indent=2)
        os.chmod(mtmp, 0o600)
        os.replace(mtmp, manifest_path)

        if on_progress and (decrypted_count or reused_count):
            on_progress(f"数据库镜像就绪：新解密 {decrypted_count} 个，复用缓存 {reused_count} 个（{mirror_abs}）")
        return mirror_abs
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)
