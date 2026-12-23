"""Database source resolution, key discovery, and plaintext mirror lifecycle.

One deep module owns the whole "key → source → ready plaintext database directory"
decision for wx-digest:

- chatlog config discovery and SQLCipher key precedence (flag → env → config);
- explicit plaintext mirror vs encrypted `db_storage` vs chatlog mirror fallback;
- mirror cache layout, incremental synchronization, lock, and manifest;
- distinct error modes: missing key vs rejected key vs missing source.

`db_crypto.py` remains a page-cipher implementation leaf used by this module.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import sqlite3
import urllib.parse

from . import db_crypto
from .console import info

_MANIFEST_NAME = ".manifest.json"
_MANIFEST_VERSION = 1
_MESSAGE_SHARD_RE = re.compile(r"message/message_\d+\.db")


class DbSourceError(db_crypto.DbCryptoError):
    """Base error for database source resolution (compatible with DbCryptoError)."""


class DbKeyMissingError(DbSourceError):
    """No database key was provided, configured, or discovered."""


class DbKeyRejectedError(DbSourceError):
    """The provided database key is invalid or failed page authentication."""


def _load_chatlog_config(chatlog_home: str) -> dict:
    cfg_path = os.path.join(chatlog_home, "chatlog-server.json")
    if not os.path.exists(cfg_path):
        return {}
    try:
        with open(cfg_path, encoding="utf-8") as f:
            cfg = json.load(f)
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


def _chatlog_db_dir(chatlog_home: str, cfg: dict) -> str:
    work_dir = cfg.get("work_dir") or os.path.join(chatlog_home, "data")
    return os.path.join(work_dir, "db_storage")


def _discover_default_data_dir(cfg: dict) -> str:
    configured = cfg.get("data_dir") or ""
    if configured and os.path.isdir(configured):
        return configured
    base = os.path.expanduser(
        "~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"
    )
    subdirs = []
    if os.path.isdir(base):
        try:
            subdirs = [os.path.join(base, d) for d in os.listdir(base)]
        except OSError:
            subdirs = []
    subdirs = [s for s in subdirs if os.path.isdir(s) and os.path.isdir(os.path.join(s, "db_storage"))]
    subdirs.sort(key=lambda s: os.path.getmtime(s), reverse=True)
    return subdirs[0] if subdirs else ""


def resolve_data_dir(*, chatlog_home: str, data_dir: str | None = None) -> str:
    if data_dir:
        return data_dir
    return _discover_default_data_dir(_load_chatlog_config(chatlog_home))


def resolve_db_key(*, chatlog_home: str, db_key: str | None = None) -> bytes:
    if db_key:
        try:
            return db_crypto.parse_db_key(db_key)
        except db_crypto.DbCryptoError as e:
            raise DbKeyRejectedError(str(e)) from e
    env_key = os.environ.get("WX_DIGEST_DB_KEY")
    if env_key:
        try:
            return db_crypto.parse_db_key(env_key)
        except db_crypto.DbCryptoError as e:
            raise DbKeyRejectedError(str(e)) from e
    cfg = _load_chatlog_config(chatlog_home)
    data_key = cfg.get("data_key")
    if isinstance(data_key, str) and data_key.strip():
        try:
            return db_crypto.parse_db_key(data_key)
        except db_crypto.DbCryptoError:
            pass
    raise DbKeyMissingError(
        "未找到数据库密钥：请用 --db-key <64位hex> 或环境变量 WX_DIGEST_DB_KEY 指定；"
        "本机 ~/.chatlog/chatlog-server.json 中存在 data_key 时也会自动只读复用"
    )


def default_db_mirror_dir(*, db_cache_dir: str | None, raw_db_dir: str) -> str:
    custom = db_cache_dir or os.environ.get("WX_DIGEST_DB_CACHE_DIR")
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


def resolve_db_dir(
    *,
    chatlog_home: str,
    data_dir: str | None = None,
    db_dir: str | None = None,
    db_key: str | None = None,
    db_cache_dir: str | None = None,
    on_progress=None,
) -> str:
    cfg = _load_chatlog_config(chatlog_home)
    chatlog_mirror = _chatlog_db_dir(chatlog_home, cfg)

    if db_dir and _is_plain_mirror(db_dir):
        return db_dir

    if db_dir:
        raw_db_dir = db_dir
    else:
        resolved_data_dir = data_dir or _discover_default_data_dir(cfg)
        raw_db_dir = os.path.join(resolved_data_dir, "db_storage") if resolved_data_dir else ""

    has_encrypted_db = bool(
        raw_db_dir
        and os.path.isdir(raw_db_dir)
        and os.path.isfile(os.path.join(raw_db_dir, "contact", "contact.db"))
    )
    if has_encrypted_db:
        try:
            raw_key = resolve_db_key(chatlog_home=chatlog_home, db_key=db_key)
        except DbKeyMissingError:
            has_explicit_key = bool(db_key or os.environ.get("WX_DIGEST_DB_KEY"))
            if not db_dir and not has_explicit_key and _is_plain_mirror(chatlog_mirror):
                info("未找到数据库密钥，回退使用 chatlog 已解密镜像")
                return chatlog_mirror
            raise
        mirror_dir = default_db_mirror_dir(db_cache_dir=db_cache_dir, raw_db_dir=raw_db_dir)
        return ensure_db_mirror(
            raw_db_dir,
            mirror_dir,
            raw_key,
            needed_only=True,
            on_progress=on_progress or info,
        )

    if db_dir and not os.path.isdir(db_dir):
        raise DbSourceError(f"--db-dir 指定的数据库目录不存在: {db_dir}")
    return db_dir or chatlog_mirror


def resolve_verification_db_dir(
    *,
    chatlog_home: str,
    data_dir: str | None = None,
    db_dir: str | None = None,
    db_key: str | None = None,
    db_cache_dir: str | None = None,
) -> str:
    """Return a DB directory for hardlink verification without masking key errors.

    Image-key derivation can proceed even when no database key is configured;
    in that case it falls back to the chatlog mirror or the explicit `db_dir`.
    An explicitly supplied wrong key still raises DbKeyRejectedError.
    """
    try:
        return resolve_db_dir(
            chatlog_home=chatlog_home,
            data_dir=data_dir,
            db_dir=db_dir,
            db_key=db_key,
            db_cache_dir=db_cache_dir,
        )
    except DbKeyMissingError:
        cfg = _load_chatlog_config(chatlog_home)
        return db_dir or _chatlog_db_dir(chatlog_home, cfg)


def open_ro(db_path: str) -> sqlite3.Connection:
    if not os.path.exists(db_path):
        raise FileNotFoundError(f"数据库文件不存在: {db_path}")
    uri = "file:" + urllib.parse.quote(os.path.abspath(db_path)) + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=10)
    con.execute("PRAGMA query_only = ON")
    return con


def needed_mirror_relpath(relpath: str) -> bool:
    norm = relpath.replace(os.sep, "/")
    if norm in ("contact/contact.db", "session/session.db", "hardlink/hardlink.db", "message/message_resource.db"):
        return True
    return _MESSAGE_SHARD_RE.fullmatch(norm) is not None


def _file_sig(raw_path: str) -> list[int | None] | None:
    try:
        st = os.stat(raw_path)
    except OSError:
        return None
    sig: list[int | None] = [int(st.st_size), int(st.st_mtime_ns)]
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
    """Decrypt/synchronize the wx-digest subset of an encrypted source into a mirror."""
    raw_abs = os.path.realpath(os.path.abspath(raw_db_dir))
    mirror_abs = os.path.abspath(mirror_dir)
    if not os.path.isdir(raw_abs):
        raise DbSourceError(f"原始数据库目录不存在: {raw_abs}")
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
                and db_crypto.is_plain_sqlite(dst_path)
            )
            if reusable:
                reused_count += 1
            else:
                parent = os.path.dirname(dst_path)
                os.makedirs(parent, mode=0o700, exist_ok=True)
                os.chmod(parent, 0o700)
                if on_progress:
                    on_progress(f"解密数据库 {rel} -> 本地镜像")
                try:
                    db_crypto.decrypt_db_file(src_path, dst_path, raw_key)
                except db_crypto.DbCryptoError as e:
                    raise DbKeyRejectedError(f"数据库密钥被拒绝或源数据库损坏: {e}") from e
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
            dirs[:] = sorted(dirs)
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
