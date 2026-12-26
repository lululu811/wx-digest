"""Database source resolution, key discovery, and plaintext mirror lifecycle.

One deep module owns the whole "key → source → ready plaintext database directory"
decision for wx-digest:

- chatlog config discovery and SQLCipher key precedence (flag → env → config);
- per-DB key maps (`--db-keys-file` / wx-cli `all_keys.json`) alongside a default key;
- explicit plaintext mirror vs encrypted `db_storage` vs chatlog mirror fallback;
- mirror cache layout, WAL-incremental sync, lock, and manifest;
- distinct error modes: missing key vs rejected key vs missing source.

`db_crypto.py` remains a page-cipher implementation leaf used by this module.
Keys are never logged or written into manifests (only SHA-256 fingerprints).
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import posixpath
import re
import sqlite3
import urllib.parse
from dataclasses import dataclass, field

from . import db_crypto
from .console import info

_MANIFEST_NAME = ".manifest.json"
_MANIFEST_VERSION = 2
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
        "本机 ~/.chatlog/chatlog-server.json 中存在 data_key 时会自动只读复用；"
        "多库不同密钥可用 --db-keys-file 指定 JSON 映射（默认也会只读尝试 ~/.wx-cli/all_keys.json）"
    )


def _norm_rel_key(key: str) -> str:
    norm = str(key).replace("\\", "/").strip()
    norm = posixpath.normpath("/" + norm).lstrip("/")
    return "" if norm == "." else norm


def _parse_map_key_value(value) -> bytes | None:
    raw = value
    if isinstance(raw, dict):
        raw = raw.get("enc_key") or raw.get("key")
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    m = re.fullmatch(r"x'([0-9a-fA-F]+)'", text)
    if m:
        text = m.group(1)
    try:
        return db_crypto.parse_db_key(text)
    except db_crypto.DbCryptoError:
        return None


def load_db_key_map(path: str) -> dict[str, bytes]:
    """读取 JSON 密钥映射（兼容 wx-cli `all_keys.json` 的字符串或 `{"enc_key": ...}` 值）。"""
    p = os.path.abspath(os.path.expanduser(path))
    with open(p, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"密钥映射文件顶层必须是 JSON 对象: {p}")
    entries = data.get("keys") if isinstance(data.get("keys"), dict) else data
    out: dict[str, bytes] = {}
    for k, v in entries.items():
        ks = str(k)
        if ks.startswith("_"):
            continue
        rel = _norm_rel_key(ks)
        key = _parse_map_key_value(v)
        if rel and key is not None:
            out[rel] = key
    return out


def default_wx_cli_keys_file() -> str:
    return os.path.join(os.path.expanduser("~/.wx-cli"), "all_keys.json")


@dataclass
class KeyRing:
    """Per-DB key map plus optional default key.

    严格/降级矩阵：
    - 显式 `--db-keys-file`（`per_db_strict=True`）中明确列出的库：所有候选密钥都失败时报 `DbKeyRejectedError`；
    - 未在显式映射中的库：若 `explicit_single=True`（显式 `--db-key`/`WX_DIGEST_DB_KEY` 且未给 `--db-keys-file`）
      则失败严格报错；否则降级记入 `unknown_shards`；
    - 自动只读加载的 `~/.wx-cli/all_keys.json`（`per_db_strict=False`）：条目失败可尝试 `default_key`，
      仍失败则降级记入 `unknown_shards`（但 `contact.db` 或全部消息分片失败仍会报错）。
    """

    default_key: bytes | None = None
    per_db: dict[str, bytes] = field(default_factory=dict)
    explicit_single: bool = False
    per_db_strict: bool = False

    def candidates_for(self, rel: str) -> tuple[list[bytes], bool]:
        norm = _norm_rel_key(rel)
        mapped = self.per_db.get(norm)
        if mapped is not None:
            out = [mapped]
            if self.default_key is not None and self.default_key != mapped:
                out.append(self.default_key)
            return out, self.per_db_strict
        if self.default_key is not None:
            return [self.default_key], self.explicit_single
        return [], False


def resolve_key_ring(
    *,
    chatlog_home: str,
    db_key: str | None = None,
    db_keys_file: str | None = None,
    wx_cli_keys_file: str | None = None,
) -> KeyRing:
    explicit_str = db_key or os.environ.get("WX_DIGEST_DB_KEY")
    explicit_map_file = db_keys_file or os.environ.get("WX_DIGEST_DB_KEYS_FILE")
    explicit_single = bool(explicit_str) and not explicit_map_file
    default_key: bytes | None = None
    if explicit_str:
        # 用户显式提供了 --db-key / WX_DIGEST_DB_KEY：格式错误必须立即报错
        default_key = resolve_db_key(chatlog_home=chatlog_home, db_key=explicit_str)
    else:
        try:
            default_key = resolve_db_key(chatlog_home=chatlog_home, db_key=None)
        except DbKeyMissingError:
            default_key = None

    per_db: dict[str, bytes] = {}
    per_db_strict = False
    if explicit_map_file:
        p = os.path.abspath(os.path.expanduser(explicit_map_file))
        if not os.path.isfile(p):
            raise DbSourceError(f"--db-keys-file 指定的密钥映射文件不存在: {p}")
        try:
            per_db = load_db_key_map(p)
        except (OSError, ValueError) as e:
            raise DbSourceError(f"解析密钥映射文件失败 {p}: {e}") from e
        if not per_db:
            raise DbSourceError(f"密钥映射文件中没有有效的 64 位 hex 密钥条目: {p}")
        per_db_strict = True
    elif not explicit_single:
        # 只读自动复用 wx-cli `all_keys.json`（不会改写它，也不打印其中密钥）
        auto_path = wx_cli_keys_file or default_wx_cli_keys_file()
        if os.path.isfile(auto_path):
            try:
                per_db = load_db_key_map(auto_path)
            except (OSError, ValueError):
                per_db = {}

    return KeyRing(
        default_key=default_key,
        per_db=per_db,
        explicit_single=explicit_single,
        per_db_strict=per_db_strict,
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


def _missing_key_message() -> str:
    return (
        "未找到数据库密钥：请用 --db-key <64位hex> 或环境变量 WX_DIGEST_DB_KEY 指定；"
        "多库密钥映射用 --db-keys-file <all_keys.json>；"
        "或确认 ~/.chatlog/chatlog-server.json（data_key）/ ~/.wx-cli/all_keys.json 可用"
    )


def resolve_db_dir(
    *,
    chatlog_home: str,
    data_dir: str | None = None,
    db_dir: str | None = None,
    db_key: str | None = None,
    db_keys_file: str | None = None,
    wx_cli_keys_file: str | None = None,
    db_cache_dir: str | None = None,
    on_progress=None,
) -> str:
    if db_dir and _is_plain_mirror(db_dir):
        return db_dir

    cfg = _load_chatlog_config(chatlog_home)
    chatlog_mirror = _chatlog_db_dir(chatlog_home, cfg)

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
        ring = resolve_key_ring(
            chatlog_home=chatlog_home,
            db_key=db_key,
            db_keys_file=db_keys_file,
            wx_cli_keys_file=wx_cli_keys_file,
        )
        if ring.default_key is None and not ring.per_db:
            has_explicit_key = bool(db_key or os.environ.get("WX_DIGEST_DB_KEY"))
            if not db_dir and not has_explicit_key and _is_plain_mirror(chatlog_mirror):
                info("未找到数据库密钥，回退使用 chatlog 已解密镜像")
                return chatlog_mirror
            raise DbKeyMissingError(_missing_key_message())
        mirror_dir = default_db_mirror_dir(db_cache_dir=db_cache_dir, raw_db_dir=raw_db_dir)
        return ensure_db_mirror(
            raw_db_dir,
            mirror_dir,
            ring,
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
    db_keys_file: str | None = None,
    wx_cli_keys_file: str | None = None,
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
            db_keys_file=db_keys_file,
            wx_cli_keys_file=wx_cli_keys_file,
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


def _db_sig(raw_path: str) -> list[int] | None:
    try:
        st = os.stat(raw_path)
    except OSError:
        return None
    return [int(st.st_size), int(st.st_mtime_ns)]


def _wal_sig(raw_path: str) -> list[int] | None:
    return _db_sig(raw_path + "-wal")


def _key_fp(raw_key: bytes) -> str:
    return hashlib.sha256(raw_key).hexdigest()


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
                out.append(rel.replace(os.sep, "/"))
    return sorted(out)


def _read_manifest(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            m = json.load(f)
        return m if isinstance(m, dict) else {}
    except (OSError, ValueError):
        return {}


def read_mirror_info(db_dir: str) -> dict:
    """Return non-sensitive mirror metadata (`unknownShards`) for downstream reporting."""
    if not db_dir:
        return {"unknownShards": []}
    m = _read_manifest(os.path.join(db_dir, _MANIFEST_NAME))
    unknown = m.get("unknown_shards")
    return {"unknownShards": list(unknown) if isinstance(unknown, list) else []}


def ensure_db_mirror(
    raw_db_dir: str,
    mirror_dir: str,
    raw_key: bytes | KeyRing,
    needed_only: bool = True,
    on_progress=None,
) -> str:
    """Decrypt/synchronize the wx-digest subset of an encrypted source into a mirror.

    `raw_key` may be a 32-byte key (strict single-key semantics, backward compatible)
    or a `KeyRing` (per-DB keys + graceful `unknown_shards` degradation).
    """
    raw_abs = os.path.realpath(os.path.abspath(raw_db_dir))
    mirror_abs = os.path.abspath(mirror_dir)
    if not os.path.isdir(raw_abs):
        raise DbSourceError(f"原始数据库目录不存在: {raw_abs}")
    if os.path.realpath(mirror_abs) == raw_abs:
        return raw_abs
    os.makedirs(mirror_abs, mode=0o700, exist_ok=True)
    os.chmod(mirror_abs, 0o700)

    ring = raw_key if isinstance(raw_key, KeyRing) else KeyRing(default_key=raw_key, explicit_single=True)

    lock_fd = os.open(os.path.join(mirror_abs, ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        manifest_path = os.path.join(mirror_abs, _MANIFEST_NAME)
        old_manifest = _read_manifest(manifest_path)
        reusable_old = (
            old_manifest.get("version") == _MANIFEST_VERSION
            and old_manifest.get("source_dir") == raw_abs
            and isinstance(old_manifest.get("files"), dict)
        )
        old_files: dict = old_manifest["files"] if reusable_old else {}

        rels = _list_db_files(raw_abs, needed_only=needed_only)
        new_files: dict[str, dict] = {}
        unknown_shards: list[str] = []
        full_count = 0
        wal_inc_count = 0
        reused_count = 0
        last_err: db_crypto.DbCryptoError | None = None

        for rel in rels:
            src_path = os.path.join(raw_abs, rel)
            dst_path = os.path.join(mirror_abs, rel)
            db_sig = _db_sig(src_path)
            if db_sig is None:
                continue
            wal_sig = _wal_sig(src_path)
            candidates, strict = ring.candidates_for(rel)
            old_sig = old_files.get(rel) if isinstance(old_files.get(rel), dict) else None

            chosen_key = None
            old_kfp = (old_sig or {}).get("kfp")
            for cand in candidates:
                if (
                    old_sig is not None
                    and old_sig.get("db") == db_sig
                    and old_sig.get("wal") == wal_sig
                    and old_kfp == _key_fp(cand)
                    and os.path.isfile(dst_path)
                    and db_crypto.is_plain_sqlite(dst_path)
                ):
                    chosen_key = cand
                    break

            if chosen_key is not None:
                reused_count += 1
                new_files[rel] = {"db": db_sig, "wal": wal_sig, "kfp": old_kfp}
                continue

            parent = os.path.dirname(dst_path)
            os.makedirs(parent, mode=0o700, exist_ok=True)
            os.chmod(parent, 0o700)

            ok = False
            for cand in candidates:
                kfp = _key_fp(cand)
                can_wal_inc = (
                    old_sig is not None
                    and old_sig.get("db") == db_sig
                    and old_kfp == kfp
                    and os.path.isfile(dst_path)
                    and db_crypto.is_plain_sqlite(dst_path)
                )
                try:
                    if can_wal_inc:
                        if on_progress:
                            on_progress(f"WAL 增量同步数据库 {rel}")
                        try:
                            r = db_crypto.refresh_plain_with_wal(src_path, dst_path, dst_path, cand)
                            wal_inc_count += 1
                        except db_crypto.DbCryptoError:
                            # 缓存底本损坏或 WAL 异常时自愈回退全量解密
                            r = db_crypto.decrypt_db_file(src_path, dst_path, cand)
                            full_count += 1
                    else:
                        if on_progress:
                            on_progress(f"解密数据库 {rel} -> 本地镜像")
                        r = db_crypto.decrypt_db_file(src_path, dst_path, cand)
                        full_count += 1
                    os.chmod(dst_path, 0o600)
                    stable = _db_sig(src_path) == db_sig and _wal_sig(src_path) == wal_sig
                    # 解密期间源库若仍在写入，本次结果可读，但不写可复用签名，下次运行重新同步
                    new_files[rel] = {
                        "db": db_sig if stable else None,
                        "wal": wal_sig if stable else None,
                        "kfp": kfp,
                        "pages": r.get("pages"),
                    }
                    chosen_key = cand
                    ok = True
                    break
                except db_crypto.DbCryptoError as e:
                    last_err = e
                    continue

            if ok:
                continue

            # 所有候选密钥都未能解密该库
            if dst_path and os.path.isfile(dst_path):
                try:
                    os.remove(dst_path)  # 防止后续查询读到过期旧快照
                except OSError:
                    pass
            if strict:
                raise DbKeyRejectedError(f"数据库密钥被拒绝或源数据库损坏（{rel}）: {last_err}") from last_err
            unknown_shards.append(rel)
            if on_progress:
                on_progress(f"跳过密钥未覆盖的数据库 {rel}（已记录 unknown_shards）")

        # 防止“静默产出残缺结果”：contact.db 或全部 message 分片不可用时直接报错
        if "contact/contact.db" in unknown_shards:
            raise DbKeyRejectedError(
                f"contact.db 的密钥校验失败，无法解析联系人（{last_err}）。请检查 --db-key 或更新 --db-keys-file"
            )
        msg_rels = [r for r in rels if _MESSAGE_SHARD_RE.fullmatch(r)]
        if msg_rels and all(r in unknown_shards for r in msg_rels):
            raise DbKeyRejectedError(
                f"所有消息分片的密钥均校验失败（共 {len(msg_rels)} 个），请检查 --db-key / --db-keys-file 是否已过期"
            )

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
            "key_fp": _key_fp(ring.default_key) if ring.default_key is not None else "",
            "unknown_shards": unknown_shards,
            "files": new_files,
        }
        mtmp = f"{manifest_path}.tmp-{os.getpid()}"
        with open(mtmp, "w", encoding="utf-8") as mf:
            json.dump(manifest, mf, ensure_ascii=False, indent=2)
        os.chmod(mtmp, 0o600)
        os.replace(mtmp, manifest_path)

        if on_progress and (full_count or wal_inc_count or reused_count or unknown_shards):
            msg = (
                f"数据库镜像就绪：全量解密 {full_count}，WAL 增量 {wal_inc_count}，"
                f"复用缓存 {reused_count}（{mirror_abs}）"
            )
            if unknown_shards:
                msg += f"；未知密钥未纳入 {len(unknown_shards)} 个库: {', '.join(unknown_shards)}"
            on_progress(msg)
        return mirror_abs
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)
