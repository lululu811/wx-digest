"""Image AES/XOR key derivation, verification, caching, and memory-scan fallback.

The public interface returns one in-memory `ImageKey` value (AES bytes + XOR
byte) and accepts local directories explicitly. kvcomm candidates, hardlink
MD5 verification, cache JSON layout/permissions, and the optional lldb scan
stay hidden behind this seam; only the `keygen` command formats a display record.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass

from . import db_source, image_store, messages
from .console import info

DEFAULT_XOR_KEY = 0x18


class ImageKeyError(RuntimeError):
    pass


@dataclass(frozen=True)
class ImageKey:
    aes: bytes
    xor: int
    aes_text: str | None = None
    origin: str = "derived"  # manual | derived | cache | memory_scan
    kvcomm_code: int | None = None
    wxid_used: str | None = None
    verified_md5_files: int | None = None
    verified_at: str | None = None
    verified_by: str | None = None


def cache_key_file() -> str:
    custom = os.environ.get("WX_DIGEST_CACHE_DIR")
    if custom:
        base = custom
    else:
        xdg = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
        base = os.path.join(xdg, "wx-digest")
    return os.path.join(base, "img_keys.json")


def _serialize_key(key: ImageKey) -> dict:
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
    return rec


def _deserialize_key(rec: dict) -> ImageKey | None:
    try:
        aes = bytes.fromhex(rec["aes_key_bytes_hex"])
        xor = int(rec["xor_key"])
    except (KeyError, TypeError, ValueError):
        return None
    if len(aes) != 16:
        return None
    return ImageKey(
        aes=aes,
        xor=xor,
        aes_text=rec.get("aes_key"),
        origin="cache",
        kvcomm_code=rec.get("kvcomm_code"),
        wxid_used=rec.get("wxid_used"),
        verified_md5_files=rec.get("verified_md5_files"),
        verified_at=rec.get("verified_at"),
        verified_by=rec.get("verified_by"),
    )


def load_cached_key(account_key: str, *, cache_file: str | None = None) -> ImageKey | None:
    p = cache_file or cache_key_file()
    if not os.path.exists(p):
        return None
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
        rec = data.get(account_key)
        if not isinstance(rec, dict):
            return None
    except (OSError, ValueError, AttributeError):
        return None
    return _deserialize_key(rec)


def save_cached_key(account_key: str, key: ImageKey, *, cache_file: str | None = None) -> str:
    p = cache_file or cache_key_file()
    d = {}
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                d = loaded
        except (OSError, ValueError):
            pass
    d[account_key] = _serialize_key(key)
    ddir = os.path.dirname(p)
    if ddir:
        os.makedirs(ddir, exist_ok=True)
        try:
            os.chmod(ddir, 0o700)
        except OSError:
            pass
    with open(p, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
    os.chmod(p, 0o600)
    return p


def _parse_xor_key(val) -> int:
    if val is None:
        return DEFAULT_XOR_KEY
    if isinstance(val, int):
        return val
    return int(str(val), 0)


def _manual_key(aes_key: str, xor_key: str | int | None) -> ImageKey:
    try:
        raw_key = bytes.fromhex(aes_key) if len(aes_key) in (32, 48, 64) else aes_key.encode("utf-8")
    except ValueError:
        raw_key = aes_key.encode("utf-8")
    if len(raw_key) != 16:
        raise ImageKeyError(f"--aes-key 解析后需为 16 字节，当前为 {len(raw_key)} 字节")
    xor = _parse_xor_key(xor_key)
    info("使用命令行指定的图片 AES/XOR 密钥（跳过 kvcomm 推导）")
    return ImageKey(aes=raw_key, xor=xor, aes_text=raw_key.decode("utf-8", errors="replace"), origin="manual")


def _kvcomm_candidates(data_dir: str, home_dir: str) -> list[str]:
    base_cont = home_dir + "/Library/Containers/com.tencent.xinWeChat/Data"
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


def _collect_kvcomm_codes(dirs: list[str]) -> list[int]:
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


def _candidate_wxids(data_dir: str, explicit_wxid: str | None = None) -> list[str]:
    out = []

    def push(w):
        if w and w not in out:
            out.append(w)
        cw = messages.clean_wxid(w) if w else ""
        if cw and cw not in out:
            out.append(cw)

    if explicit_wxid:
        push(explicit_wxid)
    base = os.path.basename(data_dir.rstrip("/"))
    push(base)
    if not data_dir.endswith("_t"):
        parent = os.path.dirname(data_dir)
        try:
            for d in sorted(os.listdir(parent)):
                if d.startswith("wxid_"):
                    push(d)
        except OSError:
            pass
    return out


def _derive_key_from_code(code: int, wxid_clean: str) -> tuple[bytes, int, str]:
    aes_str = hashlib.md5((str(code) + wxid_clean).encode("ascii")).hexdigest()[:16]
    return aes_str.encode("ascii"), code & 0xFF, aes_str


def _verify_key_candidate(
    aes_key: bytes,
    xor_key: int,
    sample_paths: list[str],
    verification_db_dir: str | None,
) -> int:
    """Single verification step; returns full-MD5 (or magic fallback) match count."""
    if len(aes_key) != 16 or len(sample_paths) < 3:
        return 0
    blocks = []
    for p in sample_paths[:12]:
        try:
            with open(p, "rb") as f:
                d = f.read()
        except OSError:
            continue
        if len(d) >= 31 and d[:4] == image_store.V4_FORMAT2_MAGIC:
            blocks.append(d[15:31])
    if len(blocks) < 3:
        return 0
    prefixes = (b"\xff\xd8\xff", b"\x89PNG", b"wxgf", b"GIF8")
    for b in blocks:
        try:
            pt = image_store.aes_ecb_decrypt(aes_key, b)
        except Exception:  # noqa: BLE001
            return 0
        if not pt.startswith(prefixes):
            return 0

    size_to_md5: dict[int, set[str]] = {}
    hpath = os.path.join(verification_db_dir, "hardlink", "hardlink.db") if verification_db_dir else ""
    if hpath and os.path.exists(hpath):
        try:
            con = db_source.open_ro(hpath)
            try:
                for sz, m in con.execute("SELECT file_size, md5 FROM image_hardlink_info_v4"):
                    size_to_md5.setdefault(sz, set()).add(m)
            finally:
                con.close()
        except Exception:  # noqa: BLE001
            size_to_md5 = {}

    ok = 0
    for p in sample_paths[:12]:
        try:
            with open(p, "rb") as f:
                raw = f.read()
            sz = os.path.getsize(p)
        except OSError:
            continue
        expected_md5s = size_to_md5.get(sz)
        try:
            dec = image_store.decrypt_dat_bytes(raw, aes_key, xor_key)
        except Exception:  # noqa: BLE001
            return 0
        if not image_store.image_kind(dec):
            return 0
        if expected_md5s and hashlib.md5(dec).hexdigest() in expected_md5s:
            ok += 1
        elif not expected_md5s and image_store.image_kind(dec):
            ok += 1
    return ok


def _safe_memory_scan_for_key(sample_paths: list[str]) -> tuple[bytes, int] | None:
    """Optional fallback: lldb ReadMemory dump with guaranteed detach, then strict multi-block scan."""
    pids = subprocess.run(["pgrep", "-f", r"^/Applications/WeChat\.app/Contents/MacOS/WeChat$"], capture_output=True, text=True).stdout.split()
    if not pids:
        raise ImageKeyError("微信未运行，无法执行内存扫描兜底")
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
        if len(d) >= 31 and d[:4] == image_store.V4_FORMAT2_MAGIC:
            blocks.append(d[15:31])
    blocks = blocks[:5]
    if len(blocks) < 3:
        raise ImageKeyError("可用于内存密钥验证的 .dat 样本不足")

    with tempfile.TemporaryDirectory(prefix="wx_keyscan_") as td:
        dump_bin = os.path.join(td, "dump.bin")
        meta_json = os.path.join(td, "meta.json")
        reg_json = os.path.join(td, "regions.json")
        with open(reg_json, "w", encoding="utf-8") as f:
            json.dump(regions, f)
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
            return all(good_prefix(image_store.aes_ecb_decrypt(k, blk)) for blk in blocks)

        with open(dump_bin, "rb") as f:
            raw = f.read()
        candidates = set()
        n = len(raw)
        for i in range(0, n - 16):
            seg = raw[i : i + 16]
            if seg.count(0) <= 2:
                candidates.add(seg)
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
                return k, 0
    return None


def resolve_image_keys(
    data_dir: str,
    *,
    aes_key: str | None = None,
    xor_key: str | int | None = None,
    wxid: str | None = None,
    force_recompute: bool = False,
    scan_memory: bool = False,
    verification_db_dir: str | None = None,
    cache_file: str | None = None,
    home_dir: str | None = None,
) -> ImageKey:
    if aes_key:
        return _manual_key(aes_key, xor_key)
    if not data_dir or not os.path.isdir(data_dir):
        raise ImageKeyError("未找到微信账号数据目录（xwechat_files/...），请用 --data-dir 指定")
    account_key = os.path.basename(data_dir.rstrip("/"))
    sample_paths = image_store.sample_dat_files(data_dir, 24)
    if not sample_paths:
        raise ImageKeyError(f"在 {data_dir}/msg/attach 下未找到 V4Format2 (.dat) 图片样本，无法校验密钥")
    cache_path = cache_file or cache_key_file()

    if not force_recompute:
        cached = load_cached_key(account_key, cache_file=cache_path)
        if cached is not None:
            if _verify_key_candidate(cached.aes, cached.xor, sample_paths, verification_db_dir) > 0:
                info(f"复用已验证缓存密钥（来自 {cache_path}）")
                return cached

    info("从本地 kvcomm 缓存计算候选图片密钥（无需扫描内存）...")
    dirs = _kvcomm_candidates(data_dir, home_dir or os.path.expanduser("~"))
    codes = _collect_kvcomm_codes(dirs)
    wxids = _candidate_wxids(data_dir, wxid)
    info(f"找到 kvcomm code {len(codes)} 个（目录 {dirs[:2]}），账号候选 {len(wxids)} 个: {wxids[:6]}")

    for code in codes:
        for w in wxids:
            aes_bytes, xor, aes_str = _derive_key_from_code(code, messages.clean_wxid(w))
            ok = _verify_key_candidate(aes_bytes, xor, sample_paths, verification_db_dir)
            if ok > 0:
                key = ImageKey(
                    aes=aes_bytes,
                    xor=xor,
                    aes_text=aes_str,
                    origin="derived",
                    kvcomm_code=code,
                    wxid_used=w,
                    verified_md5_files=ok,
                    verified_at=dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                )
                save_cached_key(account_key, key, cache_file=cache_path)
                return key

    if scan_memory:
        info("kvcomm 计算未命中，尝试安全的 lldb 内存扫描兜底...")
        res = _safe_memory_scan_for_key(sample_paths)
        if res:
            aes_bytes, xor = res
            final_xor = xor or DEFAULT_XOR_KEY
            if xor == 0:
                with open(sample_paths[0], "rb") as f:
                    d = f.read()
                t0, t1 = d[-2], d[-1]
                xk = t0 ^ 0xFF
                if xk == (t1 ^ 0xD9):
                    final_xor = xk
            key = ImageKey(
                aes=aes_bytes,
                xor=final_xor,
                aes_text=None,
                origin="memory_scan",
                verified_by="memory_scan_blocks",
                verified_at=dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            )
            save_cached_key(account_key, key, cache_file=cache_path)
            return key
    raise ImageKeyError("自动推导图片密钥失败。可尝试：1) 确认 --data-dir 指向当前账号目录；2) 加 --scan-memory 并先在微信打开 2-3 张大图后再试（--scan-memory 可加内存扫描兜底）")
