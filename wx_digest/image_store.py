"""Decrypt WeChat `.dat` images and own the image-output lifecycle.

This module concentrates the duplicated key-fetch → locate → decrypt → save →
wxgf-convert → rename loop that used to be repeated by `digest`, `export-images`,
and `decrypt-dat`. Callers pass already-resolved AES/XOR keys and receive
structured per-message results; `raw_wxgf` staging and `final_map` bookkeeping
never cross the seam.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil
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
                            if ent.name.endswith("_t.dat"):
                                q = "thumb"
                            elif ent.name.endswith("_h.dat"):
                                q = "hd"
                            else:
                                q = "original"
                            by_size.setdefault(st.st_size, []).append((ent.path, st.st_mtime, q))
                    except OSError:
                        continue
        except OSError:
            continue
    return by_size


def locate_dat_for_message(rcon, disk_by_size: dict, svr_id: int, ct: int):
    """Return (path, quality) or (None, None) using resource type→encrypted-size mapping."""
    orig_sizes, hd_sizes, thumb_sizes = [], [], []
    seen_sizes = []
    for mid_row in rcon.execute("SELECT message_id FROM MessageResourceInfo WHERE message_svr_id=?", (svr_id,)):
        mid = mid_row[0]
        for dtype, sz in rcon.execute("SELECT type, size FROM MessageResourceDetail WHERE message_id=?", (mid,)):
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

    def best_match(szs, qualities):
        cands = []
        for sz in szs:
            for p, mt, q in disk_by_size.get(sz, []):
                if q in qualities:
                    cands.append((abs(mt - ct), p, q))
        if not cands:
            return None, None
        cands.sort(key=lambda x: x[0])
        return cands[0][1], cands[0][2]

    p, _q = best_match(orig_sizes, ("original",))
    if p:
        return p, "original"
    p, _q = best_match(hd_sizes, ("hd", "original"))
    if p:
        return p, "hd" if p.endswith("_h.dat") else "original"
    p, _q = best_match(thumb_sizes, ("thumb",))
    if p:
        return p, "thumbnail"
    p, _q = best_match(seen_sizes, ("original", "hd", "thumb"))
    if p:
        qual = "thumbnail" if p.endswith("_t.dat") else ("hd" if p.endswith("_h.dat") else "original")
        return p, qual
    return None, None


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
    helper = _ensure_wxdat_helper()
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


def _save_decrypted_payload(payload: bytes, out_path_base: str) -> tuple[str | None, str]:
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
    rcon = db_source.open_ro(os.path.join(db_dir, "message", "message_resource.db"))
    items: list[ImageExportItem] = []
    try:
        disk_by_size = build_disk_dat_index(data_dir)
        for idx, row in enumerate(image_rows):
            svid, ct = row["serverId"], row["ts"]
            src_path, quality = locate_dat_for_message(rcon, disk_by_size, svid, ct)
            if src_path and not allow_thumbs and quality == "thumbnail":
                src_path, quality = None, "missing"
            if not src_path:
                quality = "missing"

            ts_str = dt.datetime.fromtimestamp(ct).strftime("%Y%m%d_%H%M%S")
            base_name = f"{ts_str}_{idx:04d}"
            status = "skipped"
            staged = None
            if src_path:
                try:
                    payload = decrypt_dat_bytes(Path(src_path).read_bytes(), aes_key, xor_key)
                    staged, kind = _save_decrypted_payload(payload, os.path.join(staging_dir, base_name))
                    if staged:
                        status = "ok"
                except Exception as e:  # noqa: BLE001
                    info(f"图片解密失败 idx={idx} {src_path}: {e}")
                    status = "error"
                    quality = "missing"
                    staged = None

            msg_key = tuple(row["_key"]) if row.get("_key") is not None else None
            items.append(
                ImageExportItem(
                    idx=idx,
                    msg_key=msg_key,
                    local_id=row.get("localId"),
                    time=dt.datetime.fromtimestamp(ct).strftime("%Y-%m-%d %H:%M:%S"),
                    server_id=svid,
                    sender=row.get("sender", ""),
                    source_dat=src_path,
                    quality=quality,
                    status=status,
                    file=staged,
                )
            )
    finally:
        rcon.close()

    raw_wxgf = [it.file for it in items if it.file and it.file.endswith(".wxgf")]
    converted = _convert_wxgf_files(raw_wxgf, conversion_dir, keep_wxgf=keep_wxgf)
    for it in items:
        if it.file and it.file in converted:
            it.file = converted[it.file]
    return items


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
        if it.file and os.path.exists(it.file):
            ext = os.path.splitext(it.file)[1].lower() or ".jpg"
            ts_compact = it.time.replace("-", "").replace(":", "").replace(" ", "_")
            final_name = f"{ts_compact}_{it.idx:04d}{ext}"
            dest = os.path.join(image_dir, final_name)
            if os.path.abspath(it.file) != os.path.abspath(dest):
                shutil.move(it.file, dest)
            it.file = dest
            it.rel_file = f"images/{final_name}"
        else:
            it.file = None
            it.rel_file = None
        manifest.append(
            {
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
        )

    _rmdir_if_empty(staging_dir)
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
    """Decrypt standalone `.dat` files for `decrypt-dat`; returns ok/failed items."""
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
            payload = decrypt_dat_bytes(Path(src).read_bytes(), aes_key, xor_key)
        except Exception as e:  # noqa: BLE001
            info(f"跳过 {src}: {e}")
            items.append(it)
            continue
        rel_hint = os.path.splitext(os.path.basename(src))[0]
        staged, kind = _save_decrypted_payload(payload, os.path.join(out_dir, f"{idx:05d}_{rel_hint}"))
        if staged:
            it.status = "ok"
            it.file = staged
        items.append(it)

    raw_wxgf = [it.file for it in items if it.file and it.file.endswith(".wxgf")]
    converted = _convert_wxgf_files(raw_wxgf, out_dir, keep_wxgf=keep_wxgf)
    for it in items:
        if it.file and it.file in converted:
            it.file = converted[it.file]
    return items
