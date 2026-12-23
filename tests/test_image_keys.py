import hashlib
import os
import shutil
import sqlite3
import tempfile
import unittest

from wx_digest import image_keys
from tests.fixtures import encrypt_v4_dat, make_jpeg_bytes

CODE = 424242
ACCT = "acctdemo"
XOR = CODE & 0xFF
AES_TEXT = hashlib.md5((str(CODE) + ACCT).encode("ascii")).hexdigest()[:16]
AES_BYTES = AES_TEXT.encode("ascii")


class ImageKeyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = os.path.join(self.root, "xwechat_files", ACCT)
        attach = os.path.join(self.data_dir, "msg", "attach", "a", "2026-12", "Img")
        os.makedirs(attach)
        self.kvcomm = os.path.join(self.data_dir, "net", "kvcomm")
        os.makedirs(self.kvcomm)
        self.cache_file = os.path.join(self.root, "cache", "img_keys.json")
        self.home = os.path.join(self.root, "home")
        self.db_dir = os.path.join(self.root, "verify_db")

        hcon = sqlite3.connect(os.path.join(self._make_hardlink_dir(), "hardlink.db"))
        hcon.execute("CREATE TABLE image_hardlink_info_v4(file_size INTEGER, md5 TEXT)")
        for i in range(3):
            payload = make_jpeg_bytes(f"IMG-{i}".encode())
            raw = encrypt_v4_dat(payload, AES_BYTES, XOR)
            path = os.path.join(attach, f"img_{i}.dat")
            with open(path, "wb") as f:
                f.write(raw)
            os.utime(path, (1000 + i, 1000 + i))
            hcon.execute(
                "INSERT INTO image_hardlink_info_v4(file_size, md5) VALUES (?, ?)",
                (len(raw), hashlib.md5(payload).hexdigest()),
            )
        hcon.commit()
        hcon.close()
        # Wrong candidate first (sorted by code), correct code later.
        for code in (100, CODE):
            with open(os.path.join(self.kvcomm, f"key_{code}_x.statistic"), "w", encoding="utf-8") as f:
                f.write("{}")

    def _make_hardlink_dir(self) -> str:
        d = os.path.join(self.db_dir, "hardlink")
        os.makedirs(d, exist_ok=True)
        return d

    def test_derive_verify_and_cache_roundtrip(self):
        key = image_keys.resolve_image_keys(
            self.data_dir,
            cache_file=self.cache_file,
            home_dir=self.home,
            verification_db_dir=self.db_dir,
        )
        self.assertEqual(key.aes, AES_BYTES)
        self.assertEqual(key.xor, XOR)
        self.assertEqual(key.origin, "derived")
        self.assertEqual(key.kvcomm_code, CODE)
        self.assertEqual(key.wxid_used, ACCT)
        self.assertEqual(key.verified_md5_files, 3)
        self.assertEqual(oct(os.stat(self.cache_file).st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(os.path.dirname(self.cache_file)).st_mode & 0o777), "0o700")

        shutil.rmtree(self.kvcomm)
        cached = image_keys.resolve_image_keys(
            self.data_dir,
            cache_file=self.cache_file,
            home_dir=self.home,
            verification_db_dir=self.db_dir,
        )
        self.assertEqual(cached.aes, AES_BYTES)
        self.assertEqual(cached.xor, XOR)
        self.assertEqual(cached.origin, "cache")

        with self.assertRaises(image_keys.ImageKeyError):
            image_keys.resolve_image_keys(
                self.data_dir,
                cache_file=self.cache_file,
                home_dir=self.home,
                verification_db_dir=self.db_dir,
                force_recompute=True,
            )

    def test_manual_key_and_invalid_length(self):
        key = image_keys.resolve_image_keys("", aes_key="0123456789abcdef", xor_key="0x1f")
        self.assertEqual(key.aes, b"0123456789abcdef")
        self.assertEqual(key.xor, 31)
        self.assertEqual(key.origin, "manual")
        self.assertEqual(key.aes_text, "0123456789abcdef")

        hex_key = image_keys.resolve_image_keys("", aes_key=bytes(range(16)).hex())
        self.assertEqual(hex_key.aes, bytes(range(16)))
        self.assertEqual(hex_key.xor, image_keys.DEFAULT_XOR_KEY)

        with self.assertRaisesRegex(image_keys.ImageKeyError, "16"):
            image_keys.resolve_image_keys("", aes_key="short")

    def test_rejects_non_v4_sample_dir(self):
        empty = os.path.join(self.root, "empty_data")
        os.makedirs(empty)
        with self.assertRaisesRegex(image_keys.ImageKeyError, "未找到 V4Format2"):
            image_keys.resolve_image_keys(
                empty,
                cache_file=self.cache_file,
                home_dir=self.home,
                verification_db_dir=self.db_dir,
            )


if __name__ == "__main__":
    unittest.main()
