"""SQLCipher 4 页解密、WAL 回放与本地镜像缓存测试（全部使用合成密钥与临时库）。"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import os
import shutil
import sqlite3
import stat
import struct
import tempfile
import unittest
from unittest import mock

from wx_digest import cli, db_crypto, db_source

TEST_KEY = bytes.fromhex("00112233445566778899aabbccddeefffedcba98765432100123456789abcdef")
WRONG_KEY = bytes(range(32))
SALT = b"0123456789abcdef"


def _aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    try:
        from Crypto.Cipher import AES

        return AES.new(key, AES.MODE_CBC, iv).encrypt(data)
    except ImportError:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return enc.update(data) + enc.finalize()


def _ref_keys(raw_key: bytes, salt: bytes) -> tuple[bytes, bytes]:
    enc_key = hashlib.pbkdf2_hmac("sha512", raw_key, salt, 256000, dklen=32)
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=32)
    return enc_key, mac_key


def encrypt_page_ref(raw_key: bytes, salt: bytes, pgno: int, plain_page: bytes, iv_seed: int) -> bytes:
    enc_key, mac_key = _ref_keys(raw_key, salt)
    assert len(plain_page) == db_crypto.PAGE_SIZE
    start = 16 if pgno == 1 else 0
    body_end = 4096 - 80
    iv = bytes(((iv_seed + i) % 256 for i in range(16)))
    body_enc = _aes_cbc_encrypt(enc_key, iv, plain_page[start:body_end])
    page = bytearray(4096)
    if pgno == 1:
        page[:16] = salt
    page[start:body_end] = body_enc
    page[4016:4032] = iv
    mac = hmac.new(mac_key, bytes(page[start:4032]) + struct.pack("<I", pgno), hashlib.sha512).digest()
    page[4032:4096] = mac
    return bytes(page)


def encrypt_db_ref(plain: bytes, raw_key: bytes = TEST_KEY, salt: bytes = SALT) -> bytes:
    assert len(plain) % 4096 == 0
    out = bytearray()
    for i in range(len(plain) // 4096):
        pgno = i + 1
        out.extend(encrypt_page_ref(raw_key, salt, pgno, plain[i * 4096 : (i + 1) * 4096], (i * 37) & 0xFF))
    return bytes(out)


def _checksum_ref(data: bytes, big_endian: bool, s0: int, s1: int) -> tuple[int, int]:
    fmt = ">" if big_endian else "<"
    for off in range(0, len(data) - 7, 8):
        a, b = struct.unpack_from(fmt + "II", data, off)
        s0 = (s0 + a + s1) & 0xFFFFFFFF
        s1 = (s1 + b + s0) & 0xFFFFFFFF
    return s0, s1


def make_wal_frame(
    wal_so_far: bytes,
    pgno: int,
    commit: int,
    enc_page: bytes,
    wal_salt: tuple[int, int] = (11, 22),
    big_endian: bool = True,
) -> bytes:
    if len(wal_so_far) == 32:
        s0, s1 = struct.unpack_from(">II", wal_so_far, 24)
    else:
        s0, s1 = struct.unpack_from(">II", wal_so_far, len(wal_so_far) - 4096 - 8)
    fh_head = struct.pack(">II", pgno, commit)
    s0, s1 = _checksum_ref(fh_head, big_endian, s0, s1)
    s0, s1 = _checksum_ref(enc_page, big_endian, s0, s1)
    salt_bytes = struct.pack(">II", *wal_salt)
    return fh_head + salt_bytes + struct.pack(">II", s0, s1) + enc_page


def make_wal_header(wal_salt: tuple[int, int] = (11, 22), big_endian: bool = True) -> bytes:
    magic = 0x377F0683 if big_endian else 0x377F0682
    head = struct.pack(">IIIIII", magic, 3007000, 4096, 0, *wal_salt)
    c0, c1 = _checksum_ref(head, big_endian, 0, 0)
    return head + struct.pack(">II", c0, c1)


def _libsqlite3():
    import ctypes
    import ctypes.util

    lib = ctypes.CDLL(ctypes.util.find_library("sqlite3") or "/usr/lib/libsqlite3.dylib")
    lib.sqlite3_open_v2.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_char_p]
    lib.sqlite3_open_v2.restype = ctypes.c_int
    lib.sqlite3_file_control.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
    lib.sqlite3_file_control.restype = ctypes.c_int
    lib.sqlite3_exec.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p)]
    lib.sqlite3_exec.restype = ctypes.c_int
    lib.sqlite3_close.argtypes = [ctypes.c_void_p]
    lib.sqlite3_close.restype = ctypes.c_int
    return lib


def make_sqlite_db(path: str, setup_sql: list[str]) -> bytes:
    """用 SQLITE_FCNTL_RESERVE_BYTES=38 建 reserve=80 的 4096 页 SQLite 库（与 SQLCipher 明文布局一致）。"""
    import ctypes

    if os.path.exists(path):
        os.remove(path)
    lib = _libsqlite3()
    handle = ctypes.c_void_p()
    rc = lib.sqlite3_open_v2(os.fsencode(path), ctypes.byref(handle), 0x2 | 0x4, None)
    assert rc == 0, f"sqlite3_open_v2 failed: {rc}"
    try:
        for pragma in ("PRAGMA page_size = 4096", "PRAGMA journal_mode = DELETE"):
            rc = lib.sqlite3_exec(handle, pragma.encode(), None, None, None)
            assert rc == 0, f"pragma failed: {rc}"
        reserve = ctypes.c_int(80)
        rc = lib.sqlite3_file_control(handle, b"main", 38, ctypes.byref(reserve))
        assert rc == 0, f"SQLITE_FCNTL_RESERVE_BYTES failed: {rc}"
        for sql in setup_sql:
            errmsg = ctypes.c_char_p()
            rc = lib.sqlite3_exec(handle, sql.encode("utf-8"), None, None, ctypes.byref(errmsg))
            assert rc == 0, f"SQL failed ({sql}): {rc}"
    finally:
        lib.sqlite3_close(handle)
    with open(path, "rb") as f:
        data = f.read()
    assert data.startswith(db_crypto.SQLITE_MAGIC)
    assert data[20] == 80
    assert len(data) % 4096 == 0
    return data


def query_all(db_path: str, sql: str) -> list:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


class DbCryptoTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        home_patch = mock.patch.dict(os.environ, {"HOME": self.root}, clear=False)
        home_patch.start()
        self.addCleanup(home_patch.stop)

    def test_parse_db_key(self):
        self.assertEqual(db_crypto.parse_db_key("  " + TEST_KEY.hex().upper() + "\n"), TEST_KEY)
        for bad in ("abc", "g" * 64, "11" * 31):
            with self.assertRaises(db_crypto.DbCryptoError):
                db_crypto.parse_db_key(bad)

    def test_page_cipher_zero_page_and_magic(self):
        pc = db_crypto.PageCipher(TEST_KEY, SALT)
        self.assertEqual(pc.decrypt_page(2, db_crypto.ZERO_PAGE), db_crypto.ZERO_PAGE)
        plain1 = bytearray(4096)
        plain1[:16] = db_crypto.SQLITE_MAGIC
        plain1[100:110] = b"0123456789"
        enc = encrypt_page_ref(TEST_KEY, SALT, 1, bytes(plain1), 1)
        dec = pc.decrypt_page(1, enc)
        self.assertEqual(dec[:16], db_crypto.SQLITE_MAGIC)
        self.assertEqual(dec[100:110], b"0123456789")
        self.assertEqual(dec[4016:], bytes(80))

    def test_decrypt_multi_page_without_wal_and_header_patch(self):
        plain = make_sqlite_db(
            os.path.join(self.root, "src_plain.db"),
            [
                "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)",
                *[f"INSERT INTO t (id, v) VALUES ({i}, '{i:06d}-" + "x" * 300 + "')" for i in range(1, 200)],
            ],
        )
        enc_path = os.path.join(self.root, "enc.db")
        with open(enc_path, "wb") as f:
            f.write(encrypt_db_ref(plain))
        out_path = os.path.join(self.root, "out", "plain.db")
        r = db_crypto.decrypt_db_file(enc_path, out_path, TEST_KEY)
        self.assertFalse(r["plain_passthrough"])
        self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
        rows = query_all(out_path, "SELECT count(*) FROM t")
        self.assertEqual(rows, [(199,)])
        with open(out_path, "rb") as f:
            head = f.read(100)
        self.assertEqual(head[:16], db_crypto.SQLITE_MAGIC)
        self.assertEqual(head[18], 1)
        self.assertEqual(head[19], 1)
        self.assertEqual(int.from_bytes(head[28:32], "big"), r["pages"])
        self.assertEqual(head[92:96], head[24:28])
        self.assertEqual(int.from_bytes(head[28:32], "big") * 4096, os.path.getsize(out_path))
        integrity = query_all(out_path, "PRAGMA integrity_check")
        self.assertEqual(integrity, [("ok",)])

    def test_wal_committed_replay_uncommitted_tail_and_corruption(self):
        base = make_sqlite_db(
            os.path.join(self.root, "base.db"),
            ["CREATE TABLE t (v TEXT)", "INSERT INTO t VALUES ('base_row')"],
        )
        base_pages = len(base) // 4096
        salt0, salt1 = 11, 22
        wal_header = make_wal_header((salt0, salt1), big_endian=True)

        committed_path = os.path.join(self.root, "committed.db")
        shutil.copyfile(os.path.join(self.root, "base.db"), committed_path)
        con = sqlite3.connect(committed_path)
        con.execute("INSERT INTO t VALUES ('committed_1')")
        con.execute("INSERT INTO t VALUES ('committed_2')")
        con.commit()
        con.close()
        with open(committed_path, "rb") as f:
            committed_plain = f.read()
        target_pages = len(committed_plain) // 4096

        dirty_path = os.path.join(self.root, "dirty.db")
        shutil.copyfile(committed_path, dirty_path)
        con = sqlite3.connect(dirty_path)
        con.execute("CREATE TABLE uncommitted_marker (v TEXT)")
        con.execute("INSERT INTO uncommitted_marker VALUES ('must_not_appear')")
        con.commit()
        con.close()
        with open(dirty_path, "rb") as f:
            dirty_plain = f.read()

        changed = [
            pgno
            for pgno in range(1, max(len(base), len(committed_plain)) // 4096 + 1)
            if committed_plain[(pgno - 1) * 4096 : pgno * 4096] != base[(pgno - 1) * 4096 : pgno * 4096]
        ]
        self.assertTrue(changed)
        wal = bytearray(wal_header)
        for idx, pgno in enumerate(changed):
            frame_plain = committed_plain[(pgno - 1) * 4096 : pgno * 4096]
            ep = encrypt_page_ref(TEST_KEY, SALT, pgno, frame_plain, 100 + idx)
            commit = target_pages if idx == len(changed) - 1 else 0
            wal.extend(make_wal_frame(bytes(wal), pgno, commit, ep, (salt0, salt1), True))

        committed_frames = (len(wal) - 32) // (24 + 4096)
        dirty_pages = max(1, (len(dirty_plain) // 4096) - base_pages)
        for i in range(dirty_pages):
            pgno = base_pages + 1 + i
            frame_plain = dirty_plain[(pgno - 1) * 4096 : pgno * 4096]
            ep = encrypt_page_ref(TEST_KEY, SALT, pgno, frame_plain, 200 + i)
            wal.extend(make_wal_frame(bytes(wal), pgno, 0, ep, (salt0, salt1), True))

        self.assertGreater(len(wal), 32 + committed_frames * (24 + 4096))
        enc_main = encrypt_db_ref(base)
        src = os.path.join(self.root, "wal_case.db")
        with open(src, "wb") as f:
            f.write(enc_main)
        with open(src + "-wal", "wb") as f:
            f.write(wal)

        out = os.path.join(self.root, "wal_case_plain.db")
        r = db_crypto.decrypt_db_file(src, out, TEST_KEY)
        self.assertEqual(r["wal_frames"], committed_frames)
        vals = [x[0] for x in query_all(out, "SELECT v FROM t ORDER BY rowid")]
        self.assertEqual(vals, ["base_row", "committed_1", "committed_2"])
        tables = [x[0] for x in query_all(out, "SELECT name FROM sqlite_master WHERE type='table'")]
        self.assertIn("t", tables)
        self.assertNotIn("uncommitted_marker", tables)
        self.assertEqual(query_all(out, "PRAGMA integrity_check"), [("ok",)])

        # 破坏第一帧之后的某帧 checksum：回放必须截断在最后一个完整已提交事务之前
        bad_wal = bytearray(wal)
        bad_frame_start = 32 + 24 + 4096  # 第 2 帧起始（若只有 1 个已提交帧，此偏移在未提交尾部）
        if committed_frames >= 2:
            bad_wal[bad_frame_start + 24 + 100] ^= 0xFF
            with open(src + "-wal", "wb") as f:
                f.write(bad_wal)
            out2 = os.path.join(self.root, "wal_trunc_plain.db")
            r2 = db_crypto.decrypt_db_file(src, out2, TEST_KEY)
            self.assertLess(r2["wal_frames"], committed_frames)
            self.assertEqual(query_all(out2, "PRAGMA integrity_check"), [("ok",)])

        # 无效 WAL 头应忽略 WAL 内容，直接给出主文件快照
        with open(src + "-wal", "wb") as f:
            f.write(b"\x00" * 32)
        out3 = os.path.join(self.root, "wal_ignored.db")
        r3 = db_crypto.decrypt_db_file(src, out3, TEST_KEY)
        self.assertEqual(r3["wal_frames"], 0)
        self.assertEqual(query_all(out3, "SELECT v FROM t"), [("base_row",)])

    def test_little_endian_wal_checksum_variant(self):
        plain = make_sqlite_db(os.path.join(self.root, "le.db"), ["CREATE TABLE t (x)"])
        wal = bytearray(make_wal_header((3, 4), big_endian=False))
        enc = encrypt_page_ref(TEST_KEY, SALT, 1, plain[:4096], 5)
        wal.extend(make_wal_frame(bytes(wal), 1, 1, enc, (3, 4), big_endian=False))
        overlay = db_crypto.wal_overlay(bytes(wal))
        self.assertEqual(overlay.frames, 1)
        self.assertIn(1, overlay.pages)

    def test_wrong_key_and_tampered_page_clean_up_temp_files(self):
        plain = make_sqlite_db(os.path.join(self.root, "auth.db"), ["CREATE TABLE t (x)", "INSERT INTO t VALUES (1)"])
        enc = bytearray(encrypt_db_ref(plain))
        src = os.path.join(self.root, "auth_enc.db")
        with open(src, "wb") as f:
            f.write(enc)
        out_dir = os.path.join(self.root, "auth_out")
        os.makedirs(out_dir)
        dst = os.path.join(out_dir, "out.db")

        with self.assertRaisesRegex(db_crypto.DbCryptoError, "HMAC"):
            db_crypto.decrypt_db_file(src, dst, WRONG_KEY)
        self.assertEqual(os.listdir(out_dir), [])

        enc[100] ^= 0x01
        with open(src, "wb") as f:
            f.write(enc)
        with self.assertRaisesRegex(db_crypto.DbCryptoError, "HMAC"):
            db_crypto.decrypt_db_file(src, dst, TEST_KEY)
        self.assertEqual(os.listdir(out_dir), [])

    def test_plain_sqlite_passthrough_uses_consistent_backup(self):
        plain_path = os.path.join(self.root, "already_plain.db")
        make_sqlite_db(plain_path, ["CREATE TABLE t (x)", "INSERT INTO t VALUES (42)"])
        dst = os.path.join(self.root, "copied.db")
        r = db_crypto.decrypt_db_file(plain_path, dst, TEST_KEY)
        self.assertTrue(r["plain_passthrough"])
        self.assertEqual(query_all(dst, "SELECT x FROM t"), [(42,)])

    def test_ensure_db_mirror_incremental_subset_and_permissions(self):
        raw = os.path.join(self.root, "acct_raw", "db_storage")
        for rel in ("contact", "message", "sns"):
            os.makedirs(os.path.join(raw, rel), exist_ok=True)
        contact_plain = make_sqlite_db(
            os.path.join(self.root, "c.db"), ["CREATE TABLE contact (username TEXT)", "INSERT INTO contact VALUES ('alice')"]
        )
        msg_plain = make_sqlite_db(
            os.path.join(self.root, "m.db"), ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('m0')"]
        )
        biz_plain = make_sqlite_db(os.path.join(self.root, "b.db"), ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('biz')"])
        sns_plain = make_sqlite_db(os.path.join(self.root, "s.db"), ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('sns')"])

        def write_enc(rel: str, plain: bytes):
            p = os.path.join(raw, rel)
            with open(p, "wb") as f:
                f.write(encrypt_db_ref(plain))
            return p

        c_path = write_enc("contact/contact.db", contact_plain)
        m_path = write_enc("message/message_0.db", msg_plain)
        write_enc("message/biz_message_0.db", biz_plain)
        write_enc("sns/sns.db", sns_plain)

        mirror = os.path.join(self.root, "mirror")
        prog = []
        m1 = db_source.ensure_db_mirror(raw, mirror, TEST_KEY, needed_only=True, on_progress=prog.append)
        self.assertEqual(m1, mirror)
        self.assertEqual(stat.S_IMODE(os.stat(mirror).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(mirror, "contact")).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(mirror, ".manifest.json")).st_mode), 0o600)
        self.assertEqual(query_all(os.path.join(mirror, "contact", "contact.db"), "SELECT username FROM contact"), [("alice",)])
        self.assertFalse(os.path.exists(os.path.join(mirror, "message", "biz_message_0.db")))
        self.assertFalse(os.path.exists(os.path.join(mirror, "sns", "sns.db")))

        with mock.patch.object(db_crypto, "decrypt_db_file", wraps=db_crypto.decrypt_db_file) as spy:
            db_source.ensure_db_mirror(raw, mirror, TEST_KEY, needed_only=True)
            self.assertEqual(spy.call_count, 0)

        time_ns = os.stat(m_path).st_mtime_ns
        msg_plain2 = make_sqlite_db(
            os.path.join(self.root, "m2.db"), ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('m0_updated')"]
        )
        write_enc("message/message_0.db", msg_plain2)
        os.utime(m_path, ns=(time_ns + 2_000_000_000, time_ns + 2_000_000_000))
        with mock.patch.object(db_crypto, "decrypt_db_file", wraps=db_crypto.decrypt_db_file) as spy:
            db_source.ensure_db_mirror(raw, mirror, TEST_KEY, needed_only=True)
            self.assertEqual(spy.call_count, 1)
        self.assertEqual(query_all(os.path.join(mirror, "message", "message_0.db"), "SELECT v FROM t"), [("m0_updated",)])

        with open(os.path.join(mirror, ".manifest.json"), encoding="utf-8") as mf:
            manifest = json.load(mf)
        self.assertNotIn(TEST_KEY.hex(), json.dumps(manifest))
        self.assertIn("contact/contact.db", manifest["files"])
        self.assertEqual(c_path, os.path.join(raw, "contact", "contact.db"))

    def test_resolve_db_dir_key_priority_and_explicit_dir(self):
        acct = os.path.join(self.root, "acct_a")
        raw = os.path.join(acct, "db_storage")
        os.makedirs(os.path.join(raw, "contact"), exist_ok=True)
        plain = make_sqlite_db(os.path.join(self.root, "p.db"), ["CREATE TABLE contact (username)", "INSERT INTO contact VALUES ('u1')"])
        with open(os.path.join(raw, "contact", "contact.db"), "wb") as f:
            f.write(encrypt_db_ref(plain))

        chatlog_home = os.path.join(self.root, "empty_chatlog_home")
        os.makedirs(chatlog_home)
        cfg_key = os.path.join(chatlog_home, "chatlog-server.json")
        with open(cfg_key, "w", encoding="utf-8") as f:
            json.dump({"data_key": TEST_KEY.hex(), "data_dir": acct, "work_dir": os.path.join(self.root, "nonexistent_wd")}, f)

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WX_DIGEST_DB_KEY", None)
            resolved = db_source.resolve_db_dir(
                chatlog_home=chatlog_home,
                data_dir=acct,
                db_dir=None,
                db_key=None,
                db_cache_dir=os.path.join(self.root, "mirror_a"),
            )
            self.assertEqual(query_all(os.path.join(resolved, "contact", "contact.db"), "SELECT username FROM contact"), [("u1",)])

            with self.assertRaisesRegex(db_crypto.DbCryptoError, "HMAC"):
                db_source.resolve_db_dir(
                    chatlog_home=chatlog_home,
                    data_dir=acct,
                    db_dir=None,
                    db_key=WRONG_KEY.hex(),
                    db_cache_dir=os.path.join(self.root, "mirror_wrong"),
                )
            self.assertFalse(os.path.exists(os.path.join(os.path.join(self.root, "mirror_wrong"), "contact", "contact.db")))

        plain_mirror = os.path.join(self.root, "plain_mirror")
        os.makedirs(os.path.join(plain_mirror, "contact"))
        shutil.copyfile(os.path.join(self.root, "p.db"), os.path.join(plain_mirror, "contact", "contact.db"))
        self.assertEqual(
            db_source.resolve_db_dir(
                chatlog_home=chatlog_home,
                data_dir=acct,
                db_dir=plain_mirror,
                db_key=None,
                db_cache_dir=None,
            ),
            plain_mirror,
        )

        empty_chatlog_home = os.path.join(self.root, "no_key_home")
        os.makedirs(empty_chatlog_home)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WX_DIGEST_DB_KEY", None)
            with self.assertRaisesRegex(db_crypto.DbCryptoError, "WX_DIGEST_DB_KEY"):
                db_source.resolve_db_dir(
                    chatlog_home=empty_chatlog_home,
                    data_dir=acct,
                    db_dir=None,
                    db_key=None,
                    db_cache_dir=os.path.join(self.root, "mk2"),
                )

    def test_verification_dir_missing_key_falls_back_but_wrong_explicit_key_raises(self):
        acct = os.path.join(self.root, "verify_acct")
        raw = os.path.join(acct, "db_storage")
        os.makedirs(os.path.join(raw, "contact"), exist_ok=True)
        plain = make_sqlite_db(os.path.join(self.root, "v.db"), ["CREATE TABLE contact (username)"])
        with open(os.path.join(raw, "contact", "contact.db"), "wb") as f:
            f.write(encrypt_db_ref(plain))
        chatlog_home = os.path.join(self.root, "verify_home")
        os.makedirs(chatlog_home)

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WX_DIGEST_DB_KEY", None)
            with self.assertRaises(db_source.DbKeyMissingError):
                db_source.resolve_db_key(chatlog_home=chatlog_home, db_key=None)
            with self.assertRaises(db_source.DbKeyRejectedError):
                db_source.resolve_db_key(chatlog_home=chatlog_home, db_key="not-a-key")

            fallback = db_source.resolve_verification_db_dir(
                chatlog_home=chatlog_home,
                data_dir=acct,
                db_dir=None,
                db_key=None,
                db_cache_dir=os.path.join(self.root, "verify_mirror_missing"),
            )
            self.assertEqual(fallback, os.path.join(chatlog_home, "data", "db_storage"))

            with self.assertRaisesRegex(db_source.DbKeyRejectedError, "HMAC"):
                db_source.resolve_verification_db_dir(
                    chatlog_home=chatlog_home,
                    data_dir=acct,
                    db_dir=None,
                    db_key=WRONG_KEY.hex(),
                    db_cache_dir=os.path.join(self.root, "verify_mirror_wrong"),
                )

    def test_cli_decrypt_db_file_and_directory(self):
        raw = os.path.join(self.root, "cli_db_storage")
        os.makedirs(os.path.join(raw, "contact"), exist_ok=True)
        os.makedirs(os.path.join(raw, "sns"), exist_ok=True)
        plain = make_sqlite_db(os.path.join(self.root, "cp.db"), ["CREATE TABLE t (x)", "INSERT INTO t VALUES (7)"])
        enc = encrypt_db_ref(plain)
        f1 = os.path.join(raw, "contact", "contact.db")
        f2 = os.path.join(raw, "sns", "sns.db")
        with open(f1, "wb") as f:
            f.write(enc)
        with open(f2, "wb") as f:
            f.write(enc)

        chatlog_home = os.path.join(self.root, "cli_home")
        os.makedirs(chatlog_home)
        out1 = os.path.join(self.root, "cli_out1.db")
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"WX_DIGEST_DB_KEY": ""}, clear=False):
            os.environ.pop("WX_DIGEST_DB_KEY", None)
            with contextlib.redirect_stdout(buf):
                cli.main(["--chatlog-home", chatlog_home, "--db-key", TEST_KEY.hex(), "decrypt-db", f1, "--out", out1])
        self.assertEqual(query_all(out1, "SELECT x FROM t"), [(7,)])
        self.assertNotIn(TEST_KEY.hex(), buf.getvalue())

        out_dir = os.path.join(self.root, "cli_out_dir")
        with mock.patch.dict(os.environ, {"WX_DIGEST_DB_KEY": TEST_KEY.hex()}, clear=False):
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(["--chatlog-home", chatlog_home, "decrypt-db", raw, "--out", out_dir])
        self.assertEqual(query_all(os.path.join(out_dir, "contact", "contact.db"), "SELECT x FROM t"), [(7,)])
        self.assertEqual(query_all(os.path.join(out_dir, "sns", "sns.db"), "SELECT x FROM t"), [(7,)])


if __name__ == "__main__":
    unittest.main()
