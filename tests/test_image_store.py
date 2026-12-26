"""精确图片定位（packed_info MD5 / hardlink.db / chat_md5 目录）与解码边界测试。"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wx_digest import image_store
from tests.fixtures import AES_KEY_STR, XOR_KEY, encrypt_v4_dat, make_jpeg_bytes

TALKER = "99887766@chatroom"
CHAT_HASH = hashlib.md5(TALKER.encode("utf-8")).hexdigest()
BASE_CT = 1_800_000_000  # 合成固定时间戳


def _packed_blob_with_md5(md5_hex: str) -> bytes:
    return b"\x08\x01\x12\x26\x0a\x20" + b"\x00" * 2 + b"\x12\x22\x0a\x20" + md5_hex.encode("ascii") + b"\x18\x01"


class PackedMd5Tests(unittest.TestCase):
    def test_marker_primary_and_fallback_hex(self):
        md5 = "deadbeefcafebabe1234567890abcdef"
        self.assertEqual(image_store.extract_md5_from_packed_info(_packed_blob_with_md5(md5)), md5)
        # 64 位连续 hex 不应被 fallback 截成前 32 位
        sha_like = b"9f" * 32
        self.assertIsNone(image_store.extract_md5_from_packed_info(sha_like))
        self.assertEqual(image_store.extract_md5_from_packed_info(b"\x00prefix" + md5.encode() + b"\x00suffix"), md5)
        self.assertIsNone(image_store.extract_md5_from_packed_info(None))
        self.assertIsNone(image_store.extract_md5_from_packed_info(b"\xff\x00\x80garbage"))


class ExactImageLocationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = os.path.join(self.root, "xwechat_files", "acct")
        self.db_dir = os.path.join(self.root, "db_storage")
        os.makedirs(os.path.join(self.db_dir, "message"), exist_ok=True)
        os.makedirs(os.path.join(self.db_dir, "hardlink"), exist_ok=True)

    def _make_rdb(self, rows):
        rdb = os.path.join(self.db_dir, "message", "message_resource.db")
        con = sqlite3.connect(rdb)
        con.execute("CREATE TABLE ChatName2Id(user_name TEXT PRIMARY KEY)")
        con.execute("INSERT INTO ChatName2Id(rowid, user_name) VALUES (1, ?)", (TALKER,))
        con.execute(
            "CREATE TABLE MessageResourceInfo(resource_id INTEGER, chat_id INTEGER, message_local_id INTEGER, "
            "message_create_time INTEGER, message_local_type INTEGER, message_svr_id INTEGER, packed_info BLOB)"
        )
        con.execute("CREATE TABLE MessageResourceDetail(resource_id INTEGER, type INTEGER, size INTEGER, message_id INTEGER)")
        for local_id, svr_id, ct, blob in rows:
            con.execute(
                "INSERT INTO MessageResourceInfo VALUES (?, 1, ?, ?, 3, ?, ?)",
                (svr_id, local_id, ct, svr_id, blob),
            )
            con.execute("INSERT INTO MessageResourceDetail VALUES (?, 131073, 4096, ?)", (svr_id, svr_id))
        con.commit()
        con.close()

    def _write_dat_at(self, rel_under_attach: str, payload: bytes, mtime: int = BASE_CT) -> str:
        p = os.path.join(self.data_dir, "msg", "attach", rel_under_attach)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        Path(p).write_bytes(encrypt_v4_dat(payload, AES_KEY_STR, XOR_KEY))
        os.utime(p, (mtime, mtime))
        return p

    def test_packed_md5_chat_dir_finds_exact_file_despite_identical_size_decoy_and_skips_disk_walk(self):
        real_payload = make_jpeg_bytes(b"REAL-IMAGE-A")
        decoy_payload = make_jpeg_bytes(b"DECOY-IMAGE-B")
        self.assertEqual(len(real_payload), len(decoy_payload))
        self.assertEqual(
            len(encrypt_v4_dat(real_payload, AES_KEY_STR, XOR_KEY)),
            len(encrypt_v4_dat(decoy_payload, AES_KEY_STR, XOR_KEY)),
        )
        real_md5 = hashlib.md5(real_payload).hexdigest()

        # 精确文件放在 chat_md5/YYYY-MM/Img/<md5>.dat
        exact_rel = f"{CHAT_HASH}/2026-12/Img/{real_md5}.dat"
        exact_path = self._write_dat_at(exact_rel, real_payload, BASE_CT - 3600)
        # 同尺寸诱饵放在相邻月份，且 mtime 更接近消息时间（纯 size+mtime 算法会优先误选它）
        self._write_dat_at(f"{CHAT_HASH}/2026-11/Img/{'f' * 32}.dat", decoy_payload, BASE_CT)

        self._make_rdb([(11, 910001, BASE_CT, _packed_blob_with_md5(real_md5))])
        rows = [{"_key": ("message_0.db", 11), "localId": 11, "serverId": 910001, "ts": BASE_CT, "sender": "wxid_a", "talker": TALKER}]

        with mock.patch.object(image_store, "build_disk_dat_index", wraps=image_store.build_disk_dat_index) as walk_spy:
            out_dir = os.path.join(self.root, "out1")
            items = image_store.export_for_digest(self.db_dir, self.data_dir, out_dir, rows, AES_KEY_STR, XOR_KEY)
            self.assertEqual(walk_spy.call_count, 0, "精确 MD5 命中时不应全盘扫描 msg/attach")

        self.assertEqual(items[0].status, "ok")
        self.assertEqual(items[0].quality, "original")
        self.assertEqual(Path(items[0].file).read_bytes(), real_payload)
        self.assertEqual(items[0].source_dat, exact_path)

    def test_hardlink_dir2id_join_finds_nested_path_and_prev_month(self):
        payload = make_jpeg_bytes(b"HARDLINK-EXACT")
        md5 = hashlib.md5(payload).hexdigest()
        # hardlink 指向非默认 chat_md5 目录结构：d1/chat_slot_a, d2/2026-11
        custom_rel = f"{CHAT_HASH}/2026-11/Img/{md5}.dat"
        self._write_dat_at(custom_rel, payload)

        self._make_rdb([(12, 910002, BASE_CT, _packed_blob_with_md5(md5))])

        hcon = sqlite3.connect(os.path.join(self.db_dir, "hardlink", "hardlink.db"))
        hcon.execute("CREATE TABLE dir2id(username TEXT)")
        hcon.execute("INSERT INTO dir2id(rowid, username) VALUES (7, ?)", (CHAT_HASH,))
        hcon.execute("INSERT INTO dir2id(rowid, username) VALUES (8, '2026-11')")
        hcon.execute(
            "CREATE TABLE image_hardlink_info_v4(md5 TEXT, dir1 INTEGER, dir2 INTEGER, file_name TEXT, file_size INTEGER)"
        )
        hcon.execute(
            "INSERT INTO image_hardlink_info_v4 VALUES (?, 7, 8, ?, 1800)",
            (md5, f"{md5}.dat"),
        )
        hcon.commit()
        hcon.close()

        rows = [{"_key": ("message_0.db", 12), "localId": 12, "serverId": 910002, "ts": BASE_CT, "sender": "wxid_a", "talker": TALKER}]
        out_dir = os.path.join(self.root, "out_hardlink")
        items = image_store.export_for_digest(self.db_dir, self.data_dir, out_dir, rows, AES_KEY_STR, XOR_KEY)
        self.assertEqual(items[0].status, "ok")
        self.assertEqual(Path(items[0].file).read_bytes(), payload)
        self.assertTrue(items[0].source_dat.endswith(custom_rel))


class ImageFormatAndWxgfSafetyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def test_legacy_xor_and_webp_detection(self):
        payload = make_jpeg_bytes(b"LEGACY-XOR")
        xor_key = 0x5A
        legacy_dat = bytes(b ^ xor_key for b in payload)
        p = os.path.join(self.root, "legacy.dat")
        Path(p).write_bytes(legacy_dat)
        out_dir = os.path.join(self.root, "legacy_out")
        items = image_store.decrypt_dat_files([p], out_dir, AES_KEY_STR, xor_key)
        # decrypt_dat_files 对 legacy 自动从头 magic 推导 xor，结果必须与原文一致
        self.assertEqual(items[0].status, "ok")
        self.assertEqual(Path(items[0].file).read_bytes(), payload)

        self.assertEqual(image_store.image_kind(b"RIFF\x24\x00\x00\x00WEBPVP8 "), "webp")
        self.assertEqual(image_store.image_kind(b"BM123456"), "bmp")

    def test_failed_wxgf_conversion_is_not_exposed_as_image_file(self):
        db_dir = os.path.join(self.root, "db_storage")
        os.makedirs(os.path.join(db_dir, "message"), exist_ok=True)
        rcon = sqlite3.connect(os.path.join(db_dir, "message", "message_resource.db"))
        rcon.execute("CREATE TABLE MessageResourceInfo(message_id INTEGER, message_svr_id INTEGER)")
        rcon.execute("CREATE TABLE MessageResourceDetail(message_id INTEGER, type INTEGER, size INTEGER)")
        wxgf_payload = b"wxgf" + b"\x00" * 2000
        raw = encrypt_v4_dat(wxgf_payload, AES_KEY_STR, XOR_KEY)
        dat_path = os.path.join(self.root, "img_wxgf.dat")
        Path(dat_path).write_bytes(raw)
        rcon.execute("INSERT INTO MessageResourceInfo VALUES (1, 910009)")
        rcon.execute("INSERT INTO MessageResourceDetail VALUES (1, 131073, ?)", (len(raw),))
        rcon.commit()
        rcon.close()

        row = {"_key": ("message_0.db", 5), "localId": 5, "serverId": 910009, "ts": 1_800_000_000, "sender": "wxid_a", "talker": "x@chatroom"}
        with mock.patch.object(image_store, "build_disk_dat_index", return_value={os.path.getsize(dat_path): [(dat_path, 1_800_000_000, "original")]}), \
             mock.patch.object(image_store, "_convert_wxgf_files", return_value={}):
            out_dir = os.path.join(self.root, "wxgf_fail_out")
            items = image_store.export_for_digest(db_dir, self.root, out_dir, [row], AES_KEY_STR, XOR_KEY)
        self.assertIsNone(items[0].file, "未成功转成 JPG/PNG 的 wxgf 不应作为 imageFile 返回")
        self.assertIsNone(items[0].rel_file)
        self.assertEqual(items[0].status, "error")


class ReviewImageRegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = os.path.join(self.root, "xwechat_files", "acct")
        self.db_dir = os.path.join(self.root, "db_storage")
        os.makedirs(os.path.join(self.db_dir, "message"), exist_ok=True)

    def test_svr_id_zero_and_cross_chat_never_steal_other_image_md5_or_size(self):
        import stat

        rdb = os.path.join(self.db_dir, "message", "message_resource.db")
        con = sqlite3.connect(rdb)
        con.execute("CREATE TABLE ChatName2Id(id INTEGER, user_name TEXT)")
        con.execute("INSERT INTO ChatName2Id(rowid, id, user_name) VALUES (99, 7, ?)", (TALKER,))
        con.execute("INSERT INTO ChatName2Id(rowid, id, user_name) VALUES (100, 8, 'other@chatroom')")
        con.execute(
            "CREATE TABLE MessageResourceInfo(resource_id INTEGER PRIMARY KEY, chat_id INTEGER, message_local_id INTEGER, "
            "message_create_time INTEGER, message_local_type INTEGER, message_svr_id INTEGER, packed_info BLOB)"
        )
        con.execute("CREATE TABLE MessageResourceDetail(resource_id INTEGER, type INTEGER, size INTEGER)")

        decoy_payload = make_jpeg_bytes(b"DECOY-OTHER-CHAT")
        decoy_md5 = hashlib.md5(decoy_payload).hexdigest()
        decoy_dat = encrypt_v4_dat(decoy_payload, AES_KEY_STR, XOR_KEY)
        decoy_rel = f"{CHAT_HASH}/2026-12/Img/{decoy_md5}.dat"
        decoy_path = os.path.join(self.data_dir, "msg", "attach", decoy_rel)
        os.makedirs(os.path.dirname(decoy_path), exist_ok=True)
        Path(decoy_path).write_bytes(decoy_dat)

        # 资源行 A：别的 chat (chat_id=8) 但 message_local_id 与目标相同(99)、message_svr_id=0
        con.execute(
            "INSERT INTO MessageResourceInfo(resource_id, chat_id, message_local_id, message_create_time, message_local_type, message_svr_id, packed_info) "
            "VALUES (101, 8, 99, ?, 3, 0, ?)",
            (BASE_CT, _packed_blob_with_md5(decoy_md5)),
        )
        con.execute("INSERT INTO MessageResourceDetail VALUES (101, 131073, ?)", (len(decoy_dat),))
        # 资源行 B：本 chat (chat_id=7) 但 message_local_id=5（不是目标的 99），message_svr_id=0
        con.execute(
            "INSERT INTO MessageResourceInfo(resource_id, chat_id, message_local_id, message_create_time, message_local_type, message_svr_id, packed_info) "
            "VALUES (102, 7, 5, ?, 3, 0, ?)",
            (BASE_CT, _packed_blob_with_md5(decoy_md5)),
        )
        con.execute("INSERT INTO MessageResourceDetail VALUES (102, 131073, ?)", (len(decoy_dat),))
        # 资源行 C：chat_id=8 且 message_svr_id=777777（非 0 但属于别的 chat，用来测 chat_id 约束）
        other_svr_md5 = hashlib.md5(b"OTHER-SVR").hexdigest()
        con.execute(
            "INSERT INTO MessageResourceInfo(resource_id, chat_id, message_local_id, message_create_time, message_local_type, message_svr_id, packed_info) "
            "VALUES (103, 8, 1, ?, 3, 777777, ?)",
            (BASE_CT, _packed_blob_with_md5(other_svr_md5)),
        )
        con.commit()
        con.close()

        rcon = image_store.db_source.open_ro(rdb)
        ridx = image_store.ResourceIndex(rcon, self.data_dir, self.db_dir)
        try:
            self.assertEqual(ridx._chat_id(TALKER), 7, "ChatName2Id 有独立 id 列时必须用 id 而不是 rowid")
            self.assertEqual(ridx.resource_md5(talker=TALKER, local_id=99, create_time=BASE_CT, svr_id=0), "")
            self.assertEqual(ridx.resource_md5(talker=TALKER, local_id=888, create_time=BASE_CT, svr_id=777777), "", "其他 chat_id 的 server_id 行不得匹配")
            self.assertEqual(ridx.size_candidates(0, BASE_CT, image_store._LazyDiskSizeIndex(self.data_dir), talker=TALKER, local_id=99), [])
        finally:
            ridx.close()

        # 端到端导出该 local_id=99/server_id=0 的图片：绝不允许挂出诱饵图片
        rows = [{"_key": ("message_0.db", 99), "localId": 99, "serverId": 0, "ts": BASE_CT, "sender": "wxid_a", "talker": TALKER}]
        out_dir = os.path.join(self.root, "safe_out")
        items = image_store.export_for_digest(self.db_dir, self.data_dir, out_dir, rows, AES_KEY_STR, XOR_KEY)
        self.assertNotEqual(items[0].status, "ok")
        self.assertIsNone(items[0].file)
        self.assertEqual(items[0].quality, "missing")

    def test_export_for_cli_wxgf_failure_quality_and_permissions(self):
        import stat

        db_dir = os.path.join(self.root, "db_s")
        os.makedirs(os.path.join(db_dir, "message"), exist_ok=True)
        rcon = sqlite3.connect(os.path.join(db_dir, "message", "message_resource.db"))
        rcon.execute("CREATE TABLE MessageResourceInfo(message_id INTEGER, message_svr_id INTEGER)")
        rcon.execute("CREATE TABLE MessageResourceDetail(message_id INTEGER, type INTEGER, size INTEGER)")
        wxgf_payload = b"wxgf" + b"\x11" * 2000
        raw = encrypt_v4_dat(wxgf_payload, AES_KEY_STR, XOR_KEY)
        img_dir = os.path.join(self.root, "msg", "attach", "sub")
        os.makedirs(img_dir, exist_ok=True)
        dat_path = os.path.join(img_dir, "w.dat")
        Path(dat_path).write_bytes(raw)
        os.utime(dat_path, (BASE_CT, BASE_CT))
        rcon.execute("INSERT INTO MessageResourceInfo VALUES (1, 910010)")
        rcon.execute("INSERT INTO MessageResourceDetail VALUES (1, 131073, ?)", (len(raw),))
        rcon.commit()
        rcon.close()

        row = {"_key": ("message_0.db", 6), "localId": 6, "serverId": 910010, "ts": BASE_CT, "sender": "wxid_a", "talker": "x@chatroom"}
        with mock.patch.object(image_store, "_convert_wxgf_files", return_value={}):
            out_dir = os.path.join(self.root, "cli_wxgf_fail")
            items = image_store.export_for_cli(db_dir, self.root, out_dir, [row], AES_KEY_STR, XOR_KEY, flatten=True)
        self.assertIsNone(items[0].file)
        self.assertEqual(items[0].quality, "missing")
        self.assertEqual(items[0].status, "error")

        # 正常图片导出文件权限应为 0600
        jpg_payload = make_jpeg_bytes(b"PERM-CHECK")
        dat2 = os.path.join(img_dir, "p.dat")
        Path(dat2).write_bytes(encrypt_v4_dat(jpg_payload, AES_KEY_STR, XOR_KEY))
        os.utime(dat2, (BASE_CT, BASE_CT))
        rcon = sqlite3.connect(os.path.join(db_dir, "message", "message_resource.db"))
        rcon.execute("INSERT INTO MessageResourceInfo VALUES (2, 910011)")
        rcon.execute("INSERT INTO MessageResourceDetail VALUES (2, 131073, ?)", (os.path.getsize(dat2),))
        rcon.commit()
        rcon.close()
        row2 = {"_key": ("message_0.db", 7), "localId": 7, "serverId": 910011, "ts": BASE_CT, "sender": "wxid_a", "talker": "x@chatroom"}
        items2 = image_store.export_for_cli(db_dir, self.root, os.path.join(self.root, "perm_out"), [row2], AES_KEY_STR, XOR_KEY)
        self.assertEqual(items2[0].status, "ok")
        self.assertEqual(stat.S_IMODE(os.stat(items2[0].file).st_mode), 0o600)


class RoundTwoImageFixTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = os.path.join(self.root, "xwechat_files", "acct")
        self.db_dir = os.path.join(self.root, "db_storage")
        os.makedirs(os.path.join(self.db_dir, "message"), exist_ok=True)
        os.makedirs(os.path.join(self.db_dir, "hardlink"), exist_ok=True)

    def test_hardlink_md5_lookup_uses_index_and_matches_uppercase_storage(self):
        payload = make_jpeg_bytes(b"INDEXED-HL")
        md5 = hashlib.md5(payload).hexdigest()
        hpath = os.path.join(self.db_dir, "hardlink", "hardlink.db")
        hcon = sqlite3.connect(hpath)
        hcon.execute("CREATE TABLE dir2id(username TEXT)")
        hcon.execute("INSERT INTO dir2id(rowid, username) VALUES (1, 'chatdir')")
        hcon.execute("INSERT INTO dir2id(rowid, username) VALUES (2, '2026-12')")
        hcon.execute(
            "CREATE TABLE image_hardlink_info_v4(md5 TEXT, dir1 INTEGER, dir2 INTEGER, file_name TEXT)"
        )
        hcon.execute("CREATE INDEX idx_hl_md5 ON image_hardlink_info_v4(md5)")
        hcon.execute("INSERT INTO image_hardlink_info_v4 VALUES (?, 1, 2, ?)", (md5.upper(), f"{md5}.dat"))
        hcon.commit()

        sql = (
            "SELECT h.file_name, COALESCE(d1.username, ''), COALESCE(d2.username, '') "
            "FROM image_hardlink_info_v4 h "
            "LEFT JOIN dir2id d1 ON d1.rowid = h.dir1 "
            "LEFT JOIN dir2id d2 ON d2.rowid = h.dir2 "
            "WHERE h.md5 IN (?, ?) ORDER BY h.rowid DESC LIMIT 20"
        )
        plan = hcon.execute("EXPLAIN QUERY PLAN " + sql, (md5.lower(), md5.upper())).fetchall()
        details = " ".join(str(r[3]) for r in plan)
        self.assertNotIn("SCAN image_hardlink_info_v4", details, f"md5 查询必须走索引而非全表扫描: {details}")
        self.assertIn("idx_hl_md5", details)
        hcon.close()

        # 验证索引路径能命中大写存储的 MD5 文件
        img_dir = os.path.join(self.data_dir, "msg", "attach", "chatdir", "2026-12", "Img")
        os.makedirs(img_dir)
        real_file = os.path.join(img_dir, f"{md5}.dat")
        Path(real_file).write_bytes(encrypt_v4_dat(payload, AES_KEY_STR, XOR_KEY))

        rdb = os.path.join(self.db_dir, "message", "message_resource.db")
        rcon = sqlite3.connect(rdb)
        rcon.execute("CREATE TABLE MessageResourceInfo(message_id INTEGER)")
        rcon.commit()
        rcon.close()

        rcon_ro = image_store.db_source.open_ro(rdb)
        ridx = image_store.ResourceIndex(rcon_ro, self.data_dir, self.db_dir)
        try:
            hl_paths = ridx.hardlink_paths_for(md5)
            self.assertTrue(hl_paths)
            self.assertEqual(hl_paths[0], real_file)
        finally:
            ridx.close()

    def test_size_candidates_join_key_prefers_message_id_and_falls_back_to_resource_id(self):
        import datetime as dt_mod

        # 选两个 payload 长度不同的图，避免 size 碰撞歧义
        p1 = make_jpeg_bytes(b"JOIN-BY-MSGID")
        p2 = make_jpeg_bytes(b"JOIN-BY-RESOURCEID") + b"UNIQUE-SUFFIX-EXTRA-BYTES-FOR-P2"
        d1 = encrypt_v4_dat(p1, AES_KEY_STR, XOR_KEY)
        d2 = encrypt_v4_dat(p2, AES_KEY_STR, XOR_KEY)
        if len(d1) == len(d2):
            p2 += b"12345"
            d2 = encrypt_v4_dat(p2, AES_KEY_STR, XOR_KEY)
        self.assertNotEqual(len(d1), len(d2))

        ym = dt_mod.datetime.fromtimestamp(BASE_CT).strftime("%Y-%m")
        img_dir = os.path.join(self.data_dir, "msg", "attach", "chat", ym, "Img")
        os.makedirs(img_dir)
        f1 = os.path.join(img_dir, "m1.dat")
        f2 = os.path.join(img_dir, "m2.dat")
        Path(f1).write_bytes(d1)
        Path(f2).write_bytes(d2)
        os.utime(f1, (BASE_CT, BASE_CT))
        os.utime(f2, (BASE_CT, BASE_CT))

        rdb = os.path.join(self.db_dir, "message", "message_resource.db")
        con = sqlite3.connect(rdb)
        con.execute(
            "CREATE TABLE MessageResourceInfo(message_id INTEGER, resource_id INTEGER, message_svr_id INTEGER)"
        )
        con.execute("CREATE TABLE MessageResourceDetail(message_id INTEGER, resource_id INTEGER, type INTEGER, size INTEGER)")
        # Row 1: message_id=101 和 resource_id=201 在 Detail 都有记录 → 优先 message_id（size 指向 f1）
        con.execute("INSERT INTO MessageResourceInfo VALUES (101, 201, 800001)")
        con.execute("INSERT INTO MessageResourceDetail VALUES (101, 201, 131073, ?)", (len(d1),))
        # Row 2: message_id=102 在 Detail 无记录，只有 resource_id=202 有 → 回退 resource_id（size 指向 f2）
        con.execute("INSERT INTO MessageResourceInfo VALUES (102, 202, 800002)")
        con.execute("INSERT INTO MessageResourceDetail VALUES (NULL, 202, 131073, ?)", (len(d2),))
        con.commit()
        con.close()

        rows = [
            {"_key": ("message_0.db", 1), "localId": 1, "serverId": 800001, "ts": BASE_CT, "sender": "wxid_a", "talker": "x@chatroom"},
            {"_key": ("message_0.db", 2), "localId": 2, "serverId": 800002, "ts": BASE_CT, "sender": "wxid_a", "talker": "x@chatroom"},
        ]
        items = image_store.export_for_cli(self.db_dir, self.data_dir, os.path.join(self.root, "join_out"), rows, AES_KEY_STR, XOR_KEY)
        self.assertEqual([it.status for it in items], ["ok", "ok"])
        self.assertEqual(Path(items[0].file).read_bytes(), p1)
        self.assertEqual(Path(items[1].file).read_bytes(), p2)

    def test_wxgf_conversion_failure_falls_back_to_untried_non_wxgf_candidate(self):
        import datetime as dt_mod

        db_dir = os.path.join(self.root, "db_wxfb")
        os.makedirs(os.path.join(db_dir, "message"), exist_ok=True)
        wxgf_payload = b"wxgf" + b"\x22" * 2100
        jpg_payload = make_jpeg_bytes(b"FALLBACK-THUMB-JPG") + b"DISTINCT-JPG-LENGTH-SUFFIX"
        raw_w = encrypt_v4_dat(wxgf_payload, AES_KEY_STR, XOR_KEY)
        raw_j = encrypt_v4_dat(jpg_payload, AES_KEY_STR, XOR_KEY)
        self.assertNotEqual(len(raw_w), len(raw_j))

        md5_w = hashlib.md5(wxgf_payload).hexdigest()
        chat_hash = hashlib.md5("x@chatroom".encode()).hexdigest()
        dt_obj = dt_mod.datetime.fromtimestamp(BASE_CT)
        exact_dir = os.path.join(self.data_dir, "msg", "attach", chat_hash, f"{dt_obj.year:04d}-{dt_obj.month:02d}", "Img")
        os.makedirs(exact_dir, exist_ok=True)
        exact_w = os.path.join(exact_dir, f"{md5_w}.dat")
        Path(exact_w).write_bytes(raw_w)
        os.utime(exact_w, (BASE_CT, BASE_CT))

        j_dir = os.path.join(self.data_dir, "msg", "attach", "sub")
        os.makedirs(j_dir)
        j_path = os.path.join(j_dir, "other_thumb_t.dat")
        Path(j_path).write_bytes(raw_j)
        os.utime(j_path, (BASE_CT + 1, BASE_CT + 1))

        # 真实 packed_info → 精确命中 wxgf（模拟转码失败）→ size 档位兜底补试 JPEG 缩略图
        rdb = os.path.join(db_dir, "message", "message_resource.db")
        con = sqlite3.connect(rdb)
        con.execute("CREATE TABLE MessageResourceInfo(message_id INTEGER, message_svr_id INTEGER, packed_info BLOB)")
        con.execute("CREATE TABLE MessageResourceDetail(message_id INTEGER, type INTEGER, size INTEGER)")
        con.execute("INSERT INTO MessageResourceInfo VALUES (1, 950001, ?)", (_packed_blob_with_md5(md5_w),))
        con.execute("INSERT INTO MessageResourceDetail VALUES (1, 262145, ?)", (len(raw_j),))
        con.commit()
        con.close()

        rows = [{"_key": ("message_0.db", 1), "localId": 1, "serverId": 950001, "ts": BASE_CT, "sender": "wxid_a", "talker": "x@chatroom", "type": 3}]
        out_dir = os.path.join(self.root, "wxfb_out")
        with mock.patch.object(image_store, "_convert_wxgf_files", return_value={}) as conv_spy:
            items = image_store.export_for_digest(db_dir, self.data_dir, out_dir, rows, AES_KEY_STR, XOR_KEY)
            self.assertEqual(conv_spy.call_count, 1)

        self.assertEqual(items[0].status, "ok")
        self.assertEqual(items[0].quality, "thumbnail")
        self.assertTrue(items[0].file.endswith(".jpg"), items[0].file)
        self.assertEqual(Path(items[0].file).read_bytes(), jpg_payload)
        self.assertFalse(os.path.isdir(os.path.join(out_dir, "images", "_tmp")), "失败的 wxgf 中间文件应被清理，_tmp 目录可移除")


if __name__ == "__main__":
    unittest.main()