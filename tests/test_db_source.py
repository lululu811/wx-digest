"""WAL 增量镜像、多库密钥环（KeyRing）、all_keys.json 复用与降级边界测试。

全部使用合成密钥与临时 SQLCipher 页面构造（tests.test_db_crypto 中的合成器），
不读取真实用户目录，也不联网。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wx_digest import cli, db_crypto, db_source, messages
from tests.fixtures import AES_KEY_HEX, ALICE_REMARK, BASE_DAY, TALKER, FixtureEnv, _ts
from tests.test_db_crypto import (
    SALT,
    TEST_KEY,
    WRONG_KEY,
    encrypt_db_ref,
    encrypt_page_ref,
    make_sqlite_db,
    make_wal_frame,
    make_wal_header,
    query_all,
)

KEY_A = TEST_KEY
KEY_B = bytes.fromhex("ffeeddccbbaa99887766554433221100" * 2)
KEY_C = bytes(range(32, 64))


def _wal_bytes_for(pages: list[tuple[int, int, bytes]], salt_pair=(11, 22), big_endian=True) -> bytes:
    wal = bytearray(make_wal_header(salt_pair, big_endian=big_endian))
    for pgno, commit, plain_page in pages:
        ep = encrypt_page_ref(KEY_A, SALT, pgno, plain_page, (pgno * 13) & 0xFF)
        wal.extend(make_wal_frame(bytes(wal), pgno, commit, ep, salt_pair, big_endian))
    return bytes(wal)


def _page_from_plain(plain: bytes, pgno: int) -> bytes:
    return plain[(pgno - 1) * db_crypto.PAGE_SIZE : pgno * db_crypto.PAGE_SIZE]


class WalIncrementalMirrorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        home_patch = mock.patch.dict(os.environ, {"HOME": self.root}, clear=False)
        home_patch.start()
        self.addCleanup(home_patch.stop)
        self.raw = os.path.join(self.root, "acct", "db_storage")
        os.makedirs(os.path.join(self.raw, "contact"), exist_ok=True)
        os.makedirs(os.path.join(self.raw, "message"), exist_ok=True)
        self.mirror = os.path.join(self.root, "mirror")

    def _write_enc_main(self, rel: str, plain: bytes, key: bytes = KEY_A) -> str:
        p = os.path.join(self.raw, rel)
        with open(p, "wb") as f:
            f.write(encrypt_db_ref(plain, raw_key=key, salt=SALT))
        return p

    def test_wal_incremental_skips_full_decrypt_and_is_idempotent(self):
        contact_plain = make_sqlite_db(
            os.path.join(self.root, "c.db"),
            ["CREATE TABLE contact (username TEXT)", "INSERT INTO contact VALUES ('u1')"],
        )
        msg_base = make_sqlite_db(
            os.path.join(self.root, "m.db"),
            [
                "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)",
                *[f"INSERT INTO t (id, v) VALUES ({i}, 'base_{i:04d}_" + "x" * 500 + "')" for i in range(1, 40)],
            ],
        )
        self._write_enc_main("contact/contact.db", contact_plain)
        m_src = self._write_enc_main("message/message_0.db", msg_base)

        db_source.ensure_db_mirror(self.raw, self.mirror, KEY_A, needed_only=True)
        mirror_msg = os.path.join(self.mirror, "message", "message_0.db")
        self.assertEqual(query_all(mirror_msg, "SELECT count(*) FROM t")[0][0], 39)

        # 构造 WAL：事务 1 插入 committed_1（commit=page_count），尾部附带未提交事务
        con_path = os.path.join(self.root, "tx1.db")
        shutil.copyfile(os.path.join(self.root, "m.db"), con_path)
        con = sqlite3.connect(con_path)
        con.execute("INSERT INTO t (id, v) VALUES (100, 'committed_one')")
        con.commit()
        con.close()
        with open(con_path, "rb") as f:
            tx1_plain = f.read()

        dirty_path = os.path.join(self.root, "dirty.db")
        shutil.copyfile(con_path, dirty_path)
        con = sqlite3.connect(dirty_path)
        con.execute("CREATE TABLE secret_uncommitted (x)")
        con.commit()
        con.close()
        with open(dirty_path, "rb") as f:
            dirty_plain = f.read()

        base_pages = len(msg_base) // 4096
        tx1_pages = len(tx1_plain) // 4096
        changed1 = [
            p
            for p in range(1, max(base_pages, tx1_pages) + 1)
            if _page_from_plain(msg_base, p) != _page_from_plain(tx1_plain, p)
        ]
        frames = [(pgno, tx1_pages if idx == len(changed1) - 1 else 0, _page_from_plain(tx1_plain, pgno)) for idx, pgno in enumerate(changed1)]
        dirty_pages = [pgno for pgno in range(1, len(dirty_plain) // 4096 + 1) if _page_from_plain(dirty_plain, pgno) != _page_from_plain(tx1_plain, pgno)]
        for pgno in dirty_pages:
            frames.append((pgno, 0, _page_from_plain(dirty_plain, pgno)))  # commit=0 未提交

        with open(m_src + "-wal", "wb") as f:
            f.write(_wal_bytes_for(frames))

        db_sig_before = db_source._db_sig(m_src)
        with mock.patch.object(db_crypto, "decrypt_db_file", wraps=db_crypto.decrypt_db_file) as full_spy, \
             mock.patch.object(db_crypto, "refresh_plain_with_wal", wraps=db_crypto.refresh_plain_with_wal) as inc_spy:
            db_source.ensure_db_mirror(self.raw, self.mirror, KEY_A, needed_only=True)
            self.assertEqual(full_spy.call_count, 0, "主库未变时不应全量解密")
            self.assertEqual(inc_spy.call_count, 1, "仅 WAL 变化应走增量刷新")

        self.assertEqual(db_source._db_sig(m_src), db_sig_before, "源主库未被改动")
        vals = [r[0] for r in query_all(mirror_msg, "SELECT v FROM t WHERE id >= 100")]
        self.assertEqual(vals, ["committed_one"])
        self.assertEqual(query_all(mirror_msg, "SELECT count(*) FROM sqlite_master WHERE name='secret_uncommitted'")[0][0], 0)
        self.assertEqual(query_all(mirror_msg, "PRAGMA integrity_check"), [("ok",)])
        self.assertEqual(stat.S_IMODE(os.stat(mirror_msg).st_mode), 0o600)

        # 第三次：WAL 与主库都没变 → 完全命中，连增量回放都不跑
        with mock.patch.object(db_crypto, "decrypt_db_file", wraps=db_crypto.decrypt_db_file) as full_spy, \
             mock.patch.object(db_crypto, "refresh_plain_with_wal", wraps=db_crypto.refresh_plain_with_wal) as inc_spy:
            db_source.ensure_db_mirror(self.raw, self.mirror, KEY_A, needed_only=True)
            self.assertEqual(full_spy.call_count, 0)
            self.assertEqual(inc_spy.call_count, 0)

        # 第四次：WAL 追加新提交，验证增量回放在已更新镜像上重放旧帧幂等、不破坏页面
        tx2_path = os.path.join(self.root, "tx2.db")
        shutil.copyfile(con_path, tx2_path)
        con = sqlite3.connect(tx2_path)
        con.execute("INSERT INTO t (id, v) VALUES (101, 'committed_two')")
        con.commit()
        con.close()
        with open(tx2_path, "rb") as f:
            tx2_plain = f.read()
        new_pages_changed = [
            p for p in range(1, len(tx2_plain) // 4096 + 1) if _page_from_plain(tx2_plain, p) != _page_from_plain(tx1_plain, p)
        ]
        extra_frames = [
            (pgno, len(tx2_plain) // 4096 if idx == len(new_pages_changed) - 1 else 0, _page_from_plain(tx2_plain, pgno))
            for idx, pgno in enumerate(new_pages_changed)
        ]
        committed_only_1 = frames[: len(changed1)]
        frames_seq = committed_only_1 + extra_frames
        # 重新按序列生成 WAL，保证前缀包含全部 tx1 帧（加密 IV 固定，所以相同页字节一致）
        seq_bytes = bytearray(make_wal_header((11, 22)))
        for pgno, commit, plain_page in frames_seq:
            ep = encrypt_page_ref(KEY_A, SALT, pgno, plain_page, (pgno * 13) & 0xFF)
            seq_bytes.extend(make_wal_frame(bytes(seq_bytes), pgno, commit, ep, (11, 22), True))
        with open(m_src + "-wal", "wb") as f:
            f.write(seq_bytes)

        with mock.patch.object(db_crypto, "decrypt_db_file", wraps=db_crypto.decrypt_db_file) as full_spy, \
             mock.patch.object(db_crypto, "refresh_plain_with_wal", wraps=db_crypto.refresh_plain_with_wal) as inc_spy:
            db_source.ensure_db_mirror(self.raw, self.mirror, KEY_A, needed_only=True)
            self.assertEqual(full_spy.call_count, 0)
            self.assertEqual(inc_spy.call_count, 1)

        rows = query_all(mirror_msg, "SELECT id, v FROM t WHERE id >= 100 ORDER BY id")
        self.assertEqual(rows, [(100, "committed_one"), (101, "committed_two")])
        self.assertEqual(query_all(mirror_msg, "PRAGMA integrity_check"), [("ok",)])

    def test_refresh_retries_when_wal_stamp_changes_midway(self):
        plain = make_sqlite_db(os.path.join(self.root, "s.db"), ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('base')"])
        src = self._write_enc_main("message/message_0.db", plain)
        out = os.path.join(self.root, "mirror_out.db")
        db_crypto.decrypt_db_file(src, out, KEY_A)
        base_plain = out

        real_stamp = db_crypto._source_stamp
        calls = {"n": 0}

        def fake_stamp(db_p, wal_p):
            calls["n"] += 1
            s = real_stamp(db_p, wal_p)
            if calls["n"] == 1:
                # 第一轮 before 用旧值，after 用真实新值 → 触发一次重试
                return (s[0], (1, 1) if s[1] is not None else (1, 1))
            return s

        with mock.patch.object(db_crypto, "_source_stamp", side_effect=fake_stamp):
            r = db_crypto.refresh_plain_with_wal(src, base_plain, out, KEY_A)
        self.assertTrue(r["wal_incremental"])
        self.assertEqual(calls["n"], 4, "第一次不一致后应完整重试一轮")

    def test_verify_db_key_pre_check(self):
        plain = make_sqlite_db(os.path.join(self.root, "vk.db"), ["CREATE TABLE t (x)", "INSERT INTO t VALUES (1)"])
        enc_path = self._write_enc_main("message/message_0.db", plain, KEY_A)
        self.assertTrue(db_crypto.verify_db_key(enc_path, KEY_A))
        self.assertFalse(db_crypto.verify_db_key(enc_path, KEY_B))
        self.assertTrue(db_crypto.verify_db_key(os.path.join(self.root, "vk.db"), KEY_B), "明文库无需密钥")
        self.assertFalse(db_crypto.verify_db_key(os.path.join(self.root, "nonexistent.db"), KEY_A))

    def test_wrong_key_never_passes_incremental_refresh(self):
        plain = make_sqlite_db(os.path.join(self.root, "w.db"), ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('a')"])
        src = self._write_enc_main("message/message_0.db", plain, KEY_A)
        out = os.path.join(self.root, "w_plain.db")
        db_crypto.decrypt_db_file(src, out, KEY_A)
        before = Path(out).read_bytes()
        with self.assertRaisesRegex(db_crypto.DbCryptoError, "HMAC"):
            db_crypto.refresh_plain_with_wal(src, out, out, KEY_B)
        self.assertEqual(Path(out).read_bytes(), before, "失败时不得破坏原明文缓存")


class KeyRingAndAllKeysTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        home_patch = mock.patch.dict(os.environ, {"HOME": self.root}, clear=False)
        home_patch.start()
        self.addCleanup(home_patch.stop)
        self.raw = os.path.join(self.root, "acct", "db_storage")
        for sub in ("contact", "message"):
            os.makedirs(os.path.join(self.raw, sub), exist_ok=True)
        self.chatlog_home = os.path.join(self.root, "chatlog_home")
        os.makedirs(self.chatlog_home, exist_ok=True)

    def _enc_db(self, rel: str, sqls: list[str], key: bytes) -> str:
        plain = make_sqlite_db(os.path.join(self.root, f"{key.hex()[:6]}.db"), sqls)
        p = os.path.join(self.raw, rel)
        with open(p, "wb") as f:
            f.write(encrypt_db_ref(plain, raw_key=key, salt=SALT))
        return p

    def test_auto_all_keys_json_supports_string_dict_and_xprefix_readonly(self):
        self._enc_db("contact/contact.db", ["CREATE TABLE contact (username)", "INSERT INTO contact VALUES ('alice')"], KEY_A)
        self._enc_db("message/message_0.db", ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('m0_by_b')"], KEY_B)

        wx_dir = os.path.join(self.root, ".wx-cli")
        os.makedirs(wx_dir)
        keys_path = os.path.join(wx_dir, "all_keys.json")
        payload = {
            "_meta": {"note": "ignored metadata key"},
            "contact/contact.db": KEY_A.hex().upper(),
            "message/message_0.db": {"enc_key": "x'" + KEY_B.hex() + "'"},
        }
        with open(keys_path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        before_bytes = Path(keys_path).read_bytes()
        before_mtime = os.stat(keys_path).st_mtime_ns

        mirror_dir = os.path.join(self.root, "mirror_keys")
        out = db_source.resolve_db_dir(
            chatlog_home=self.chatlog_home,
            data_dir=os.path.join(self.root, "acct"),
            db_dir=None,
            db_key=None,
            db_cache_dir=mirror_dir,
        )
        self.assertEqual(out, mirror_dir)
        self.assertEqual(query_all(os.path.join(out, "contact", "contact.db"), "SELECT username FROM contact"), [("alice",)])
        self.assertEqual(query_all(os.path.join(out, "message", "message_0.db"), "SELECT v FROM t"), [("m0_by_b",)])
        self.assertEqual(Path(keys_path).read_bytes(), before_bytes, "all_keys.json 必须只读不被改写")
        self.assertEqual(os.stat(keys_path).st_mtime_ns, before_mtime)
        manifest_text = Path(out, ".manifest.json").read_text(encoding="utf-8")
        self.assertNotIn(KEY_A.hex(), manifest_text)
        self.assertNotIn(KEY_B.hex(), manifest_text)

    def test_partial_unknown_shard_degrades_removes_stale_and_records_manifest(self):
        self._enc_db("contact/contact.db", ["CREATE TABLE contact (username)"], KEY_A)
        self._enc_db("message/message_0.db", ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('ok0')"], KEY_A)
        self._enc_db("message/message_1.db", ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('secret1')"], KEY_C)

        map_path = os.path.join(self.root, "my_keys.json")
        with open(map_path, "w", encoding="utf-8") as f:
            json.dump({"contact/contact.db": KEY_A.hex(), "message/message_0.db": KEY_A.hex()}, f)

        mirror_dir = os.path.join(self.root, "mirror_partial")
        # 预先放一个过期的 message_1.db，确认降级时会被清理而不是被查询读到旧数据
        stale_dir = os.path.join(mirror_dir, "message")
        os.makedirs(stale_dir, exist_ok=True)
        stale_path = os.path.join(stale_dir, "message_1.db")
        with open(stale_path, "wb") as f:
            f.write(b"SQLite format 3\x00" + b"\x00" * 100)

        out = db_source.resolve_db_dir(
            chatlog_home=self.chatlog_home,
            data_dir=os.path.join(self.root, "acct"),
            db_key=None,
            db_keys_file=map_path,
            db_cache_dir=mirror_dir,
        )
        self.assertFalse(os.path.exists(stale_path), "未知密钥分片的过期镜像必须移除，防止被当作最新数据读取")
        info = db_source.read_mirror_info(out)
        self.assertEqual(info["unknownShards"], ["message/message_1.db"])

    def test_explicit_wrong_db_key_still_strict_and_never_degrades(self):
        self._enc_db("contact/contact.db", ["CREATE TABLE contact (username)"], KEY_A)
        self._enc_db("message/message_0.db", ["CREATE TABLE t (v)"], KEY_B)  # 第二库用不同密钥

        with self.assertRaises(db_source.DbKeyRejectedError) as ctx:
            db_source.resolve_db_dir(
                chatlog_home=self.chatlog_home,
                data_dir=os.path.join(self.root, "acct"),
                db_dir=None,
                db_key=KEY_A.hex(),  # 显式只给一个 key，遇到第二库不符必须报错
                db_cache_dir=os.path.join(self.root, "strict_mirror"),
            )
        self.assertIn("HMAC", str(ctx.exception))

    def test_all_message_shards_or_contact_unknown_raises_instead_of_empty_mirror(self):
        self._enc_db("contact/contact.db", ["CREATE TABLE contact (username)"], KEY_A)
        self._enc_db("message/message_0.db", ["CREATE TABLE t (v)"], KEY_C)
        map_path = os.path.join(self.root, "partial_bad.json")
        with open(map_path, "w", encoding="utf-8") as f:
            json.dump({"contact/contact.db": KEY_A.hex()}, f)

        with self.assertRaisesRegex(db_source.DbKeyRejectedError, "所有消息分片"):
            db_source.resolve_db_dir(
                chatlog_home=self.chatlog_home,
                data_dir=os.path.join(self.root, "acct"),
                db_dir=None,
                db_key=None,
                db_keys_file=map_path,
                db_cache_dir=os.path.join(self.root, "all_bad_mirror"),
            )

    def test_explicit_db_key_plus_explicit_keys_file_matrix(self):
        self._enc_db("contact/contact.db", ["CREATE TABLE contact (username)"], KEY_A)
        self._enc_db("message/message_0.db", ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('m0')"], KEY_A)
        self._enc_db("message/message_1.db", ["CREATE TABLE t (v)", "INSERT INTO t VALUES ('m1')"], KEY_B)

        # 场景 A：给了显式 --db-keys-file，未列在 map 中的 message_1.db 失败时走降级 unknown_shards（不中断全局）
        map_a = os.path.join(self.root, "map_a.json")
        Path(map_a).write_text(json.dumps({"contact/contact.db": KEY_A.hex()}), encoding="utf-8")
        out_a = db_source.resolve_db_dir(
            chatlog_home=self.chatlog_home,
            data_dir=os.path.join(self.root, "acct"),
            db_dir=None,
            db_key=KEY_A.hex(),
            db_keys_file=map_a,
            db_cache_dir=os.path.join(self.root, "mirror_matrix_a"),
        )
        self.assertEqual(db_source.read_mirror_info(out_a)["unknownShards"], ["message/message_1.db"])
        self.assertTrue(os.path.isfile(os.path.join(out_a, "message", "message_0.db")))
        self.assertFalse(os.path.exists(os.path.join(out_a, "message", "message_1.db")))

        # 场景 B：显式 map 中明确写了某库的 key 但该 key 错 → 严格报 DbKeyRejectedError（不静默降级掉这个库）
        map_b = os.path.join(self.root, "map_b.json")
        Path(map_b).write_text(
            json.dumps({"contact/contact.db": KEY_A.hex(), "message/message_1.db": KEY_C.hex()}), encoding="utf-8"
        )
        with self.assertRaises(db_source.DbKeyRejectedError):
            db_source.resolve_db_dir(
                chatlog_home=self.chatlog_home,
                data_dir=os.path.join(self.root, "acct"),
                db_dir=None,
                db_key=KEY_C.hex(),  # default_key 也是错的；map_b 中 message_1 指定 KEY_C 对 KEY_B 库不匹配
                db_keys_file=map_b,
                db_cache_dir=os.path.join(self.root, "mirror_matrix_b"),
            )

        # 场景 C：map 里 contact 的旧 key 失效，但 HMAC 验证通过的 default_key 可兜底成功
        map_c = os.path.join(self.root, "map_c.json")
        Path(map_c).write_text(json.dumps({"contact/contact.db": KEY_C.hex()}), encoding="utf-8")
        out_c = db_source.resolve_db_dir(
            chatlog_home=self.chatlog_home,
            data_dir=os.path.join(self.root, "acct"),
            db_dir=None,
            db_key=KEY_A.hex(),
            db_keys_file=map_c,
            db_cache_dir=os.path.join(self.root, "mirror_matrix_c"),
        )
        # contact 由 default_key=KEY_A 兜底成功；message_0 默认 KEY_A 成功；message_1 不在 map 中，KEY_A 失败 → 非 strict 降级
        self.assertTrue(os.path.isfile(os.path.join(out_c, "contact", "contact.db")))
        self.assertEqual(db_source.read_mirror_info(out_c)["unknownShards"], ["message/message_1.db"])

    def test_contact_unknown_key_raises_and_removes_old_mirror_contact_db(self):
        c_path = self._enc_db("contact/contact.db", ["CREATE TABLE contact (username)", "INSERT INTO contact VALUES ('u1')"], KEY_A)
        self._enc_db("message/message_0.db", ["CREATE TABLE t (v)"], KEY_A)
        mirror_dir = os.path.join(self.root, "mirror_contact_guard")

        db_source.resolve_db_dir(
            chatlog_home=self.chatlog_home,
            data_dir=os.path.join(self.root, "acct"),
            db_dir=None,
            db_keys_file=None,
            wx_cli_keys_file=os.path.join(self.root, "no_auto_keys.json"),
            db_key=KEY_A.hex(),
            db_cache_dir=mirror_dir,
        )
        self.assertTrue(os.path.isfile(os.path.join(mirror_dir, "contact", "contact.db")))

        # 源库换密钥 KEY_C 重新加密（改 mtime 使 db_sig 变化），map 里仍是旧 KEY_A → 必须报错且清掉旧 contact.db
        plain_new = make_sqlite_db(os.path.join(self.root, "c_new.db"), ["CREATE TABLE contact (username)", "INSERT INTO contact VALUES ('u2')"])
        Path(c_path).write_bytes(encrypt_db_ref(plain_new, raw_key=KEY_C, salt=SALT))
        old_mt = os.stat(c_path).st_mtime_ns
        os.utime(c_path, ns=(old_mt + 5_000_000_000, old_mt + 5_000_000_000))

        map_path = os.path.join(self.root, "stale_map.json")
        Path(map_path).write_text(json.dumps({"contact/contact.db": KEY_A.hex()}), encoding="utf-8")
        with self.assertRaises(db_source.DbKeyRejectedError):
            db_source.resolve_db_dir(
                chatlog_home=self.chatlog_home,
                data_dir=os.path.join(self.root, "acct"),
                db_dir=None,
                db_key=None,
                db_keys_file=map_path,
                db_cache_dir=mirror_dir,
            )
        self.assertFalse(os.path.exists(os.path.join(mirror_dir, "contact", "contact.db")), "失败降级前必须删除旧 contact.db")

    def test_checkpoint_main_db_changed_resets_to_full_decrypt_and_wal_shrink_truncates(self):
        contact_plain = make_sqlite_db(os.path.join(self.root, "cc.db"), ["CREATE TABLE contact (username)"])
        msg_plain = make_sqlite_db(
            os.path.join(self.root, "mm.db"),
            [
                "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)",
                *[f"INSERT INTO t (id, v) VALUES ({i}, 'val_{i:04d}_" + "y" * 400 + "')" for i in range(1, 60)],
            ],
        )
        self._enc_db("contact/contact.db", ["CREATE TABLE contact (username)"], KEY_A)
        m_src = os.path.join(self.raw, "message", "message_0.db")
        os.makedirs(os.path.dirname(m_src), exist_ok=True)
        Path(m_src).write_bytes(encrypt_db_ref(msg_plain, raw_key=KEY_A, salt=SALT))
        mirror = os.path.join(self.root, "mirror_ckpt")
        db_source.ensure_db_mirror(self.raw, mirror, KEY_A, needed_only=True)
        m_out = os.path.join(mirror, "message", "message_0.db")

        # 模拟 checkpoint：主库直接包含最新数据（含新增行），WAL 重置为仅 32 字节头（无帧）且 mtime 变化
        ckpt_db_path = os.path.join(self.root, "ckpt_src.db")
        shutil.copyfile(os.path.join(self.root, "mm.db"), ckpt_db_path)
        con = sqlite3.connect(ckpt_db_path)
        con.execute("INSERT INTO t (id, v) VALUES (999, 'after_checkpoint')")
        con.commit()
        con.close()
        ckpt_plain = Path(ckpt_db_path).read_bytes()
        Path(m_src).write_bytes(encrypt_db_ref(ckpt_plain, raw_key=KEY_A, salt=SALT))
        st = os.stat(m_src)
        os.utime(m_src, ns=(st.st_mtime_ns + 10_000_000_000, st.st_mtime_ns + 10_000_000_000))
        Path(m_src + "-wal").write_bytes(make_wal_header((99, 100)))

        with mock.patch.object(db_crypto, "decrypt_db_file", wraps=db_crypto.decrypt_db_file) as full_spy, \
             mock.patch.object(db_crypto, "refresh_plain_with_wal", wraps=db_crypto.refresh_plain_with_wal) as inc_spy:
            db_source.ensure_db_mirror(self.raw, mirror, KEY_A, needed_only=True)
            self.assertEqual(full_spy.call_count, 1, "主 .db 变化后必须回退全量解密")
            self.assertEqual(inc_spy.call_count, 0)
        vals = [r[0] for r in query_all(m_out, "SELECT v FROM t WHERE id=999")]
        self.assertEqual(vals, ["after_checkpoint"])

        # WAL 收缩页数：先给主文件尾部补 4 个全零页（PageCipher 对全零页直接返回全零页），WAL 提交 db_pages 为逻辑页数
        logical_pages = len(ckpt_plain) // 4096
        st_main = Path(m_src).read_bytes()
        Path(m_src).write_bytes(st_main + db_crypto.ZERO_PAGE * 4)
        st_m2 = os.stat(m_src)
        os.utime(m_src, ns=(st_m2.st_mtime_ns + 10_000_000_000, st_m2.st_mtime_ns + 10_000_000_000))
        # 构造一条页 2 重写的已提交 WAL 帧，commit = logical_pages（不含尾部 4 个冗余页）
        frame_plain = _page_from_plain(ckpt_plain, 2)
        wal = bytearray(make_wal_header((11, 22)))
        ep = encrypt_page_ref(KEY_A, SALT, 2, frame_plain, 77)
        wal.extend(make_wal_frame(bytes(wal), 2, logical_pages, ep, (11, 22), True))
        Path(m_src + "-wal").write_bytes(bytes(wal))

        db_source.ensure_db_mirror(self.raw, mirror, KEY_A, needed_only=True)
        self.assertEqual(os.path.getsize(m_out), logical_pages * 4096, "增量回放后必须按 WAL commit db_pages 截断文件")
        self.assertEqual(query_all(m_out, "PRAGMA integrity_check"), [("ok",)])


class UnknownShardsReportingTests(unittest.TestCase):
    def test_digest_surfaces_unknown_shards_in_manifest_and_timeline(self):
        with tempfile.TemporaryDirectory() as root:
            env = FixtureEnv(root)
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = root
            try:
                manifest_cache = {
                    "version": 2,
                    "source_dir": env.db_dir,
                    "unknown_shards": ["message/message_9.db"],
                    "files": {},
                }
                with open(os.path.join(env.db_dir, ".manifest.json"), "w", encoding="utf-8") as f:
                    json.dump(manifest_cache, f)
                out_dir = os.path.join(root, "digest_out")
                argv = [
                    "--db-dir", env.db_dir,
                    "--data-dir", env.data_dir,
                    "--aes-key", AES_KEY_HEX,
                    "--xor-key", "0x1F",
                    "digest",
                    "--talker", "示例测试群",
                    "--sender", ALICE_REMARK,
                    "--start", BASE_DAY,
                    "--end", BASE_DAY,
                    "--out", out_dir,
                ]
                with contextlib.redirect_stdout(io.StringIO()):
                    cli.main(argv)
                m = json.loads(Path(out_dir, "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(m["unknownShards"], ["message/message_9.db"])
                timeline = Path(out_dir, "timeline.md").read_text(encoding="utf-8")
                self.assertIn("部分分片未纳入本次提取", timeline)
                self.assertIn("message/message_9.db", timeline)
            finally:
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home


class DegradationAndIsolationEndToEndTests(unittest.TestCase):
    def test_missing_resource_db_and_partial_shard_degrade_without_crash_or_stale_leak(self):
        with tempfile.TemporaryDirectory() as root:
            env = FixtureEnv(root)  # 提供合法的 data_dir 与图片目录
            home_patch = mock.patch.dict(os.environ, {"HOME": root}, clear=False)
            home_patch.start()
            self.addCleanup(home_patch.stop)
            os.environ.pop("WX_DIGEST_DB_KEY", None)
            os.environ.pop("WX_DIGEST_DB_KEYS_FILE", None)

            # 用 make_sqlite_db 构造 reserve=80 的标准布局，再加密成原始 db_storage
            raw = os.path.join(root, "raw_enc_storage")
            tname = messages.message_table_name(TALKER)

            def make_enc(rel: str, setup_sqls: list[str], key: bytes) -> str:
                plain_tmp = os.path.join(root, "plain_" + rel.replace("/", "_"))
                plain = make_sqlite_db(plain_tmp, setup_sqls)
                dst = os.path.join(raw, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                Path(dst).write_bytes(encrypt_db_ref(plain, raw_key=key, salt=SALT))
                return dst

            msg_schema = [
                "CREATE TABLE Name2Id(user_name TEXT)",
                "INSERT INTO Name2Id(rowid, user_name) VALUES (1, 'wxid_sender_a')",
                f"CREATE TABLE {tname}(local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, "
                "real_sender_id INTEGER, create_time INTEGER, message_content TEXT, compress_content BLOB)",
            ]
            make_enc(
                "contact/contact.db",
                [
                    "CREATE TABLE contact(username TEXT PRIMARY KEY, nick_name TEXT, remark TEXT)",
                    f"INSERT INTO contact VALUES ('{TALKER}', '示例群', '')",
                    "CREATE TABLE chat_room(username TEXT)",
                ],
                KEY_A,
            )
            make_enc(
                "message/message_0.db",
                msg_schema + [
                    f"INSERT INTO {tname} VALUES (10, 910001, 3, 1, {_ts(8, 0, 0)}, '', NULL)",  # 图片消息
                    f"INSERT INTO {tname} VALUES (11, 910002, 1, 1, {_ts(12, 0, 0)}, '来自分片0的正常发言', NULL)",
                ],
                KEY_A,
            )
            make_enc(
                "message/message_1.db",
                msg_schema + [
                    f"INSERT INTO {tname} VALUES (902, 90902, 1, 1, {_ts(12, 5, 0)}, 'SHARD1_SECRET_SHOULD_NOT_APPEAR', NULL)",
                ],
                KEY_B,
            )
            make_enc("message/message_resource.db", ["CREATE TABLE MessageResourceInfo(message_id INTEGER)"], KEY_C)

            map_path = os.path.join(root, "known_map.json")
            Path(map_path).write_text(
                json.dumps({"contact/contact.db": KEY_A.hex(), "message/message_0.db": KEY_A.hex()}), encoding="utf-8"
            )
            db_cache = os.path.join(root, "cache_mirror")
            expected_mirror = db_source.default_db_mirror_dir(db_cache_dir=db_cache, raw_db_dir=raw)
            stale_dir = os.path.join(expected_mirror, "message")
            os.makedirs(stale_dir, exist_ok=True)
            # 预置一个明文可打开的过期 message_1.db，确认降级时被清理，绝不会被 iter_message_dbs 读到
            stale_plain = make_sqlite_db(
                os.path.join(root, "stale_plain.db"),
                ["CREATE TABLE dummy (v TEXT)", "INSERT INTO dummy VALUES ('STALE_CACHE')"],
            )
            Path(stale_dir, "message_1.db").write_bytes(stale_plain)

            out_dir = os.path.join(root, "digest_degraded")
            argv = [
                "--chatlog-home", os.path.join(root, "chatlog_home"),
                "--data-dir", env.data_dir,
                "--db-dir", raw,
                "--db-keys-file", map_path,
                "--db-cache-dir", db_cache,
                "--aes-key", AES_KEY_HEX,
                "--xor-key", "0x1F",
                "digest",
                "--talker", TALKER,
                "--start", BASE_DAY,
                "--end", BASE_DAY,
                "--out", out_dir,
            ]
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(argv)

            manifest = json.loads(Path(out_dir, "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(
                sorted(manifest["unknownShards"]),
                ["message/message_1.db", "message/message_resource.db"],
            )
            self.assertGreaterEqual(manifest["stats"]["imagesMissing"], 1)
            self.assertEqual(manifest["stats"]["imagesOriginal"], 0)

            messages_json = Path(out_dir, "messages.json").read_text(encoding="utf-8")
            self.assertIn("来自分片0的正常发言", messages_json)
            self.assertNotIn("SHARD1_SECRET_SHOULD_NOT_APPEAR", messages_json)
            self.assertNotIn("STALE_CACHE", messages_json)
            self.assertFalse(os.path.exists(os.path.join(expected_mirror, "message", "message_1.db")))

            timeline = Path(out_dir, "timeline.md").read_text(encoding="utf-8")
            self.assertIn("部分分片未纳入本次提取", timeline)
            self.assertIn("message/message_resource.db", timeline)

    def test_test_package_bootstrap_cleans_host_env_and_home(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ)
        env["WX_DIGEST_DB_KEY"] = KEY_A.hex()
        env["WX_DIGEST_DB_KEYS_FILE"] = "/tmp/should_be_cleared.json"
        code = (
            "import os, unittest; "
            "loader = unittest.TestLoader(); loader.discover('tests'); "
            "assert os.environ.get('WX_DIGEST_DB_KEY') is None; "
            "assert os.environ.get('WX_DIGEST_DB_KEYS_FILE') is None; "
            "assert 'wx_digest_test_home_' in os.environ['HOME']; "
            "print('ISOLATED_OK')"
        )
        r = subprocess.run([sys.executable, "-c", code], cwd=repo_root, env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ISOLATED_OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
