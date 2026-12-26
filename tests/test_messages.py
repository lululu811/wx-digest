import os
import sqlite3
import tempfile
import unittest

from wx_digest import messages
from tests.fixtures import ALICE_WXID, BASE_DAY, FixtureEnv, _ts


class MessagesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = FixtureEnv(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_resolve_entity_returns_outcomes_instead_of_exiting(self):
        items = {
            "wxid_a": {"nick": "Alpha", "remark": "", "display": "Alpha"},
            "wxid_b": {"nick": "Alpha", "remark": "", "display": "Alpha"},
        }
        self.assertEqual(messages.resolve_entity("wxid_a", items, "联系人"), "wxid_a")
        with self.assertRaises(messages.TargetNotFoundError):
            messages.resolve_entity("missing", items, "联系人")
        with self.assertRaises(messages.TargetAmbiguousError) as ctx:
            messages.resolve_entity("Alpha", items, "联系人")
        self.assertEqual([uid for uid, _ in ctx.exception.matches], ["wxid_a", "wxid_b"])
        self.assertEqual(messages.resolve_entity("Alpha", items, "联系人", take_first=True), "wxid_a")

    def test_query_messages_merges_shards_with_stable_same_second_order(self):
        shard1 = os.path.join(self.env.db_dir, "message", "message_1.db")
        con = sqlite3.connect(shard1)
        con.execute("CREATE TABLE Name2Id(user_name TEXT)")
        con.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?)", (ALICE_WXID,))
        tname = messages.message_table_name("12345678@chatroom")
        con.execute(
            f"CREATE TABLE {tname}(local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, "
            "real_sender_id INTEGER, create_time INTEGER, message_content TEXT, compress_content BLOB)"
        )
        con.execute(
            f"INSERT INTO {tname} VALUES (5, 920000, 1, 1, ?, '跨分片同秒消息', NULL)",
            (_ts(8, 0, 0),),
        )
        con.commit()
        con.close()

        rows = messages.query_messages(
            self.env.db_dir,
            "12345678@chatroom",
            start_ts=_ts(7, 59, 0),
            end_ts=_ts(8, 1, 30),
        )
        same_second = [r for r in rows if r["time"] == f"{BASE_DAY} 08:00:00"]
        self.assertEqual([r["localId"] for r in same_second], [5, 10, 11, 12])
        self.assertEqual(same_second[0]["content"], "跨分片同秒消息")
        self.assertEqual(same_second[0]["_key"], ("message_1.db", 5))

        images = messages.query_messages(
            self.env.db_dir,
            "12345678@chatroom",
            start_ts=_ts(7, 59, 0),
            end_ts=_ts(8, 1, 30),
            type_filter=3,
        )
        self.assertEqual([r["serverId"] for r in images], [910002, 910004])


    def test_limit_with_skip_empty_and_system_rows_matches_unfiltered_slice(self):
        mdb = os.path.join(self.env.db_dir, "message", "message_0.db")
        con = sqlite3.connect(mdb)
        tname = messages.message_table_name("12345678@chatroom")
        # 插入空文本消息和系统消息混在普通消息之间
        extra = []
        for i in range(12):
            lt = 10002 if i % 3 == 0 else 1
            content = "10002撤回" if lt == 10002 else ("" if i % 4 == 1 else f"有效发言{i}")
            extra.append((700 + i, 880000 + i, lt, 1, _ts(14, i, 0), content, None))
        con.executemany(f"INSERT INTO {tname} VALUES (?, ?, ?, ?, ?, ?, ?)", extra)
        con.commit()
        con.close()

        all_nonempty = messages.query_messages(self.env.db_dir, "12345678@chatroom", skip_empty=True)
        for offset in (0, 3, 7):
            got = messages.query_messages(
                self.env.db_dir, "12345678@chatroom", limit=5, offset=offset, skip_empty=True
            )
            self.assertEqual(got, all_nonempty[offset : offset + 5], "skip_empty=True 时 limit 不得因空文本/系统行截断而不足量")


if __name__ == "__main__":
    unittest.main()
