"""群昵称解析、发言人匹配、时间表达式与转义 XML 解析测试（合成数据）。"""

from __future__ import annotations

import contextlib
import datetime as dt
import html
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wx_digest import cli, messages
from tests.fixtures import AES_KEY_HEX, ALICE_REMARK, BASE_DAY, TALKER, FixtureEnv, _ts


def _varint(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _len_field(fno: int, payload: bytes) -> bytes:
    return _varint((fno << 3) | 2) + _varint(len(payload)) + payload


class ParseTimeRichTests(unittest.TestCase):
    def setUp(self):
        # 2026-12-23 是周三，便于验证“上周/上个月”的日历边界
        self.now = dt.datetime(2026, 12, 23, 15, 30, 0)

    def ts(self, s: str, is_end: bool = False) -> int:
        return messages.parse_time(s, is_end=is_end, now=self.now)

    def test_compact_durations_and_relative(self):
        now_ts = int(self.now.timestamp())
        self.assertEqual(self.ts("24h"), now_ts - 24 * 3600)
        self.assertEqual(self.ts("30m"), now_ts - 30 * 60)
        self.assertEqual(self.ts("7d"), now_ts - 7 * 86400)
        self.assertEqual(self.ts("2w"), now_ts - 14 * 86400)
        self.assertEqual(self.ts("1mo"), now_ts - 30 * 86400)
        self.assertEqual(self.ts("2小时前"), now_ts - 2 * 3600)
        self.assertEqual(self.ts("10分钟前"), now_ts - 600)

        d3_start = int(dt.datetime(2026, 12, 20, 0, 0, 0).timestamp())
        d3_end = int(dt.datetime(2026, 12, 20, 23, 59, 59).timestamp())
        self.assertEqual(self.ts("3天前"), d3_start)
        self.assertEqual(self.ts("3天前", is_end=True), d3_end)
        # `1个月前` 为自然月同日（11-23），区别于 `1mo`（固定 30 天）
        self.assertEqual(self.ts("1个月前"), int(dt.datetime(2026, 11, 23, 0, 0, 0).timestamp()))
        self.assertEqual(self.ts("1个月前", is_end=True), int(dt.datetime(2026, 11, 23, 23, 59, 59).timestamp()))
        self.assertEqual(self.ts("前天"), int(dt.datetime(2026, 12, 21, 0, 0, 0).timestamp()))
        self.assertEqual(self.ts("前天 12:30"), int(dt.datetime(2026, 12, 21, 12, 30, 0).timestamp()))
        self.assertEqual(self.ts("昨天下午"), int(dt.datetime(2026, 12, 22, 0, 0, 0).timestamp()))

    def test_calendar_week_and_month_boundaries(self):
        # 2026-12-23 周三 → 本周一 12-21，上周一 12-14 ~ 上周日 12-20
        self.assertEqual(self.ts("上周"), int(dt.datetime(2026, 12, 14, 0, 0, 0).timestamp()))
        self.assertEqual(self.ts("上周", is_end=True), int(dt.datetime(2026, 12, 20, 23, 59, 59).timestamp()))
        self.assertEqual(self.ts("上个月"), int(dt.datetime(2026, 11, 1, 0, 0, 0).timestamp()))
        self.assertEqual(self.ts("上个月", is_end=True), int(dt.datetime(2026, 11, 30, 23, 59, 59).timestamp()))

    def test_iso_8601_and_invalid(self):
        self.assertEqual(self.ts("2026-12-20T08:30:00"), int(dt.datetime(2026, 12, 20, 8, 30, 0).timestamp()))
        with self.assertRaises(ValueError):
            self.ts("随便一个时间")


class GroupNicknameAndXmlTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        from unittest import mock

        env_patch = mock.patch.dict(os.environ, {"HOME": self.root}, clear=False)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        os.environ.pop("WX_DIGEST_DB_KEY", None)
        os.environ.pop("WX_DIGEST_DB_KEYS_FILE", None)
        os.environ["WX_DIGEST_CACHE_DIR"] = os.path.join(self.root, "cache")
        self.env = FixtureEnv(self.root)

    def test_parse_group_nickname_protobuf_skips_field4_inviter(self):
        member1 = (
            _len_field(1, b"wxid_bob456")
            + _len_field(2, "鲍师傅".encode("utf-8"))
            + _len_field(4, b"wxid_inviterabc")
        )
        member2 = (
            _len_field(1, "wxid_stranger99".encode("utf-8"))
            + _len_field(2, "路人甲卡".encode("utf-8"))
        )
        # field 4 提前放在 field 1 前面时，field 1 仍优先作为本人 username
        tricky = _len_field(4, b"wxid_inviterabc") + _len_field(2, "小卡".encode("utf-8")) + _len_field(1, b"wxid_realuser")
        blob = _len_field(1, member1) + _len_field(1, member2) + _len_field(2, tricky)

        parsed = messages.parse_group_nickname_map(blob)
        self.assertEqual(parsed.get("wxid_bob456"), "鲍师傅")
        self.assertNotIn("wxid_inviterabc", parsed)
        self.assertNotIn("wxid_inviterabc", parsed.values())
        self.assertEqual(parsed.get("wxid_realuser"), "小卡")

        # 传入群成员白名单时不会把邀请人 wxid 误当成成员条目
        member_only = messages.parse_group_nickname_map(_len_field(1, member1), {"wxid_bob456"})
        self.assertEqual(member_only, {"wxid_bob456": "鲍师傅"})

    def test_ext_buffer_group_nick_resolves_non_friend_sender_in_digest(self):
        stranger = "wxid_stranger_not_in_contact"
        # stranger 不在 contact 表里，只在 chat_room.ext_buffer 群名片中
        inner = _len_field(1, stranger.encode()) + _len_field(2, "路人甲卡".encode("utf-8"))
        blob = _len_field(1, inner)

        cdb = os.path.join(self.env.db_dir, "contact", "contact.db")
        con = sqlite3.connect(cdb)
        con.execute("ALTER TABLE chat_room ADD COLUMN ext_buffer BLOB")
        con.execute("UPDATE chat_room SET ext_buffer = ? WHERE username = ?", (blob, TALKER))
        con.commit()
        con.close()

        # session.db 中未命名群 SessionNoContactInfoTable 标题回退
        unnamed_group = "999888@chatroom"
        os.makedirs(os.path.join(self.env.db_dir, "session"), exist_ok=True)
        scon = sqlite3.connect(os.path.join(self.env.db_dir, "session", "session.db"))
        scon.execute("CREATE TABLE SessionTable(username TEXT)")
        scon.execute("CREATE TABLE SessionNoContactInfoTable(username TEXT, session_title TEXT)")
        scon.execute("INSERT INTO SessionNoContactInfoTable VALUES (?, ?)", (unnamed_group, "未命名投研小群"))
        scon.commit()
        scon.close()
        rooms = messages.list_chatrooms(self.env.db_dir)
        self.assertEqual(rooms[unnamed_group]["display"], "未命名投研小群")
        talker_id, talker_name = messages.resolve_talker(self.env.db_dir, "未命名投研")
        self.assertEqual((talker_id, talker_name), (unnamed_group, "未命名投研小群"))

        # 群里加一条非好友 stranger 的消息
        mdb = os.path.join(self.env.db_dir, "message", "message_0.db")
        mcon = sqlite3.connect(mdb)
        mcon.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (99, ?)", (stranger,))
        tname = messages.message_table_name(TALKER)
        mcon.execute(
            f"INSERT INTO {tname}(local_id, server_id, local_type, real_sender_id, create_time, message_content) "
            "VALUES (501, 99501, 1, 99, ?, '非好友在群里说话了')",
            (_ts(8, 30, 0),),
        )
        mcon.commit()
        mcon.close()

        # 按群名片 `--sender 路人甲卡` 直接命中非好友发言人
        out_dir = os.path.join(self.root, "stranger_digest")
        argv = [
            "digest",  # 全局参数放在子命令后面也应正常工作
            "--talker", TALKER,
            "--sender", "路人甲卡",
            "--start", BASE_DAY,
            "--end", BASE_DAY,
            "--chatlog-home", os.path.join(self.root, "chatlog_home"),
            "--db-dir", self.env.db_dir,
            "--data-dir", self.env.data_dir,
            "--aes-key", AES_KEY_HEX,
            "--xor-key=0x1F",
            "--out", out_dir,
        ]
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(argv)
        rows = json.loads(Path(out_dir, "messages.json").read_text(encoding="utf-8"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["sender"], stranger)
        self.assertEqual(rows[0]["senderName"], "路人甲卡")
        self.assertEqual(rows[0]["groupNickname"], "路人甲卡")

        # Bob 的上下文或他人视角里群名片优先于 wxid；Alice（有备注）仍是备注优先
        resolved_bob, label_bob = messages.resolve_sender_in_chat(self.env.db_dir, TALKER, "小鲍")
        self.assertEqual(resolved_bob, messages.resolve_entity("小鲍", messages.load_contact_map(self.env.db_dir), "联系人"))
        self.assertTrue(label_bob)

    def test_recorditem_entity_escaped_and_unescaped_both_parse(self):
        inner = (
            '<recordinfo><datalist count="2">'
            '<dataitem datatype="1"><datadesc>看多 A &amp; B</datadesc><sourcename>张三</sourcename></dataitem>'
            '<dataitem datatype="8"><datatitle>年报.pdf</datatitle><sourcename>李四</sourcename></dataitem>'
            "</datalist></recordinfo>"
        )
        escaped_xml = (
            "<msg><appmsg><title>合并转发</title><type>19</type></appmsg>"
            f"<recorditem>{html.escape(inner)}</recorditem></msg>"
        )
        _, extra_esc = messages.format_message(49 | (19 << 32), "wxid_x", escaped_xml)
        self.assertEqual(len(extra_esc["items"]), 2)
        self.assertIn("看多 A & B", extra_esc["items"][0], "内层 &amp; 必须恰好反转义一次")
        self.assertIn("年报.pdf", extra_esc["items"][1])

        unescaped_xml = (
            "<msg><appmsg><title>合并转发</title><type>19</type></appmsg>"
            f"<recorditem>{inner}</recorditem></msg>"
        )
        _, extra_raw = messages.format_message(49 | (19 << 32), "wxid_x", unescaped_xml)
        self.assertEqual(extra_raw["items"], extra_esc["items"])


class ReviewRegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        from unittest import mock

        env_patch = mock.patch.dict(os.environ, {"HOME": self.root}, clear=False)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.env = FixtureEnv(self.root)

    def test_session_no_contact_table_does_not_pollute_non_group_rooms(self):
        os.makedirs(os.path.join(self.env.db_dir, "session"), exist_ok=True)
        scon = sqlite3.connect(os.path.join(self.env.db_dir, "session", "session.db"))
        scon.execute("CREATE TABLE SessionTable(username TEXT)")
        scon.execute("CREATE TABLE SessionNoContactInfoTable(username TEXT, session_title TEXT)")
        scon.executemany(
            "INSERT INTO SessionNoContactInfoTable VALUES (?, ?)",
            [
                ("gh_official_123", "某公众号会话标题"),
                ("wxid_private_stranger", "陌生私聊备注"),
                ("777666@chatroom", "真群未命名标题"),
            ],
        )
        scon.commit()
        scon.close()

        rooms = messages.list_chatrooms(self.env.db_dir)
        self.assertNotIn("gh_official_123", rooms)
        self.assertNotIn("wxid_private_stranger", rooms)
        self.assertEqual(rooms.get("777666@chatroom", {}).get("display"), "真群未命名标题")

    def test_refermsg_quote_entity_unescaped_exactly_once(self):
        # 用户原文是字面量 `请看 &lt;b&gt;hi&lt;/b&gt; 与 A & B`，XML 层转义一次
        raw_user_text = "请看 &lt;b&gt;hi&lt;/b&gt; 与 A & B"
        xml = (
            '<msg><appmsg><title>我的回复</title><type>57</type>'
            f"<refermsg><type>1</type><content>{html.escape(raw_user_text)}</content><displayname>张三</displayname></refermsg>"
            "</appmsg></msg>"
        )
        _, extra = messages.format_message(49 | (57 << 32), "wxid_x", xml)
        self.assertEqual(extra["quote"]["content"], raw_user_text)
        self.assertEqual(extra["reply"], "我的回复")

    def test_missed_spelled_sender_name_fails_with_exit_3_but_real_name2id_custom_id_works(self):
        from wx_digest import messages as msg_mod

        mdb = os.path.join(self.env.db_dir, "message", "message_0.db")
        con = sqlite3.connect(mdb)
        con.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (88, 'custom_wechat_id_2026')")
        tname = msg_mod.message_table_name(TALKER)
        con.execute(
            f"INSERT INTO {tname}(local_id, server_id, local_type, real_sender_id, create_time, message_content) "
            "VALUES (600, 99600, 1, 88, ?, '自定义微信号发言')",
            (_ts(11, 0, 0),),
        )
        con.commit()
        con.close()

        uid, _label = messages.resolve_sender_in_chat(self.env.db_dir, TALKER, "custom_wechat_id_2026")
        self.assertEqual(uid, "custom_wechat_id_2026")

        # 拼错的昵称（不在任何备注/昵称/群名片子串中，也不匹配 Name2Id）必须报 TargetNotFoundError → CLI 退出码 3
        from contextlib import redirect_stderr

        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            cli.main([
                "--chatlog-home", os.path.join(self.root, "chatlog_home"),
                "--db-dir", self.env.db_dir,
                "export-chat",
                "--talker", TALKER,
                "--sender", "zzzz_no_such_person",
                "--start", BASE_DAY,
                "--end", BASE_DAY,
                "--out", os.path.join(self.root, "should_not_exist"),
            ])
        self.assertEqual(ctx.exception.code, 3)
        self.assertIn("找不到发言人", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.root, "should_not_exist")))


if __name__ == "__main__":
    unittest.main()