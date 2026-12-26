import datetime as dt
import json
import os
import io
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
import unittest

from wx_digest import cli, image_keys, messages
from tests.fixtures import AES_KEY_HEX, ALICE_REMARK, ALICE_WXID, BASE_DAY, TALKER, FixtureEnv


class ParseTimeTests(unittest.TestCase):
    def test_keywords(self):
        today = dt.date.today()
        yest = today - dt.timedelta(days=1)
        self.assertEqual(messages.parse_time("yesterday"), int(dt.datetime.combine(yest, dt.time(0, 0)).timestamp()))
        self.assertEqual(messages.parse_time("昨天"), int(dt.datetime.combine(yest, dt.time(0, 0)).timestamp()))
        self.assertEqual(
            messages.parse_time("today 12:00"),
            int(dt.datetime.combine(today, dt.time(12, 0)).timestamp()),
        )
        self.assertEqual(
            messages.parse_time("2026-12-22", is_end=True),
            int(dt.datetime(2026, 12, 22, 23, 59, 59).timestamp()),
        )


class DigestEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = FixtureEnv(self.tmp.name)
        self.old_cache_env = os.environ.get("WX_DIGEST_CACHE_DIR")
        os.environ["WX_DIGEST_CACHE_DIR"] = self.env.cache_dir

    def tearDown(self):
        if self.old_cache_env is None:
            os.environ.pop("WX_DIGEST_CACHE_DIR", None)
        else:
            os.environ["WX_DIGEST_CACHE_DIR"] = self.old_cache_env
        self.tmp.cleanup()

    def _run_digest(self, extra=None, out_name="out"):
        out_dir = os.path.join(self.tmp.name, out_name)
        argv = [
            "--chatlog-home", os.path.join(self.tmp.name, "chatlog_home"),
            "--db-dir", self.env.db_dir,
            "--data-dir", self.env.data_dir,
            "--aes-key", AES_KEY_HEX,
            "--xor-key", "0x1F",
            "digest",
            "--talker", "示例测试群",
            "--sender", ALICE_REMARK,
            "--start", f"{BASE_DAY} 00:00",
            "--end", f"{BASE_DAY} 23:59:59",
            "--out", out_dir,
        ] + (extra or [])
        with redirect_stdout(io.StringIO()):
            cli.main(argv)
        return out_dir

    def test_full_offline_digest(self):
        out_dir = self._run_digest()
        manifest = json.loads(Path(out_dir, "manifest.json").read_text(encoding="utf-8"))
        messages = json.loads(Path(out_dir, "messages.json").read_text(encoding="utf-8"))
        st = manifest["stats"]

        # 1 same-sec trio (3) + thumb (1) + 3 cards + 3 short texts + 9 batch = 19
        # System 10000 excluded.
        self.assertEqual(st["totalMessages"], 19, st)
        self.assertEqual(st["totalImages"], 2)
        self.assertEqual(st["imagesOriginal"], 1)
        self.assertEqual(st["imagesThumbnail"], 1)
        self.assertEqual(len(st["timestampClusters"]), 1)
        self.assertEqual(st["timestampClusters"][0]["count"], 9)
        self.assertEqual(st["quoteCount"], 1)
        self.assertEqual(st["mergedForwardCount"], 1)
        self.assertEqual(st["linkCardCount"], 1)

        # Same-second ordering by local_id: text -> image -> text
        trio = [m for m in messages if m["time"].endswith("08:00:00")]
        self.assertEqual([m["type"] for m in trio], [1, 3, 1])
        self.assertEqual(trio[0]["content"], "第一条文字说明")
        self.assertEqual(trio[2]["content"], "第一条图后面的补充")

        # Verify exact decrypted bytes of original and thumbnail images
        for m in messages:
            if m["type"] == 3:
                p = os.path.join(out_dir, m["imageFile"])
                self.assertTrue(os.path.isfile(p), p)
                expected = self.env.plain_payloads[m["serverId"]]
                self.assertEqual(Path(p).read_bytes(), expected)
                self.assertTrue(m["imageFile"].startswith("images/"))

        # Quote, link, merged-forward items
        q = next(m for m in messages if m.get("quote"))
        self.assertEqual(q["quote"]["sender"], "小鲍")
        self.assertIn("voyager", q["quote"]["content"])
        self.assertIn("怎么说，牛总可以申请吗？", q["reply"])

        link_m = next(m for m in messages if m.get("url"))
        self.assertEqual(link_m["url"], "https://example.com/a?id=1&b=2")

        rec_m = next(m for m in messages if m.get("items"))
        self.assertEqual(len(rec_m["items"]), 3)
        self.assertIn("01.Networking-2027.pdf", rec_m["items"][0])
        self.assertIn("ResearchBot", rec_m["items"][0])
        self.assertIn("[图片]", rec_m["items"][1])
        self.assertFalse(rec_m.get("url"), "合并转发卡片不应提取 support 占位链接")

        # Context for short reply "对": Bob before and Bob after, not Alice's own followups
        dui = next(m for m in messages if m["content"] == "对")
        self.assertTrue(any("很难学会" in x["content"] for x in dui["context"]["before"]))
        self.assertTrue(any("万中无一" in x["content"] for x in dui["context"]["after"]))
        self.assertTrue(all(x["sender"] != ALICE_WXID for x in dui["context"]["before"] + dui["context"]["after"]))

        xuebulai = next(m for m in messages if m["content"] == "学不来")
        self.assertTrue(any(x["content"] == "都是万中无一的" for x in xuebulai["context"]["before"]))
        self.assertTrue(all(x["sender"] != ALICE_WXID for x in xuebulai["context"]["before"]))

        # Markdown content checks
        timeline = Path(out_dir, "timeline.md").read_text(encoding="utf-8")
        self.assertIn("缩略图", timeline)
        self.assertIn("本机仅下载了缩略图", timeline)
        self.assertIn("![", timeline)
        self.assertIn("01.Networking-2027.pdf", timeline)
        self.assertIn("https://example.com/a?id=1&b=2", timeline)
        self.assertIn("周边群聊上下文（非本人发言", timeline)

        report = Path(out_dir, "report.md").read_text(encoding="utf-8")
        self.assertIn("01.Networking-2027.pdf", report)
        self.assertNotIn("![", Path(out_dir, "messages.txt").read_text(encoding="utf-8"))

        img_index = json.loads(Path(out_dir, "images", "index.json").read_text(encoding="utf-8"))
        self.assertEqual(len(img_index), 2)
        self.assertFalse(os.path.isdir(os.path.join(out_dir, "images", "_tmp")))

    def test_no_thumbs_excludes_thumbnail(self):
        out_dir = self._run_digest(extra=["--no-thumbs"], out_name="out_no_thumb")
        st = json.loads(Path(out_dir, "manifest.json").read_text(encoding="utf-8"))["stats"]
        self.assertEqual(st["imagesOriginal"], 1)
        self.assertEqual(st["imagesMissing"], 1)
        self.assertEqual(st["imagesThumbnail"], 0)

    def test_full_group_without_sender_and_keyword_filter(self):
        out_dir = os.path.join(self.tmp.name, "out_group")
        with redirect_stdout(io.StringIO()):
            cli.main([
                "--chatlog-home", os.path.join(self.tmp.name, "chatlog_home"),
                "--db-dir", self.env.db_dir,
                "--data-dir", self.env.data_dir,
                "--aes-key", AES_KEY_HEX,
                "--xor-key", "0x1F",
                "digest",
                "--talker", TALKER,
                "--start", f"{BASE_DAY} 00:00",
                "--end", f"{BASE_DAY} 23:59:59",
                "--keyword", "野人先生",
                "--out", out_dir,
            ])
        messages = json.loads(Path(out_dir, "messages.json").read_text(encoding="utf-8"))
        self.assertEqual(len(messages), 1)
        self.assertIn("野人先生", messages[0]["content"])
        self.assertIsNone(json.loads(Path(out_dir, "manifest.json").read_text(encoding="utf-8"))["sender"])

    def test_key_cache_written_with_0600_and_not_in_chatlog_home(self):
        key = image_keys.ImageKey(aes=bytes(range(16)), xor=31, aes_text="0123456789abcdef")
        image_keys.save_cached_key("acc1", key)
        p = image_keys.cache_key_file()
        self.assertTrue(p.startswith(self.env.cache_dir))
        self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")
        loaded = image_keys.load_cached_key("acc1")
        self.assertEqual(loaded.aes, bytes(range(16)))
        self.assertEqual(loaded.xor, 31)


if __name__ == "__main__":
    unittest.main()
