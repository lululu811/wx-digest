import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from wx_digest import cli
from tests.fixtures import AES_KEY_HEX, ALICE_REMARK, BASE_DAY, TALKER, FixtureEnv


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = FixtureEnv(self.tmp.name)
        self.old_cache = os.environ.get("WX_DIGEST_CACHE_DIR")
        os.environ["WX_DIGEST_CACHE_DIR"] = self.env.cache_dir
        self.global_args = [
            "--chatlog-home", os.path.join(self.tmp.name, "chatlog_home"),
            "--db-dir", self.env.db_dir,
            "--data-dir", self.env.data_dir,
            "--aes-key", AES_KEY_HEX,
            "--xor-key", "0x1F",
        ]

    def tearDown(self):
        if self.old_cache is None:
            os.environ.pop("WX_DIGEST_CACHE_DIR", None)
        else:
            os.environ["WX_DIGEST_CACHE_DIR"] = self.old_cache
        self.tmp.cleanup()

    def _run(self, argv):
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(argv)
        return out.getvalue()

    def test_export_chat_cli(self):
        out_dir = os.path.join(self.tmp.name, "chat_out")
        stdout = self._run(
            self.global_args
            + [
                "export-chat",
                "--talker", "示例测试群",
                "--sender", ALICE_REMARK,
                "--start", f"{BASE_DAY} 00:00",
                "--end", f"{BASE_DAY} 23:59:59",
                "--format", "both",
                "--out", out_dir,
            ]
        )
        summary = json.loads(stdout)
        self.assertEqual(summary["messages"], 19)
        self.assertEqual(summary["talker"], TALKER)
        json_path = next(p for p in summary["files"] if p.endswith(".json"))
        rows = json.loads(Path(json_path).read_text(encoding="utf-8"))
        self.assertEqual(len(rows), 19)
        self.assertTrue(any(r.get("quote") for r in rows))
        self.assertTrue(any(r.get("items") for r in rows))
        self.assertTrue(any(r.get("url") for r in rows))
        self.assertTrue(Path(next(p for p in summary["files"] if p.endswith(".txt"))).is_file())

    def test_export_chat_resolution_error_exits_3(self):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            cli.main(
                self.global_args
                + [
                    "export-chat",
                    "--talker", "不存在的群名",
                    "--out", os.path.join(self.tmp.name, "err_out"),
                ]
            )
        self.assertEqual(ctx.exception.code, 3)
        self.assertIn("找不到聊天对象", err.getvalue())

    def test_export_images_cli_default_and_flat(self):
        out_dir = os.path.join(self.tmp.name, "img_out")
        stdout = self._run(
            self.global_args
            + [
                "export-images",
                "--talker", TALKER,
                "--sender", ALICE_REMARK,
                "--start", BASE_DAY,
                "--end", BASE_DAY,
                "--out", out_dir,
            ]
        )
        summary = json.loads(stdout)
        self.assertEqual(summary["total_image_messages"], 2)
        self.assertEqual(summary["exported_images"], 2)
        self.assertEqual(summary["original_or_hd"], 1)
        self.assertEqual(summary["thumbnails"], 1)
        manifest = json.loads(Path(summary["manifest"]).read_text(encoding="utf-8"))
        self.assertEqual(len(manifest), 2)
        for item in manifest:
            self.assertEqual(item["status"], "ok")
            self.assertTrue(os.path.isfile(item["file"]), item["file"])
            if item["quality"] == "original":
                payload = self.env.plain_payloads[910002]
                self.assertEqual(Path(item["file"]).read_bytes(), payload)
        self.assertTrue(os.path.isdir(os.path.join(out_dir, "raw_decrypted")))

        flat_dir = os.path.join(self.tmp.name, "img_flat")
        stdout = self._run(
            self.global_args
            + [
                "export-images",
                "--talker", TALKER,
                "--sender", ALICE_REMARK,
                "--start", BASE_DAY,
                "--end", BASE_DAY,
                "--out", flat_dir,
                "--flat",
            ]
        )
        flat_summary = json.loads(stdout)
        self.assertEqual(flat_summary["exported_images"], 2)
        flat_manifest = json.loads(Path(flat_summary["manifest"]).read_text(encoding="utf-8"))
        for item in flat_manifest:
            self.assertEqual(os.path.dirname(os.path.abspath(item["file"])), os.path.abspath(flat_dir))
            self.assertTrue(os.path.isfile(item["file"]))
        self.assertFalse(os.path.isdir(os.path.join(flat_dir, "raw_decrypted")))

    def test_decrypt_dat_cli(self):
        attach = os.path.join(self.env.data_dir, "msg", "attach", "abcd1234", "2026-12", "Img")
        orig = os.path.join(attach, "orig001.dat")
        thumb = os.path.join(attach, "thumb001_t.dat")
        out_dir = os.path.join(self.tmp.name, "dat_out")
        stdout = self._run(self.global_args + ["decrypt-dat", orig, thumb, "--out", out_dir])
        summary = json.loads(stdout)
        self.assertEqual(summary, {"total": 2, "ok": 2, "failed": 0, "out_dir": os.path.abspath(out_dir)})
        self.assertEqual(Path(out_dir, "00000_orig001.jpg").read_bytes(), self.env.plain_payloads[910002])
        self.assertEqual(Path(out_dir, "00001_thumb001_t.jpg").read_bytes(), self.env.plain_payloads[910004])

    def test_keygen_manual_cli(self):
        stdout = self._run(["--aes-key", AES_KEY_HEX, "--xor-key", "0x1F", "keygen"])
        rec = json.loads(stdout)
        self.assertEqual(rec["aes_key_bytes_hex"], AES_KEY_HEX)
        self.assertEqual(rec["xor_key"], 0x1F)
        self.assertTrue(rec["from_manual"])

    def test_export_chat_limit_with_system_and_empty_rows_returns_full_limit(self):
        import sqlite3

        from tests.fixtures import _ts

        mdb = os.path.join(self.env.db_dir, "message", "message_0.db")
        con = sqlite3.connect(mdb)
        tname = "Msg_" + hashlib.md5(TALKER.encode()).hexdigest()
        rows = []
        for i in range(15):
            lt = 10000 if i % 3 == 0 else 1
            content = "系统提示" if lt == 10000 else ("" if i % 5 == 2 else f"非空正文{i}")
            rows.append((800 + i, 780000 + i, lt, 1, _ts(15, i, 0), content, None))
        con.executemany(f"INSERT INTO {tname} VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        con.commit()
        con.close()

        out_dir = os.path.join(self.tmp.name, "chat_limit_out")
        stdout = self._run(
            self.global_args + [
                "export-chat",
                "--talker", TALKER,
                "--start", BASE_DAY,
                "--end", BASE_DAY,
                "--limit", "8",
                "--format", "json",
                "--out", out_dir,
            ]
        )
        summary = json.loads(stdout)
        self.assertEqual(summary["messages"], 8, "窗口混有系统消息和空文本时 --limit 8 必须导出满 8 条有效消息")
        rows_out = json.loads(Path(summary["files"][0]).read_text(encoding="utf-8"))
        self.assertEqual(len(rows_out), 8)
        self.assertTrue(all(r["content"] for r in rows_out))

    def test_single_parser_exposes_all_commands(self):
        parser = cli.build_parser()
        sub_action = next(a for a in parser._actions if hasattr(a, "choices") and a.choices)
        self.assertEqual(
            set(sub_action.choices),
            {"digest", "summarize", "search", "rooms", "keygen", "export-chat", "export-images", "decrypt-dat", "decrypt-db", "mcp"},
        )


if __name__ == "__main__":
    unittest.main()
