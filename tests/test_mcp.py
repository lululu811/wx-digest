"""MCP stdio Server 单元与子进程集成测试（全合成数据，离线运行）。"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import selectors
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from dataclasses import replace
from pathlib import Path
from unittest import mock

from wx_digest import llm, mcp
from wx_digest.options import GlobalOptions
from tests.fixtures import AES_KEY_HEX, ALICE_WXID, TALKER, FixtureEnv

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _req(rpc_id: int, method: str, params=None) -> dict:
    r = {"jsonrpc": "2.0", "id": rpc_id, "method": method}
    if params is not None:
        r["params"] = params
    return r


def _call(server: mcp.McpServer, rpc_id: int, tool_name: str, args: dict) -> dict:
    resp = server.handle_rpc(_req(rpc_id, "tools/call", {"name": tool_name, "arguments": args}))
    assert resp is not None and resp["id"] == rpc_id
    return resp["result"]


class McpProtocolUnitTests(unittest.TestCase):
    def setUp(self):
        self.server = mcp.McpServer(GlobalOptions(chatlog_home="/nonexistent"))

    def test_initialize_tools_list_and_framing(self):
        server = self.server
        init_resp = server.handle_rpc(_req(1, "initialize", {"protocolVersion": "2025-03-26"}))
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "wx-digest")

        self.assertIsNone(server.handle_rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(server.handle_rpc(_req(2, "ping"))["result"], {})
        self.assertEqual(server.handle_rpc(_req(3, "nonexistent/method"))["error"]["code"], -32601)

        tools = server.handle_rpc(_req(4, "tools/list"))["result"]["tools"]
        self.assertEqual(len(tools), 6)
        write_tools = {"wx_digest_export_images", "wx_digest_digest"}
        for t in tools:
            self.assertFalse(t["annotations"]["destructiveHint"])
            self.assertEqual(t["annotations"]["readOnlyHint"], t["name"] not in write_tools, t["name"])
            schema = t["inputSchema"]
            self.assertFalse(schema["additionalProperties"])
            for req_key in schema["required"]:
                self.assertIn(req_key, schema["properties"])

        body1 = json.dumps(_req(10, "ping")).encode("utf-8")
        body2 = json.dumps(_req(11, "tools/list")).encode("utf-8")
        raw = (
            b"\n" + body1 + b"\r\n"
            + f"Content-Length: {len(body2)}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n".encode()
            + body2 + b"\n"
        )
        out_stream = io.BytesIO()
        server.serve(in_stream=io.BytesIO(raw), out_stream=out_stream)
        lines = [json.loads(x) for x in out_stream.getvalue().decode("utf-8").strip().split("\n") if x.strip()]
        self.assertEqual([x["id"] for x in lines], [10, 11])

    def test_malformed_params_and_bad_frames_never_crash_server(self):
        server = self.server
        for bad_params in ([1, 2], "string", 123):
            for method in ("initialize", "tools/call"):
                r = server.handle_rpc(_req(20, method, bad_params))
                self.assertIsNotNone(r)
                self.assertEqual(r["error"]["code"], -32602, (method, bad_params, r))

        r = server.handle_rpc(_req(21, "tools/call", {"name": 123, "arguments": {}}))
        self.assertEqual(r["error"]["code"], -32602)

        body = json.dumps(_req(99, "ping")).encode("utf-8")
        raw = (
            b"this is not json\n"
            b"[1, 2, 3]\n"
            + f"Content-Length: {len(body)}\r\nContent-Type: application/json\r\n\r\n".encode()
            + body
            + b"\n"
        )
        out = io.BytesIO()
        server.serve(in_stream=io.BytesIO(raw), out_stream=out)
        responses = [json.loads(line) for line in out.getvalue().decode().strip().split("\n")]
        codes = [r.get("error", {}).get("code") for r in responses if "error" in r]
        self.assertIn(-32700, codes)
        self.assertIn(-32600, codes)
        self.assertTrue(any(r.get("id") == 99 and r.get("result") == {} for r in responses))

    def test_print_config_preserves_paths_and_privacy_flags_without_secrets(self):
        g = GlobalOptions(chatlog_home="/tmp/custom_chatlog", data_dir="/tmp/acct_data", db_keys_file="/tmp/k.json", db_key="s3cr3t")
        text = mcp.mcp_client_config_json(g, max_bytes=65536, strip_wxid=True)
        cfg = json.loads(text)["mcpServers"]["wx-digest"]
        args = cfg["args"]
        self.assertIn("/tmp/custom_chatlog", args)
        self.assertIn("/tmp/acct_data", args)
        self.assertIn("--strip-wxid", args)
        self.assertIn("65536", args)
        self.assertNotIn("s3cr3t", text)

    def test_default_out_dir_unique_even_within_same_second(self):
        with tempfile.TemporaryDirectory() as tmp:
            home_patch = mock.patch.dict(os.environ, {"HOME": tmp}, clear=False)
            home_patch.start()
            try:
                d1 = mcp._mcp_default_out_dir("exp")
                d2 = mcp._mcp_default_out_dir("exp")
                self.assertNotEqual(d1, d2)
                self.assertTrue(os.path.isdir(d1) and os.path.isdir(d2))
            finally:
                home_patch.stop()


class McpToolBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.env = FixtureEnv(self.root)
        self.g = GlobalOptions(
            chatlog_home=os.path.join(self.root, "chatlog_home"),
            data_dir=self.env.data_dir,
            db_dir=self.env.db_dir,
            aes_key=AES_KEY_HEX,
            xor_key="0x1F",
        )
        home_patch = mock.patch.dict(
            os.environ, {"HOME": self.root, "WX_DIGEST_CACHE_DIR": self.env.cache_dir}, clear=False
        )
        home_patch.start()
        self.addCleanup(home_patch.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_history_pagination_and_true_wire_byte_budget(self):
        page_server = mcp.McpServer(self.g)
        page1 = _call(page_server, 1, "wx_digest_history", {"talker": TALKER, "limit": 5, "start": "2026-12-20", "end": "2026-12-20"})["structuredContent"]
        self.assertEqual(page1["returned"], 5)
        self.assertTrue(page1["has_more"])
        self.assertEqual(page1["next_offset"], 5)
        page2 = _call(page_server, 2, "wx_digest_history", {"talker": TALKER, "limit": 5, "offset": page1["next_offset"], "start": "2026-12-20", "end": "2026-12-20"})["structuredContent"]
        ids1 = {m["localId"] for m in page1["messages"]}
        ids2 = {m["localId"] for m in page2["messages"]}
        self.assertFalse(ids1 & ids2, "两页消息不应重叠")

        byte_server = mcp.McpServer(self.g, max_bytes=4096)
        res = _call(byte_server, 3, "wx_digest_history", {"talker": TALKER, "limit": 1000, "start": "2026-12-20", "end": "2026-12-20"})
        self.assertFalse(res["isError"])
        data = res["structuredContent"]
        # 断言最终 result 的真实紧凑线上序列化字节数（包含 text + structuredContent 双份）不超过预算
        wire_bytes = len(json.dumps(res, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.assertLessEqual(wire_bytes, 4096, f"result 线上体积 {wire_bytes} 超过 4096")
        self.assertLessEqual(len(res["content"][0]["text"].encode("utf-8")), 4096)
        self.assertTrue(data["truncated"])
        self.assertIsNotNone(data["next_offset"])

    def test_full_pagination_union_equals_all_messages_with_system_rows_interleaved(self):
        from wx_digest import messages

        # 跨分片穿插大量系统消息（10000 / 10002），落在各分页窗口内部
        tname = "Msg_" + hashlib.md5(TALKER.encode()).hexdigest()
        for shard_name in ("message_0.db", "message_1.db"):
            sdb = os.path.join(self.env.db_dir, "message", shard_name)
            con = sqlite3.connect(sdb)
            if shard_name == "message_1.db":
                # message_1.db 原先不存在则由本测试建立最小表
                if not con.execute("SELECT name FROM sqlite_master WHERE name='Name2Id'").fetchone():
                    con.execute("CREATE TABLE Name2Id(user_name TEXT)")
                    con.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?)", (ALICE_WXID,))
                    con.execute(
                        f"CREATE TABLE {tname}(local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, "
                        "real_sender_id INTEGER, create_time INTEGER, message_content TEXT, compress_content BLOB)"
                    )
            max_lid = con.execute(f"SELECT COALESCE(MAX(local_id), 0) FROM {tname}").fetchone()[0]
            base_ts = 1_800_000_000  # 独立时间窗，不与 FixtureEnv 原有行重叠
            rows = []
            for i in range(18):
                rows.append((max_lid + i + 1, 1_800_000_100 + i, 10000 if i % 3 == 1 else 1, 1, base_ts + i, f"消息_{i}" if i % 3 != 1 else "撤回提示", None))
            con.executemany(f"INSERT INTO {tname} VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
            con.commit()
            con.close()

        db_dir = self.env.db_dir
        server = mcp.McpServer(self.g, max_bytes=4096)
        for latest in (False, True):
            ground_truth = [r["localId"] for r in messages.query_messages(db_dir, TALKER, start_ts=1_800_000_000, end_ts=1_800_001_000, desc=latest)]
            self.assertGreater(len(ground_truth), 15, "该窗口应包含足量非系统消息且混有系统消息")

            for page_size in (1, 3, 4, 7):
                collected = []
                offset = 0
                steps = 0
                while True:
                    steps += 1
                    self.assertLess(steps, 200, "分页不应无限循环")
                    res = _call(server, 1000 + steps, "wx_digest_history", {
                        "talker": TALKER,
                        "start": "1800000000",
                        "end": "1800001000",
                        "limit": page_size,
                        "offset": offset,
                        "latest": latest,
                    })
                    self.assertFalse(res["isError"], res)
                    data = res["structuredContent"]
                    collected.extend(m["localId"] for m in data["messages"])
                    if not data["has_more"]:
                        self.assertIsNone(data["next_offset"])
                        break
                    self.assertIsNotNone(data["next_offset"])
                    self.assertGreater(data["next_offset"], offset, "有后续消息时 next_offset 必须严格大于当前 offset")
                    self.assertLessEqual(len(data["messages"]), page_size)
                    offset = data["next_offset"]
                self.assertEqual(collected, ground_truth, f"latest={latest}, page_size={page_size} 全量翻页结果应与全集完全一致（不多不漏不重）")

    def test_bounded_list_nested_large_structures_respect_budget(self):
        server = mcp.McpServer(self.g, max_bytes=4096)
        big_item = {
            "localId": 55,
            "time": "2026-12-20 12:00:00",
            "items": [{"超长嵌套键名_" + "k" * 40: i, "label": "v" * 100} for i in range(300)],
        }
        payload = {"messages": [big_item, {"localId": 56}], "has_more": True, "next_offset": 2}

        def cursor_fn(d, n):
            d["next_offset"] = n

        out = server._bounded_list(payload, "messages", cursor_fn)
        wire = len(json.dumps(server._ok_result(out), ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.assertLessEqual(wire, 4096, f"深层嵌套结构截断后线上大小 {wire} 仍超预算")
        self.assertEqual(out["next_offset"], 1)

    def test_single_oversized_message_still_advances_cursor_without_loop(self):
        # 插入两条各 12KB 的超长文本消息
        mdb = os.path.join(self.env.db_dir, "message", "message_0.db")
        con = sqlite3.connect(mdb)
        tname = "Msg_" + hashlib.md5(TALKER.encode()).hexdigest()
        con.execute(
            f"INSERT INTO {tname}(local_id, server_id, local_type, real_sender_id, create_time, message_content) VALUES (901, 90901, 1, 1, ?, ?)",
            (1_800_100_001, "第一条超长:" + "甲" * 12000),
        )
        con.execute(
            f"INSERT INTO {tname}(local_id, server_id, local_type, real_sender_id, create_time, message_content) VALUES (902, 90902, 1, 1, ?, ?)",
            (1_800_100_002, "第二条超长:" + "乙" * 12000),
        )
        con.commit()
        con.close()

        server = mcp.McpServer(self.g, max_bytes=4096)
        r1 = _call(server, 1, "wx_digest_history", {"talker": TALKER, "start": "1800100001", "end": "1800100002", "limit": 10})["structuredContent"]
        self.assertEqual(r1["returned"], 1, "单条放不下预算时也必须返回 1 条截断项")
        self.assertTrue(r1["truncated"])
        self.assertEqual(r1["next_offset"], 1, "有后续消息时游标必须前进到 offset+1，不能卡在原地")
        self.assertIn("截断", r1["messages"][0]["content"])

        # 第二页取到第 2 条（不重复第 1 条、不卡死）
        r2 = _call(server, 2, "wx_digest_history", {"talker": TALKER, "start": "1800100001", "end": "1800100002", "limit": 10, "offset": r1["next_offset"]})["structuredContent"]
        self.assertEqual(r2["returned"], 1)
        self.assertIsNone(r2["next_offset"])
        self.assertIn("乙", r2["messages"][0]["content"])

    def test_strip_wxid_scrubs_success_and_all_error_paths(self):
        strip_server = mcp.McpServer(self.g, strip_wxid=True)
        sres = _call(strip_server, 1, "wx_digest_history", {"talker": TALKER, "limit": 5, "start": "2026-12-20", "end": "2026-12-20"})
        self.assertNotIn("wxid_", sres["content"][0]["text"])

        # 错误路径 1：图片消息 local_id 不存在，错误文本含 talker 的 wxid
        e1 = _call(strip_server, 2, "wx_digest_view_image", {"talker": ALICE_WXID, "local_id": 999999})
        self.assertTrue(e1["isError"])
        self.assertNotIn("wxid_", e1["content"][0]["text"])
        self.assertIn("user_", e1["content"][0]["text"])

        # 错误路径 2：目标解析失败，输入 query 本身是 wxid
        e2 = _call(strip_server, 3, "wx_digest_history", {"talker": "wxid_secret_missing_99"})
        self.assertTrue(e2["isError"])
        self.assertNotIn("wxid_secret_missing_99", e2["content"][0]["text"])
        self.assertNotIn("wxid_", e2["content"][0]["text"])

        # 错误路径 3：数据库/data_dir 目录路径错误中嵌入 wxid 目录名
        bad_g = replace(self.g, data_dir=os.path.join(self.root, "wxid_dirname_123", "nonexistent"))
        bad_server = mcp.McpServer(bad_g, strip_wxid=True)
        e3 = _call(bad_server, 4, "wx_digest_view_image", {"talker": ALICE_WXID, "local_id": 11})
        self.assertTrue(e3["isError"])
        self.assertNotIn("wxid_", e3["content"][0]["text"], e3["content"][0]["text"])

    def test_view_image_returns_image_block_and_param_validation(self):
        server = mcp.McpServer(self.g)
        res = _call(server, 1, "wx_digest_view_image", {"talker": TALKER, "local_id": 11})
        self.assertFalse(res["isError"], res)
        img_block = next(b for b in res["content"] if b["type"] == "image")
        raw = base64.b64decode(img_block["data"])
        self.assertTrue(raw.startswith(b"\xff\xd8\xff") or raw.startswith(b"\x89PNG"))
        self.assertTrue(img_block["mimeType"].startswith("image/"))

        bad_param = _call(server, 2, "wx_digest_view_image", {"talker": TALKER, "local_id": "abc"})
        self.assertTrue(bad_param["isError"])
        self.assertEqual(json.loads(bad_param["content"][0]["text"])["error_code"], "INVALID_PARAMS")

    def test_digest_tool_never_invokes_llm_or_network(self):
        server = mcp.McpServer(self.g)
        out_dir = os.path.join(self.root, "mcp_digest_out")
        with mock.patch.object(llm, "summarize_digest", side_effect=AssertionError("MCP 不应调用 LLM")), \
             mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("MCP 不应发起网络请求")), \
             mock.patch.object(socket, "create_connection", side_effect=AssertionError("MCP 不应建立 socket 连接")):
            res = _call(server, 1, "wx_digest_digest", {"talker": "示例测试群", "start": "2026-12-20", "end": "2026-12-20", "out_dir": out_dir})
        self.assertFalse(res["isError"], res)
        self.assertTrue(Path(res["structuredContent"]["files"]["report"]).is_file())


class McpSubprocessStdioTests(unittest.TestCase):
    def test_subprocess_ndjson_roundtrip_with_printing_tools_stays_clean(self):
        with tempfile.TemporaryDirectory() as root:
            env = FixtureEnv(root)
            out_digest = os.path.join(root, "sub_digest")
            argv = [
                sys.executable,
                "-m",
                "wx_digest",
                "--db-dir", env.db_dir,
                "--data-dir", env.data_dir,
                "--aes-key", AES_KEY_HEX,
                "--xor-key", "0x1F",
                "mcp",
            ]
            proc_env = dict(os.environ)
            proc_env["PYTHONPATH"] = REPO_ROOT + (os.pathsep + proc_env["PYTHONPATH"] if proc_env.get("PYTHONPATH") else "")
            proc_env["HOME"] = root
            proc_env["WX_DIGEST_CACHE_DIR"] = env.cache_dir

            proc = subprocess.Popen(
                argv,
                cwd=REPO_ROOT,
                env=proc_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                requests = [
                    _req(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}),
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    _req(2, "tools/list"),
                    _req(3, "tools/call", {"name": "wx_digest_rooms", "arguments": {"keyword": "示例"}}),
                    # digest 内部会 print JSON 到 stdout（需被 MCP 重定向）；view_image 会返回二进制 base64 图片块
                    _req(4, "tools/call", {"name": "wx_digest_digest", "arguments": {
                        "talker": "示例测试群", "start": "2026-12-20", "end": "2026-12-20", "out_dir": out_digest
                    }}),
                    _req(5, "tools/call", {"name": "wx_digest_view_image", "arguments": {"talker": TALKER, "local_id": 11}}),
                ]
                payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in requests).encode("utf-8")
                proc.stdin.write(payload)
                proc.stdin.flush()

                sel = selectors.DefaultSelector()
                try:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    responses = []
                    buf = b""
                    while len(responses) < 5:
                        events = sel.select(timeout=20.0)
                        self.assertTrue(events, f"MCP 子进程响应超时，已收到 {len(responses)} 条")
                        chunk = os.read(proc.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            if line.strip():
                                responses.append(json.loads(line.decode("utf-8")))
                finally:
                    sel.close()

                self.assertEqual({r["id"] for r in responses}, {1, 2, 3, 4, 5}, f"stdout 混入了非响应内容")
                self.assertTrue(all(r.get("jsonrpc") == "2.0" for r in responses))
                by_id = {r["id"]: r for r in responses}
                self.assertFalse(by_id[4]["result"]["isError"])
                self.assertFalse(by_id[5]["result"]["isError"])
                self.assertTrue(any(b["type"] == "image" for b in by_id[5]["result"]["content"]))

                proc.stdin.close()
                rc = proc.wait(timeout=10)
                self.assertEqual(rc, 0)
                stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
                self.assertNotIn("Traceback", stderr_out)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                for stream in (proc.stdout, proc.stderr):
                    try:
                        stream.close()
                    except Exception:
                        pass
                try:
                    proc.stdin.close()
                except Exception:
                    pass


if __name__ == "__main__":
    unittest.main()