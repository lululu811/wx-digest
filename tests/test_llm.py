import json
import os
import tempfile
import io
import threading
from contextlib import redirect_stdout
from pathlib import Path
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wx_digest import llm

try:
    from PIL import Image  # noqa: F401
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

SECRET_KEY = "sk-test-DO-NOT-LEAK-123456"


class MockLLMHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        rec = {"path": self.path, "headers": dict(self.headers), "json": body}
        self.server.requests.append(rec)

        is_reduce = False
        if self.path.endswith("/chat/completions"):
            txt = json.dumps(body.get("messages", []), ensure_ascii=False)
            is_reduce = "以下是全部批次的详细笔记" in txt
            content = "# 核心摘要\n\n- OpenAI 协议测试结论" if is_reduce else f"批次提取笔记（第 {len(self.server.requests)} 次请求）"
            resp = {"choices": [{"message": {"role": "assistant", "content": content}}]}
        else:
            txt = json.dumps(body.get("messages", []), ensure_ascii=False)
            is_reduce = "以下是全部批次的详细笔记" in txt
            content = "# 核心摘要\n\n- Anthropic 协议测试结论" if is_reduce else "Anthropic 批次笔记内容"
            resp = {"content": [{"type": "text", "text": content}], "stop_reason": "end_turn"}

        raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class LLMTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockLLMHandler)
        cls.server.requests = []
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.requests.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.out_dir = self.tmp.name
        os.makedirs(os.path.join(self.out_dir, "images"), exist_ok=True)
        # minimal valid-looking JPEG bytes (only header is checked by non-PIL path; PIL not needed if small)
        self.img_rel = "images/sample_0000.jpg"
        fp = os.path.join(self.out_dir, self.img_rel)
        if HAS_PIL:
            Image.new("RGB", (120, 120), (200, 30, 30)).save(fp, format="JPEG")
        else:
            with open(fp, "wb") as f:
                f.write(b"\xff\xd8\xff\xe0" + b"A" * 500 + b"\xff\xd9")

        meta = {
            "talkerName": "测试群",
            "talker": "123@chatroom",
            "senderLabel": "阿丽丝",
            "sender": "wxid_alice123",
            "start": "2026-12-20 00:00:00",
            "end": "2026-12-20 23:59:59",
            "stats": {"totalMessages": 3, "totalImages": 1},
        }
        msgs = [
            {"time": "2026-12-20 08:00:00", "date": "2026-12-20", "type": 1, "subType": 0, "content": "图1是隔夜美股小结", "senderName": "阿丽丝", "sender": "wxid_alice123"},
            {"time": "2026-12-20 08:00:01", "date": "2026-12-20", "type": 3, "subType": 0, "content": "[图片]", "imageFile": self.img_rel, "imageQuality": "original", "senderName": "阿丽丝", "sender": "wxid_alice123"},
            {"time": "2026-12-20 08:00:05", "date": "2026-12-20", "type": 1, "subType": 0, "content": "短评", "senderName": "阿丽丝", "sender": "wxid_alice123",
             "context": {"before": [{"time": "07:59", "senderName": "小鲍", "sender": "b", "content": "背景话"}], "after": []}},
        ]
        with open(os.path.join(self.out_dir, "manifest.json"), "w") as f:
            json.dump(meta, f, ensure_ascii=False)
        with open(os.path.join(self.out_dir, "messages.json"), "w") as f:
            json.dump(msgs, f, ensure_ascii=False)
        with open(os.path.join(self.out_dir, "timeline.md"), "w") as f:
            f.write("# title\n\n## 数据概览与注意事项\n\n测试时间线内容\n")
        with open(os.path.join(self.out_dir, "extracted_lists.json"), "w") as f:
            json.dump({"links": [], "files": [], "mergedForwards": []}, f)

    def tearDown(self):
        self.tmp.cleanup()

    def test_endpoint_url(self):
        self.assertEqual(llm.endpoint_url("https://api.openai.com", "openai"), "https://api.openai.com/v1/chat/completions")
        self.assertEqual(llm.endpoint_url("https://api.openai.com/v1/", "openai"), "https://api.openai.com/v1/chat/completions")
        self.assertEqual(llm.endpoint_url("https://api.minimaxi.com/anthropic", "anthropic"), "https://api.minimaxi.com/anthropic/v1/messages")
        self.assertEqual(llm.endpoint_url("https://api.anthropic.com/v1", "anthropic"), "https://api.anthropic.com/v1/messages")

    def test_openai_summarize_roundtrip_and_key_not_written(self):
        with redirect_stdout(io.StringIO()):
            res = llm.summarize_digest(
                self.out_dir,
                base_url=f"http://127.0.0.1:{self.port}/v1",
                api_key=SECRET_KEY,
                model="mock-vision",
                api_format="openai",
                batch_messages=5,
                batch_images=5,
            )
        self.assertTrue(os.path.isfile(res["summary"]))
        summary = Path(res["summary"]).read_text(encoding="utf-8")
        self.assertIn("OpenAI 协议测试结论", summary)
        report = Path(res["report"]).read_text(encoding="utf-8")
        self.assertIn("测试时间线内容", report)
        self.assertIn("OpenAI 协议测试结论", report)

        self.assertGreaterEqual(len(self.server.requests), 2)
        first = self.server.requests[0]
        self.assertEqual(first["path"], "/v1/chat/completions")
        self.assertEqual(first["headers"].get("Authorization"), f"Bearer {SECRET_KEY}")
        self.assertEqual(first["json"]["model"], "mock-vision")
        content_types = [b.get("type") for b in first["json"]["messages"][1]["content"]]
        self.assertIn("image_url", content_types)

        for fn in os.listdir(self.out_dir):
            fp = os.path.join(self.out_dir, fn)
            if os.path.isfile(fp):
                self.assertNotIn(SECRET_KEY, Path(fp).read_text(encoding="utf-8", errors="ignore"), f"key leaked into {fn}")

    def test_anthropic_auto_format_and_image_block(self):
        with redirect_stdout(io.StringIO()):
            res = llm.summarize_digest(
                self.out_dir,
                base_url=f"http://127.0.0.1:{self.port}/anthropic",
                api_key=SECRET_KEY,
                model="mock-claude",
                api_format="auto",
            )
        self.assertIn("Anthropic 协议测试结论", Path(res["summary"]).read_text(encoding="utf-8"))
        first = self.server.requests[0]
        self.assertEqual(first["path"], "/anthropic/v1/messages")
        lower_headers = {k.lower(): v for k, v in first["headers"].items()}
        self.assertEqual(lower_headers.get("x-api-key"), SECRET_KEY)
        self.assertEqual(lower_headers.get("anthropic-version"), "2023-06-01")
        self.assertIn("max_tokens", first["json"])
        self.assertIn("system", first["json"])
        types = [b["type"] for b in first["json"]["messages"][0]["content"]]
        self.assertIn("image", types)

    def test_resolve_llm_config_missing_key_error_hides_nothing(self):
        with self.assertRaises(RuntimeError) as ctx:
            llm.resolve_llm_config(base_url="https://api.openai.com/v1", api_key=None, model="m", use_chatlog_llm=False)
        self.assertIn("缺少大模型配置", str(ctx.exception))

    def test_context_threshold_comes_from_manifest_for_llm_prompt(self):
        meta_path = os.path.join(self.out_dir, "manifest.json")
        meta = json.loads(Path(meta_path).read_text(encoding="utf-8"))
        meta["contextCharThreshold"] = 1  # "短评" is 2 chars, so context must be omitted
        meta["contextAll"] = False
        Path(meta_path).write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            llm.summarize_digest(
                self.out_dir,
                base_url=f"http://127.0.0.1:{self.port}/v1",
                api_key=SECRET_KEY,
                model="mock-vision",
                api_format="openai",
            )
        first = self.server.requests[0]
        prompt_text = json.dumps(first["json"], ensure_ascii=False)
        self.assertNotIn("周边群友发言", prompt_text)

        self.server.requests.clear()
        meta["contextCharThreshold"] = 30
        Path(meta_path).write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            llm.summarize_digest(
                self.out_dir,
                base_url=f"http://127.0.0.1:{self.port}/v1",
                api_key=SECRET_KEY,
                model="mock-vision",
                api_format="openai",
            )
        prompt_text = json.dumps(self.server.requests[0]["json"], ensure_ascii=False)
        self.assertIn("周边群友发言", prompt_text)

    def test_shared_context_visibility_rule_for_quotes(self):
        from wx_digest import bundle

        row = {
            "type": 1,
            "content": "对",
            "quote": {"sender": "小鲍", "content": "原文"},
            "context": {"before": [{"time": "07:59", "senderName": "小鲍", "content": "背景"}], "after": []},
        }
        self.assertFalse(bundle.should_include_context(row, context_all=False, context_char_threshold=30))
        self.assertTrue(bundle.should_include_context(row, context_all=True, context_char_threshold=30))
        row["quote"] = None
        self.assertTrue(bundle.should_include_context(row, context_all=False, context_char_threshold=30))

    @unittest.skipUnless(HAS_PIL, "Pillow not installed")
    def test_tall_image_splitting(self):
        from PIL import Image

        p = os.path.join(self.tmp.name, "tall.png")
        Image.new("RGB", (1000, 12500), (240, 240, 240)).save(p)
        parts = llm.prepare_image_parts(p, max_height=4000, max_bytes=2_000_000)
        self.assertGreaterEqual(len(parts), 3)
        for raw, mt in parts:
            self.assertEqual(mt, "image/jpeg")
            self.assertTrue(raw.startswith(b"\xff\xd8\xff"))
            self.assertLessEqual(len(raw), 2_000_000)


if __name__ == "__main__":
    unittest.main()


class ImageMimeSafetyTests(unittest.TestCase):
    def test_bmp_without_pillow_never_emits_image_bmp_and_with_pillow_becomes_jpeg(self):
        import sys
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            bmp_path = Path(tmp, "sample.bmp")
            if HAS_PIL:
                from PIL import Image

                Image.new("RGB", (16, 16), "red").save(bmp_path, format="BMP")
                # 有 Pillow 时：BMP 经 Image.open 解码并转成 image/jpeg
                parts = llm.prepare_image_parts(str(bmp_path))
                self.assertEqual(parts[0][1], "image/jpeg")
            else:
                bmp_path.write_bytes(b"BM" + b"\x00" * 100)

            # 模拟无 Pillow 环境：BMP 不能返回 image/bmp，也不能冒充 image/jpeg，必须明确报错提示装 Pillow
            with mock.patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
                with self.assertRaises(RuntimeError) as ctx:
                    llm.prepare_image_parts(str(bmp_path))
                self.assertIn("Pillow", str(ctx.exception))
                self.assertNotIn("image/bmp", str(ctx.exception))

            # 模拟无 Pillow 环境下的 PNG 合法直传
            png_path = Path(tmp, "tiny.png")
            png_path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
            with mock.patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
                parts = llm.prepare_image_parts(str(png_path))
            self.assertEqual(parts[0][1], "image/png")
