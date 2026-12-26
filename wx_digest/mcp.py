"""Native MCP stdio server for wx-digest (stdlib-only JSON-RPC 2.0).

Exposes six local tools backed by the local extraction modules. Unlike generic
`.dat` decoders, images returned by `wx_digest_view_image` have already passed
through our wxgf -> JPG/PNG conversion, so vision models receive real image
blocks even for WeChat 4.x `wxgf` containers.

Offline boundary: MCP tools never invoke LLM summarization, never upload chat
content to remote APIs, and never scan process memory (first-time `wxgf` helper
build via local `go build` may run if `bin/wxdat` is absent). MCP stdio stdout
carries JSON-RPC frames only; internal `print()` calls are redirected.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from . import __version__, commands, db_source, digest, image_keys, image_store, llm, messages
from .options import GlobalOptions

DEFAULT_MAX_BYTES = 256 * 1024
MAX_IMAGE_BYTES_DEFAULT = 3_500_000
MAX_CONTENT_LENGTH_FRAME = 64 * 1024 * 1024

_PROTOCOL_FALLBACK = "2024-11-05"


class McpToolError(RuntimeError):
    pass


def _tool_def(
    name: str,
    description: str,
    properties: dict,
    required: list[str] | None = None,
    *,
    read_only: bool = True,
) -> dict:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required or [],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": bool(read_only),
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    }


_STR_TALKER = {"type": "string", "description": "群名/联系人昵称/备注/wxid/@chatroom ID"}
_STR_START = {"type": "string", "description": "开始时间：YYYY-MM-DD、'YYYY-MM-DD HH:MM'、today/yesterday/前天/上周、24h/7d、3天前"}
_STR_END = {"type": "string", "description": "结束时间（仅给日期/星期/月时包含到当天/期末 23:59:59）"}


def tool_definitions() -> list[dict]:
    return [
        _tool_def(
            "wx_digest_search",
            "按关键词搜索微信联系人与群聊，返回 username/wxid、昵称、备注、展示名。",
            {
                "keyword": {"type": "string", "description": "搜索关键词"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 30},
            },
            ["keyword"],
        ),
        _tool_def(
            "wx_digest_rooms",
            "列出群聊 ID 与群名（含未命名群的会话标题回退），可按关键词过滤。",
            {
                "keyword": {"type": "string", "description": "可选过滤关键词"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 300},
            },
        ),
        _tool_def(
            "wx_digest_history",
            "查询指定群/联系人的聊天消息（文字、引用、链接、合并转发清单）。返回 has_more/next_offset 游标翻页；默认 256 KiB 预算内截断且保证游标前进。",
            {
                "talker": _STR_TALKER,
                "sender": {"type": "string", "description": "可选发言人过滤：备注/昵称/群名片/wxid"},
                "start": _STR_START,
                "end": _STR_END,
                "keyword": {"type": "string", "description": "正文关键词过滤"},
                "latest": {"type": "boolean", "default": False, "description": "true 时从最新一条倒序分页（offset 仍表示从最新起的偏移）"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 50},
                "offset": {"type": "integer", "minimum": 0, "default": 0, "description": "分页偏移游标（传上一次响应的 next_offset）"},
                "first": {"type": "boolean", "default": False, "description": "talker 名称模糊匹配多个候选时取第一个"},
            },
            ["talker"],
        ),
        _tool_def(
            "wx_digest_view_image",
            "提取单条图片消息并直接返回 MCP 原生图片块（自动把微信 wxgf 转成 JPG，必要时压缩/切分超长图），供视觉模型直接看图。",
            {
                "talker": _STR_TALKER,
                "local_id": {"type": "integer", "description": "消息 localId（与 server_id 二选一）"},
                "server_id": {"type": "integer", "description": "消息 serverId（与 local_id 二选一）"},
                "start": _STR_START,
                "end": _STR_END,
                "allow_thumbs": {"type": "boolean", "default": True, "description": "原图未下载时是否允许回退缩略图"},
                "max_image_bytes": {"type": "integer", "default": MAX_IMAGE_BYTES_DEFAULT},
                "max_height": {"type": "integer", "default": 6000},
            },
            ["talker"],
        ),
        _tool_def(
            "wx_digest_export_images",
            "批量导出某群/某人在时间段内的图片到本地输出目录（会写入图片文件）并返回每张图的路径、画质与状态。",
            {
                "talker": _STR_TALKER,
                "sender": {"type": "string", "description": "可选发言人过滤"},
                "start": _STR_START,
                "end": _STR_END,
                "out_dir": {"type": "string", "description": "可选输出目录（默认在 ~/.cache/wx-digest/mcp_exports/ 下新建唯一目录，0700）"},
                "allow_thumbs": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100},
            },
            ["talker"],
            read_only=False,
        ),
        _tool_def(
            "wx_digest_digest",
            "在本地输出目录生成按人/按群完整图文底稿（会写入 timeline.md/report.md/images/ 等文件，不调用 LLM），返回产物路径与统计。",
            {
                "talker": _STR_TALKER,
                "sender": {"type": "string", "description": "可选发言人过滤（不传则导出全员）"},
                "start": _STR_START,
                "end": _STR_END,
                "keyword": {"type": "string", "description": "正文关键词过滤"},
                "out_dir": {"type": "string", "description": "可选输出目录（默认在 ~/.cache/wx-digest/mcp_exports/ 下新建唯一目录，0700）"},
                "allow_thumbs": {"type": "boolean", "default": True},
                "context_count": {"type": "integer", "minimum": 0, "maximum": 50, "default": 4},
                "first": {"type": "boolean", "default": False, "description": "名称模糊匹配多候选时取第一个"},
            },
            ["talker"],
            read_only=False,
        ),
    ]


def _mcp_default_out_dir(prefix: str) -> str:
    base = Path(os.path.expanduser("~/.cache/wx-digest/mcp_exports"))
    base.mkdir(parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    out = tempfile.mkdtemp(prefix=f"{prefix}_", dir=str(base))
    os.chmod(out, 0o700)
    return out


def _int_arg(args: dict, key: str, default: int, lo: int | None = None, hi: int | None = None) -> int:
    v = args.get(key, default)
    if v is None:
        v = default
    if isinstance(v, bool):
        raise McpToolError(f"参数 {key} 必须是整数，收到 {v!r}")
    try:
        n = int(v)
    except (TypeError, ValueError) as e:
        raise McpToolError(f"参数 {key} 必须是整数，收到 {v!r}") from e
    if lo is not None and n < lo:
        raise McpToolError(f"参数 {key} 不能小于 {lo}（当前 {n}）")
    if hi is not None and n > hi:
        raise McpToolError(f"参数 {key} 不能大于 {hi}（当前 {n}）")
    return n


def _resolve_db_dir(g: GlobalOptions) -> str:
    return commands._db_dir(g)


def _parse_range(args: dict) -> tuple[int | None, int | None]:
    start_ts = messages.parse_time(args.get("start")) if args.get("start") else None
    end_ts = messages.parse_time(args.get("end"), is_end=True) if args.get("end") else None
    if start_ts is not None and end_ts is not None and start_ts > end_ts:
        raise McpToolError(f"时间范围无效: start={args.get('start')} > end={args.get('end')}")
    return start_ts, end_ts


def _trim_strings_in_obj(val, max_chars: int, max_list_items: int | None = None):
    if isinstance(val, str):
        if max_chars <= 0:
            return ""
        return val if len(val) <= max_chars else (val[:max_chars] + "…[超长截断]")
    if isinstance(val, list):
        items = val if max_list_items is None else val[:max(0, max_list_items)]
        return [_trim_strings_in_obj(x, max_chars, max_list_items) for x in items]
    if isinstance(val, dict):
        return {k: _trim_strings_in_obj(v, max_chars, max_list_items) for k, v in val.items()}
    return val


class McpServer:
    def __init__(self, global_options: GlobalOptions, *, max_bytes: int = DEFAULT_MAX_BYTES, strip_wxid: bool = False):
        self.g = global_options
        self.max_bytes = max(4096, int(max_bytes))
        self.strip_wxid = bool(strip_wxid)
        self._wxid_aliases: dict[str, str] = {}
        self.tools = {t["name"]: t for t in tool_definitions()}

    # ---- JSON-RPC 帧读写 ----

    @staticmethod
    def _read_message(stream) -> dict | None:
        while True:
            line = stream.readline()
            if not line:
                return None
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.lower().startswith(b"content-length:"):
                try:
                    length = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    return {"_parse_error": "bad Content-Length"}
                if length < 0 or length > MAX_CONTENT_LENGTH_FRAME:
                    return {"_parse_error": "Content-Length out of bounds"}
                # 读完剩余 header（如 Content-Type）直到空行
                while True:
                    hdr = stream.readline()
                    if not hdr or hdr in (b"\n", b"\r\n"):
                        break
                chunks = bytearray()
                while len(chunks) < length:
                    chunk = stream.read(length - len(chunks))
                    if not chunk:
                        return None  # 截断帧 EOF，安静结束
                    chunks.extend(chunk)
                try:
                    return json.loads(chunks.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    return {"_parse_error": "invalid json body"}
            try:
                return json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return {"_parse_error": "invalid json line"}

    @staticmethod
    def _write_message(out_stream, msg: dict) -> None:
        data = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        out_stream.write(data)
        out_stream.flush()

    def serve(self, in_stream=None, out_stream=None) -> None:
        inp = in_stream if in_stream is not None else sys.stdin.buffer
        out = out_stream if out_stream is not None else sys.stdout.buffer
        while True:
            msg = self._read_message(inp)
            if msg is None:
                return
            if not isinstance(msg, dict):
                self._write_message(
                    out, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
                )
                continue
            if "_parse_error" in msg:
                self._write_message(out, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue
            try:
                response = self.handle_rpc(msg)
            except Exception:  # noqa: BLE001 — 单条异常绝不终止 stdio 服务循环
                if "id" in msg and msg.get("id") is not None:
                    response = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32603, "message": "Internal error"}}
                else:
                    response = None
            if response is not None:
                self._write_message(out, response)

    def handle_rpc(self, req: dict) -> dict | None:
        method = req.get("method")
        req_id = req.get("id")
        is_notification = "id" not in req or req_id is None

        def invalid_params(message: str) -> dict | None:
            if is_notification:
                return None
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": message}}

        raw_params = req.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return invalid_params("Invalid params: params must be an object")
        params = raw_params or {}

        if method == "initialize":
            pv = params.get("protocolVersion")
            if not isinstance(pv, str) or not pv:
                pv = _PROTOCOL_FALLBACK
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": pv,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "wx-digest", "version": __version__},
                },
            }
        if isinstance(method, str) and method.startswith("notifications/"):
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(self.tools.values())}}
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                return invalid_params("Invalid params: tools/call name must be a non-empty string")
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                if is_notification:
                    return None
                result = self._error_result("arguments 必须是 JSON 对象", "INVALID_PARAMS")
                return {"jsonrpc": "2.0", "id": req_id, "result": result}
            if name not in self.tools:
                result = self._error_result(f"未知工具: {name}", "UNKNOWN_TOOL")
            else:
                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        result = self.call_tool(name, args)
                except Exception as e:  # noqa: BLE001
                    result = self._error_result(str(e), type(e).__name__)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if is_notification:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _scrub_value(self, val):
        if isinstance(val, str):
            def repl(m):
                token = m.group(0)
                alias = self._wxid_aliases.get(token)
                if alias is None:
                    alias = "user_" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:10]
                    self._wxid_aliases[token] = alias
                return alias

            return re.sub(r"wxid_[A-Za-z0-9_\-]+", repl, val)
        if isinstance(val, list):
            return [self._scrub_value(x) for x in val]
        if isinstance(val, dict):
            return {k: self._scrub_value(v) for k, v in val.items()}
        return val

    def _ok_result(self, structured: dict, extra_blocks: list[dict] | None = None) -> dict:
        if self.strip_wxid:
            structured = self._scrub_value(structured)
        text = json.dumps(structured, ensure_ascii=False, separators=(",", ":"))
        content = [{"type": "text", "text": text}]
        if extra_blocks:
            content = extra_blocks + content
        return {"content": content, "structuredContent": structured, "isError": False}

    def _error_result(self, message: str, code: str) -> dict:
        payload = {"error": str(message), "error_code": str(code)}
        if self.strip_wxid:
            payload = self._scrub_value(payload)
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))}],
            "isError": True,
        }

    def _result_wire_size(self, structured: dict, extra_blocks: list[dict] | None = None) -> int:
        r = self._ok_result(structured, extra_blocks=extra_blocks)
        return len(json.dumps(r, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    def _bounded_list(self, payload: dict, list_key: str, cursor_fn=None) -> dict:
        """按最终 MCP result 的真实线上字节数截断列表；保证游标严格前进不死循环。"""
        items = payload.get(list_key)
        if not isinstance(items, list):
            return payload

        def make(n: int) -> dict:
            cand = {**payload, list_key: items[:n], "returned": n}
            if n < len(items):
                cand["truncated"] = True
            if cursor_fn is not None:
                cursor_fn(cand, n)
            return cand

        if self._result_wire_size(payload) <= self.max_bytes:
            return make(len(items))

        lo, hi = 1, len(items)
        best = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            if self._result_wire_size(make(mid)) <= self.max_bytes:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        if best >= 1:
            return make(best)

        # 连 1 条消息都超过预算：逐级收缩该条的字符串长度与嵌套列表长度，确保预算内且 next_offset = offset + 1
        for max_chars, max_list in ((256, 50), (96, 20), (32, 5), (0, 0)):
            trimmed_item = _trim_strings_in_obj(items[0], max_chars, max_list)
            trial = {**payload, list_key: [trimmed_item], "returned": 1, "truncated": True, "itemTruncated": True}
            if cursor_fn is not None:
                cursor_fn(trial, 1)
            if self._result_wire_size(trial) <= self.max_bytes:
                return trial

        # 极端嵌套键名骨架仍超预算：只保留最小标识字段
        src0 = items[0] if isinstance(items[0], dict) else {}
        minimal = {k: src0[k] for k in ("localId", "serverId", "time") if k in src0}
        trial = {**payload, list_key: [minimal], "returned": 1, "truncated": True, "itemTruncated": True}
        if cursor_fn is not None:
            cursor_fn(trial, 1)
        return trial

    # ---- 工具实现 ----

    def call_tool(self, name: str, args: dict) -> dict:
        handler = {
            "wx_digest_search": self._tool_search,
            "wx_digest_rooms": self._tool_rooms,
            "wx_digest_history": self._tool_history,
            "wx_digest_view_image": self._tool_view_image,
            "wx_digest_export_images": self._tool_export_images,
            "wx_digest_digest": self._tool_digest,
        }[name]
        try:
            return handler(args)
        except messages.TargetResolutionError as e:
            return self._error_result(str(e), "TARGET_RESOLUTION_ERROR")
        except McpToolError as e:
            return self._error_result(str(e), "INVALID_PARAMS")
        except Exception as e:  # noqa: BLE001
            return self._error_result(str(e), type(e).__name__)

    def _tool_search(self, args: dict) -> dict:
        kw = (args.get("keyword") or "").strip()
        if not kw:
            raise McpToolError("keyword 不能为空")
        limit = _int_arg(args, "limit", 30, 1, 200)
        db_dir = _resolve_db_dir(self.g)
        contacts = messages.load_contact_map(db_dir)
        rooms = messages.list_chatrooms(db_dir)
        ql = kw.lower()
        c_hits = [
            {"username": m["username"], "nick": m["nick"], "remark": m["remark"], "display": m["display"]}
            for m in contacts.values()
            if not m["username"].endswith("@chatroom")
            and (ql in m["username"].lower() or ql in m["nick"].lower() or ql in m["remark"].lower())
        ][:limit]
        r_hits = [
            {"username": m["username"], "nick": m["nick"], "display": m["display"]}
            for m in rooms.values()
            if ql in m["username"].lower() or ql in m["display"].lower() or ql in m["nick"].lower()
        ][:limit]
        return self._ok_result({
            "keyword": kw,
            "contactCount": len(c_hits),
            "roomCount": len(r_hits),
            "contacts": c_hits,
            "rooms": r_hits,
            "meta": db_source.read_mirror_info(db_dir),
        })

    def _tool_rooms(self, args: dict) -> dict:
        limit = _int_arg(args, "limit", 300, 1, 2000)
        kw = (args.get("keyword") or "").lower()
        db_dir = _resolve_db_dir(self.g)
        rooms = [
            {"username": m["username"], "display": m["display"]}
            for m in messages.list_chatrooms(db_dir).values()
            if not kw or kw in m["username"].lower() or kw in m["display"].lower() or kw in m["nick"].lower()
        ]
        rooms.sort(key=lambda m: m["display"])
        rooms = rooms[:limit]
        return self._ok_result({
            "count": len(rooms),
            "rooms": rooms,
            "meta": db_source.read_mirror_info(db_dir),
        })

    def _tool_history(self, args: dict) -> dict:
        talker_q = (args.get("talker") or "").strip()
        if not talker_q:
            raise McpToolError("talker 不能为空")
        limit = _int_arg(args, "limit", 50, 1, 1000)
        offset = _int_arg(args, "offset", 0, 0)
        latest = bool(args.get("latest", False))
        db_dir = _resolve_db_dir(self.g)
        talker, talker_name = messages.resolve_talker(db_dir, talker_q, bool(args.get("first", False)))
        contacts = messages.load_contact_map(db_dir)
        group_nicks = messages.load_group_nicknames(db_dir, talker)
        sender_wxid = None
        if args.get("sender"):
            sender_wxid, _ = messages.resolve_sender_in_chat(
                db_dir,
                talker,
                args["sender"],
                contacts=contacts,
                group_nicks=group_nicks,
            )
        start_ts, end_ts = _parse_range(args)
        # 多取 1 条判断 has_more；SQL 下推 LIMIT (offset + limit + 1) 避免全量扫描历史
        fetched = messages.query_messages(
            db_dir,
            talker,
            sender=sender_wxid,
            start_ts=start_ts,
            end_ts=end_ts,
            keyword=args.get("keyword"),
            limit=limit + 1,
            offset=offset,
            desc=latest,
        )
        has_more = len(fetched) > limit
        page = fetched[:limit]
        out_msgs = []
        for r in page:
            item = {
                "localId": r["localId"],
                "serverId": r["serverId"],
                "time": r["time"],
                "date": r["date"],
                "sender": r["sender"],
                "senderName": messages.group_display_name(contacts, group_nicks, r["sender"]),
                "type": r["type"],
                "subType": r["subType"],
                "content": r["content"],
            }
            for k in ("quote", "reply", "url", "file_size", "items"):
                if k in r:
                    item[k] = r[k]
            if group_nicks.get(r["sender"]):
                item["groupNickname"] = group_nicks[r["sender"]]
            out_msgs.append(item)

        def apply_cursor(d: dict, n: int) -> None:
            more = has_more or (n < len(out_msgs))
            d["has_more"] = more
            d["next_offset"] = (offset + n) if more else None

        payload = {
            "talker": talker,
            "talkerName": talker_name,
            "offset": offset,
            "returned": len(out_msgs),
            "has_more": has_more,
            "truncated": False,
            "next_offset": (offset + len(out_msgs)) if has_more else None,
            "messages": out_msgs,
            "meta": db_source.read_mirror_info(db_dir),
        }
        bounded = self._bounded_list(payload, "messages", apply_cursor)
        return self._ok_result(bounded)

    def _resolve_data_dir_or_raise(self) -> str:
        d = self.g.data_dir if (self.g.data_dir and os.path.isdir(self.g.data_dir)) else commands._data_dir(self.g)
        if not d or not os.path.isdir(d):
            raise McpToolError(f"微信原始数据目录不存在: {d}（图片解密需要 --data-dir）")
        return d

    def _load_target_image_row(self, args: dict) -> tuple[dict, list[dict]]:
        talker_q = (args.get("talker") or "").strip()
        local_id = _int_arg(args, "local_id", 0, 1) if args.get("local_id") is not None else None
        server_id = _int_arg(args, "server_id", 0, 1) if args.get("server_id") is not None else None
        if local_id is None and server_id is None:
            raise McpToolError("请提供 local_id 或 server_id 之一")
        db_dir = _resolve_db_dir(self.g)
        data_dir = self._resolve_data_dir_or_raise()
        talker, _talker_name = messages.resolve_talker(db_dir, talker_q, False)
        start_ts, end_ts = _parse_range(args)
        rows = messages.query_messages(
            db_dir,
            talker,
            start_ts=start_ts,
            end_ts=end_ts,
            type_filter=3,
            local_id=local_id,
            server_id=(server_id if local_id is None else None),
            limit=2,
        )
        found = rows[0] if rows else None
        if not found:
            raise McpToolError(f"未在 {talker} 找到匹配的图片消息（local_id={local_id}, server_id={server_id}）")
        key = image_keys.resolve_image_keys(
            data_dir,
            aes_key=self.g.aes_key,
            xor_key=self.g.xor_key,
            wxid=self.g.wxid,
            force_recompute=False,
            scan_memory=False,
            verification_db_dir=db_dir,
        )
        with tempfile.TemporaryDirectory(prefix="wx_digest_mcp_img_") as tmp:
            items = image_store.export_for_cli(
                db_dir,
                data_dir,
                tmp,
                [found],
                key.aes,
                key.xor,
                allow_thumbs=bool(args.get("allow_thumbs", True)),
                keep_wxgf=False,
                flatten=False,
            )
            it = items[0]
            if not it.file or not os.path.isfile(it.file):
                raise McpToolError(
                    f"图片未能导出（status={it.status}, quality={it.quality}）。可能本地尚未下载原图或缩略图缓存已清理；source_dat={it.source_dat}"
                )
            max_h = _int_arg(args, "max_height", 6000, 256, 20000)
            max_b = _int_arg(args, "max_image_bytes", MAX_IMAGE_BYTES_DEFAULT, 100_000, 20_000_000)
            parts = llm.prepare_image_parts(it.file, max_height=max_h, max_bytes=max_b)

        blocks = [{"type": "image", "data": base64.b64encode(b).decode("ascii"), "mimeType": mt} for b, mt in parts]
        meta = {
            "time": it.time,
            "serverId": it.server_id,
            "localId": it.local_id,
            "sender": it.sender,
            "quality": it.quality,
            "imageCount": len(blocks),
            "note": "超长图已切分为多片（带重叠）" if len(blocks) > 1 else "",
        }
        return meta, blocks

    def _tool_view_image(self, args: dict) -> dict:
        meta, blocks = self._load_target_image_row(args)
        return self._ok_result(meta, extra_blocks=blocks)

    def _tool_export_images(self, args: dict) -> dict:
        talker_q = (args.get("talker") or "").strip()
        if not talker_q:
            raise McpToolError("talker 不能为空")
        limit = _int_arg(args, "limit", 100, 1, 500)
        db_dir = _resolve_db_dir(self.g)
        data_dir = self._resolve_data_dir_or_raise()
        talker, talker_name = messages.resolve_talker(db_dir, talker_q, False)
        start_ts, end_ts = _parse_range(args)
        contacts = messages.load_contact_map(db_dir)
        group_nicks = messages.load_group_nicknames(db_dir, talker)
        sender_wxid = None
        if args.get("sender"):
            sender_wxid, _ = messages.resolve_sender_in_chat(
                db_dir, talker, args["sender"], contacts=contacts, group_nicks=group_nicks
            )
        rows = messages.query_messages(
            db_dir, talker, sender=sender_wxid, start_ts=start_ts, end_ts=end_ts, type_filter=3, limit=limit
        )
        key = image_keys.resolve_image_keys(
            data_dir,
            aes_key=self.g.aes_key,
            xor_key=self.g.xor_key,
            wxid=self.g.wxid,
            force_recompute=False,
            scan_memory=False,
            verification_db_dir=db_dir,
        )
        out_dir = args.get("out_dir") or _mcp_default_out_dir("images")
        os.makedirs(out_dir, mode=0o700, exist_ok=True)
        items = image_store.export_for_cli(
            db_dir,
            data_dir,
            out_dir,
            rows,
            key.aes,
            key.xor,
            allow_thumbs=bool(args.get("allow_thumbs", True)),
            keep_wxgf=False,
            flatten=True,
        )
        files = [
            {
                "time": it.time,
                "serverId": it.server_id,
                "localId": it.local_id,
                "sender": it.sender,
                "quality": it.quality,
                "status": it.status,
                "file": it.file,
            }
            for it in items
        ]
        ok_count = sum(1 for f in files if f["status"] == "ok")
        payload = {
            "talker": talker,
            "talkerName": talker_name,
            "outDir": os.path.abspath(out_dir),
            "totalImageMessages": len(rows),
            "exportedImages": ok_count,
            "truncated": False,
            "images": files,
            "meta": db_source.read_mirror_info(db_dir),
        }
        return self._ok_result(self._bounded_list(payload, "images"))

    def _tool_digest(self, args: dict) -> dict:
        talker_q = (args.get("talker") or "").strip()
        if not talker_q:
            raise McpToolError("talker 不能为空")
        out_dir = args.get("out_dir") or _mcp_default_out_dir("digest")
        opts = digest.DigestOptions(
            talker=talker_q,
            out=out_dir,
            sender=args.get("sender"),
            start=args.get("start") or "yesterday",
            end=args.get("end") or "today",
            keyword=args.get("keyword"),
            context_count=_int_arg(args, "context_count", 4, 0, 50),
            allow_thumbs=bool(args.get("allow_thumbs", True)),
            first=bool(args.get("first", False)),
            summarize=False,  # 安全边界：MCP 工具永不自动调用远程 LLM
        )
        summary = digest.cmd_digest(self.g, opts)
        return self._ok_result(summary)


def register_cli(subparsers) -> None:
    p = subparsers.add_parser(
        "mcp",
        help="启动 MCP stdio Server（原生本地工具 + wxgf 转 JPG 原生图片块，离线不调用 LLM）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="单次响应 result 负载字节预算上限（超限保留 meta/next_offset 截断且游标严格前进）")
    p.add_argument("--strip-wxid", action="store_true", help="脱敏模式：正常与错误响应文本中的 wxid_* 都替换为会话内稳定化名")
    p.add_argument("--print-config", action="store_true", help="打印可直接粘贴到 Claude Desktop / Claude Code 的 MCP 配置 JSON 后退出")
    p.set_defaults(func=_run_mcp_cli)


def _run_mcp_cli(g: GlobalOptions, args) -> None:
    if args.print_config:
        print(mcp_client_config_json(g, max_bytes=args.max_bytes, strip_wxid=args.strip_wxid))
        return
    server = McpServer(g, max_bytes=args.max_bytes, strip_wxid=args.strip_wxid)
    server.serve()


def mcp_client_config_json(
    g: GlobalOptions | None = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    strip_wxid: bool = False,
) -> str:
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    args = ["-m", "wx_digest"]
    if g is not None:
        for flag, val in (
            ("--chatlog-home", g.chatlog_home),
            ("--data-dir", g.data_dir),
            ("--db-dir", g.db_dir),
            ("--db-keys-file", g.db_keys_file),
            ("--db-cache-dir", g.db_cache_dir),
        ):
            if val:
                args.extend([flag, val])
    args.append("mcp")
    if max_bytes and max_bytes != DEFAULT_MAX_BYTES:
        args.extend(["--max-bytes", str(max_bytes)])
    if strip_wxid:
        args.append("--strip-wxid")
    entry: dict = {"command": sys.executable, "args": args}
    if os.path.isdir(os.path.join(pkg_parent, "wx_digest")):
        entry["cwd"] = pkg_parent
    return json.dumps({"mcpServers": {"wx-digest": entry}}, ensure_ascii=False, indent=2)
