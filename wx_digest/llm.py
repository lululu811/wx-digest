"""Optional multimodal LLM summarization for a digest output directory.

Uses stdlib urllib only. Supports OpenAI-compatible /chat/completions and
Anthropic-compatible /v1/messages endpoints. API keys come from CLI flags, env
vars, or (only with explicit --use-chatlog-llm) chatlog-server.json and are never
written to output files or logs.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import bundle
from .console import info
from .options import GlobalOptions

def add_llm_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--use-chatlog-llm", action="store_true", help="显式复用 ~/.chatlog/chatlog-server.json 中的 llm_* 配置（默认不读密钥）")
    p.add_argument("--llm-base-url", default=None, help="OpenAI/Anthropic 兼容 Base URL（也可用环境变量 WX_DIGEST_LLM_BASE_URL）")
    p.add_argument("--llm-api-key", default=None, help="大模型 API Key（建议用环境变量 WX_DIGEST_LLM_API_KEY，避免 shell 历史泄露）")
    p.add_argument("--llm-model", default=None, help="多模态模型名（需支持看图）")
    p.add_argument("--llm-api-format", choices=["auto", "openai", "anthropic"], default="auto", help="接口协议；auto 按 Base URL 自动判断")
    p.add_argument("--batch-messages", type=int, default=10, help="每批送入模型的最大消息条数")
    p.add_argument("--batch-images", type=int, default=8, help="每批送入模型的最大图片数")
    p.add_argument("--max-image-height", type=int, default=6000, help="单张送模型图片的最大像素高度（超过则用 Pillow 切片）")
    p.add_argument("--max-image-mb", type=float, default=3.5, help="单张送模型图片切分后的最大体积（MB）")
    p.add_argument("--timeout", type=int, default=240, help="单次 LLM HTTP 请求超时秒数")
    p.add_argument("--prompt", default="", help="给大模型的额外关注点提示（如“重点提炼半导体与机器人相关观点”）")


def register_cli(subparsers) -> None:
    sm = subparsers.add_parser(
        "summarize",
        help="对已生成的 digest 目录重新运行多模态大模型总结（不重复解密图片）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    sm.add_argument("--dir", required=True, help="之前 digest 输出目录（需含 manifest.json、messages.json 和 images/）")
    add_llm_options(sm)
    sm.set_defaults(func=_run_summarize_cli)


def _run_summarize_cli(global_options: GlobalOptions, args) -> None:
    cmd_summarize(
        global_options,
        out_dir=args.dir,
        use_chatlog_llm=args.use_chatlog_llm,
        base_url=args.llm_base_url,
        api_key=args.llm_api_key,
        model=args.llm_model,
        api_format=args.llm_api_format,
        batch_messages=args.batch_messages,
        batch_images=args.batch_images,
        max_image_height=args.max_image_height,
        max_image_mb=args.max_image_mb,
        timeout=args.timeout,
        prompt=args.prompt,
    )


BATCH_SYSTEM_PROMPT = """你是严谨的中文投研与信息整理助手。用户会给你某群聊中某位发言人在一个时间段内的连续发言（含图片、引用回复、链接卡片、合并转发清单，以及标注为“上下文”的其他群友发言）。
要求：
1. 按发言顺序逐块提取信息，图片要仔细看并提取其中的标题、关键观点、核心数字、标的/公司/机构名称、报告出处和链接。
2. 严格区分【本人原创观点/评论】与【他转发的资料/新闻/研报内容】，不要把转发文章的观点写成他自己的判断。
3. 引用回复要结合被引用的原文理解他在回应谁、回应什么；上下文仅作背景，不要把别人的话算到他头上。
4. 数字、百分比、价格、股票代码、型号、日期务必忠实于图片和文本；看不清或缩略图太模糊的地方明确标注“不清晰/待核实”，绝不编造。
5. 留意相邻条目的主题关联（配文标签常在图片之前或紧挨前后），合并同一主题的文字与图片，同时保留消息锚点编号（如 M003）便于回溯。
6. 直接输出本批的详细 Markdown 笔记（按主题小标题分节，每节给要点列表），不要寒暄，不要复述本提示词。"""

REDUCE_SYSTEM_PROMPT = """你是严谨的中文投研与信息总结助手。现在给你同一段群聊发言分批提取后的全部笔记、运行元数据和自动提取的链接清单。
请综合成一份结构清晰、信息密度高的最终中文汇总报告（Markdown），要求：
1. 标题自拟为「核心摘要」开头（不要一级大标题之外的寒暄），先用 5-8 条要点给出最重要的结论与信号。
2. 设「本人原创观点与讨论」一节，单独提炼这位发言者自己说的话、交易/技术判断、观点变化与关心的问题；与转发资料严格区分。
3. 设「主题深挖 / 转发内容提取」一节，把跨批次重复出现的同一主题合并（如某公司财报、某项政策、某个模型/产品发布），保留关键数据、出处、报告名、标的和链接。
4. 设「重要图片索引」一节，列出最有信息量的图片（引用图片文件名或消息锚点 Mxxx），每张一句话说明价值，并指出哪些只是缩略图、细节需复核。
5. 设「链接与资料清单」一节，汇总可点击链接、公告/文件/研报标题和合并转发内包含的 PDF/文件名称。
6. 设「注意事项与待核实项」一节，如实列出：缩略图受限内容、原帖未证实的消息、同秒集中入库导致的时间戳异常等（仅保留数据中真实存在的问题，不要编造问题）。
7. 所有结论都必须来自提供的笔记；若不同批次对同一主题有冲突或重复，合并时以更完整的版本为准并避免重复堆砌。直接输出 Markdown 正文。"""


def resolve_llm_config(
    base_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    api_format: str = "auto",
    use_chatlog_llm: bool = False,
    chatlog_home: str = "~/.chatlog",
) -> dict:
    cfg = {}
    if use_chatlog_llm:
        cfg_path = os.path.join(os.path.expanduser(chatlog_home), "chatlog-server.json")
        if not os.path.exists(cfg_path):
            raise RuntimeError(f"找不到 chatlog 配置文件: {cfg_path}")
        with open(cfg_path, encoding="utf-8") as f:
            raw = json.load(f)
        cfg = {
            "base_url": raw.get("llm_base_url"),
            "api_key": raw.get("llm_api_key"),
            "model": raw.get("llm_model"),
        }

    base_url = base_url or os.environ.get("WX_DIGEST_LLM_BASE_URL") or os.environ.get("OPENAI_BASE_URL") or cfg.get("base_url")
    api_key = (
        api_key
        or os.environ.get("WX_DIGEST_LLM_API_KEY")
        or os.environ.get("OPENAI_API_KEY")
        or os.environ.get("ANTHROPIC_API_KEY")
        or cfg.get("api_key")
    )
    model = model or os.environ.get("WX_DIGEST_LLM_MODEL") or os.environ.get("OPENAI_MODEL") or cfg.get("model")

    fmt = (api_format or "auto").lower()
    if fmt == "auto":
        low = (base_url or "").lower()
        fmt = "anthropic" if ("/anthropic" in low or "anthropic.com" in low) else "openai"
    if fmt not in ("openai", "anthropic"):
        raise RuntimeError(f"不支持的 llm api format: {api_format}")

    missing = [k for k, v in (("base_url", base_url), ("api_key", api_key), ("model", model)) if not v]
    if missing:
        raise RuntimeError(
            f"缺少大模型配置: {', '.join(missing)}。请通过 --llm-base-url / --llm-api-key / --llm-model "
            f"或环境变量 WX_DIGEST_LLM_* / OPENAI_API_KEY 传入，或显式加 --use-chatlog-llm 复用 chatlog 配置。"
        )
    return {"base_url": base_url, "api_key": api_key, "model": model, "api_format": fmt}


def endpoint_url(base_url: str, api_format: str) -> str:
    u = base_url.rstrip("/")
    if api_format == "openai":
        if u.endswith("/chat/completions"):
            return u
        if not urllib.parse.urlparse(u).path:
            return u + "/v1/chat/completions"
        return u + "/chat/completions"
    if u.endswith("/v1/messages") or u.endswith("/messages"):
        return u
    if u.endswith("/v1"):
        return u + "/messages"
    return u + "/v1/messages"


def call_chat(config: dict, system_prompt: str, blocks: list[tuple], max_tokens: int = 8192, timeout: int = 240, retries: int = 2) -> str:
    """blocks is a list of ('text', str) and ('image', path_or_bytes) tuples."""
    url = endpoint_url(config["base_url"], config["api_format"])
    fmt = config["api_format"]
    content = []
    for kind, val in blocks:
        if kind == "text":
            if not val:
                continue
            content.append({"type": "text", "text": val})
        elif kind == "image_bytes":
            raw_bytes, media_type = val
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            if fmt == "openai":
                content.append({"type": "image_url", "image_url": {"url": f"data:{media_type};base64,{b64}"}})
            else:
                content.append({"type": "image", "source": {"type": "base64", "media_type": media_type, "data": b64}})
        elif kind == "image":
            for raw_bytes, media_type in prepare_image_parts(val):
                b64 = base64.b64encode(raw_bytes).decode("ascii")
                if fmt == "openai":
                    content.append({"type": "image_url", "image_url": {"url": f"data:{media_type};base64,{b64}"}})
                else:
                    content.append({"type": "image", "source": {"type": "base64", "media_type": media_type, "data": b64}})

    if fmt == "openai":
        payload = {
            "model": config["model"],
            "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": content}],
            "temperature": 0.2,
        }
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {config['api_key']}"}
    else:
        payload = {
            "model": config["model"],
            "system": system_prompt,
            "messages": [{"role": "user", "content": content}],
            "max_tokens": max_tokens,
            "temperature": 0.2,
        }
        headers = {
            "Content-Type": "application/json",
            "x-api-key": config["api_key"],
            "anthropic-version": "2023-06-01",
        }

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    last_err = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return _extract_text(data, fmt)
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = e.read().decode("utf-8", errors="replace")[:600]
            except Exception:  # noqa: BLE001
                pass
            last_err = RuntimeError(f"LLM HTTP {e.code} ({url}): {detail}")
            if e.code not in (408, 409, 429) and e.code < 500:
                break
        except (urllib.error.URLError, TimeoutError) as e:
            last_err = RuntimeError(f"LLM 网络请求失败 ({url}): {e}")
        if attempt < retries:
            time.sleep(2 ** attempt)
    raise last_err


def _extract_text(data: dict, api_format: str) -> str:
    if api_format == "openai":
        choices = data.get("choices") or []
        if choices:
            msg = choices[0].get("message") or {}
            c = msg.get("content")
            if isinstance(c, str) and c.strip():
                return c.strip()
            if isinstance(c, list):
                parts = [x.get("text", "") for x in c if isinstance(x, dict) and x.get("type") in ("text", None)]
                txt = "\n".join(p for p in parts if p).strip()
                if txt:
                    return txt
        raise RuntimeError(f"OpenAI 兼容响应中未找到文本内容: {json.dumps(data, ensure_ascii=False)[:500]}")
    content = data.get("content")
    if isinstance(content, list):
        parts = [b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"]
        txt = "\n".join(p for p in parts if p).strip()
        if txt:
            return txt
    raise RuntimeError(f"Anthropic 兼容响应中未找到 text 块: {json.dumps(data, ensure_ascii=False)[:500]}")


_SAFE_FALLBACK_MIME = {
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
}


def _raw_fallback_part(path: str, max_bytes: int, reason: str) -> list[tuple[bytes, str]]:
    ext = os.path.splitext(path)[1].lower()
    mt = _SAFE_FALLBACK_MIME.get(ext)
    if mt is None:
        raise RuntimeError(
            f"图片 {path} 格式为 {ext or '未知'}，视觉接口不接受该原生 MIME；请安装 Pillow 转码为 JPEG（pip install pillow）"
        )
    raw = Path(path).read_bytes()
    if len(raw) > max_bytes:
        raise RuntimeError(f"图片 {path} {reason}，且超过 {max_bytes} 字节无法压缩：请安装 Pillow（pip install pillow）")
    return [(raw, mt)]


def prepare_image_parts(path: str, max_height: int = 6000, max_bytes: int = 3_500_000, max_width: int = 1568) -> list[tuple[bytes, str]]:
    """Return list of (bytes, media_type), slicing very tall screenshots with slight overlap."""
    try:
        from PIL import Image  # type: ignore
    except ImportError:
        return _raw_fallback_part(path, max_bytes, "未安装 Pillow")

    try:
        im = Image.open(path).convert("RGB")
    except Exception:
        return _raw_fallback_part(path, max_bytes, "无法被 Pillow 解码")
    w, h = im.size
    slices = []
    if h > max_height:
        overlap = min(120, int(max_height * 0.04))
        step = max(1, max_height - overlap)
        y = 0
        while y < h:
            bottom = min(h, y + max_height)
            slices.append(im.crop((0, y, w, bottom)))
            if bottom >= h:
                break
            y += step
    else:
        slices = [im]

    out = []
    for s in slices:
        sw, sh = s.size
        if sw > max_width:
            nh = max(1, int(sh * (max_width / sw)))
            s = s.resize((max_width, nh), Image.LANCZOS)
        for q in (85, 72, 58, 45):
            buf = io.BytesIO()
            s.save(buf, format="JPEG", quality=q)
            b = buf.getvalue()
            if len(b) <= max_bytes:
                break
        out.append((b, "image/jpeg"))
    return out


def build_batches(messages: list[dict], out_dir: str, batch_messages: int = 10, batch_images: int = 8) -> list[list[int]]:
    batches = []
    cur = []
    cur_imgs = 0
    for i, m in enumerate(messages):
        has_img = 1 if (m.get("type") == 3 and m.get("imageFile")) else 0
        if cur and (len(cur) >= batch_messages or (cur_imgs + has_img > batch_images and cur_imgs > 0)):
            batches.append(cur)
            cur, cur_imgs = [], 0
        cur.append(i)
        cur_imgs += has_img
    if cur:
        batches.append(cur)
    return batches


def build_batch_blocks(meta: dict, messages: list[dict], indices: list[int], out_dir: str, batch_no: int, total_batches: int, max_height: int, max_bytes: int) -> list[tuple]:
    header = (
        f"会话：{meta['talkerName']}；发言人：{meta['senderLabel']}；总范围：{meta['start']} ~ {meta['end']}。"
        f"当前为第 {batch_no}/{total_batches} 批（消息编号 M{indices[0]+1:03d} 起）。"
        "下面按顺序给出文字与图片（每条图片前一行文字已注明对应编号与画质），请提取本批详细笔记。"
    )
    blocks: list[tuple] = [("text", header)]
    context_threshold = int(meta.get("contextCharThreshold", 30) or 30)
    context_all = bool(meta.get("contextAll", False))
    for i in indices:
        m = messages[i]
        blocks.append((
            "text",
            bundle.render_message_for_llm(
                i,
                m,
                context_char_threshold=context_threshold,
                context_all=context_all,
            ),
        ))
        if m.get("imageFile"):
            p = os.path.join(out_dir, m["imageFile"])
            if os.path.isfile(p):
                for raw_bytes, mt in prepare_image_parts(p, max_height=max_height, max_bytes=max_bytes):
                    blocks.append(("image_bytes", (raw_bytes, mt)))
    blocks.append(("text", f"以上是第 {batch_no}/{total_batches} 批的全部内容，请现在按系统要求输出本批 Markdown 提取笔记。"))
    return blocks


def summarize_digest(
    out_dir: str,
    base_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    api_format: str = "auto",
    use_chatlog_llm: bool = False,
    chatlog_home: str = "~/.chatlog",
    batch_messages: int = 10,
    batch_images: int = 8,
    max_height: int = 6000,
    max_bytes: int = 3_500_000,
    extra_prompt: str = "",
    timeout: int = 240,
) -> dict:
    digest_bundle = bundle.DigestBundle(out_dir)
    meta, messages = digest_bundle.load()
    if not messages:
        raise RuntimeError("messages.json 为空，没有可总结的消息")

    config = resolve_llm_config(base_url, api_key, model, api_format, use_chatlog_llm, chatlog_home)
    batches = build_batches(messages, out_dir, batch_messages=batch_messages, batch_images=batch_images)
    info(f"开始调用多模态大模型 ({config['api_format']} · {config['model']})，共 {len(batches)} 批...")

    notes = []
    for bi, indices in enumerate(batches, 1):
        blocks = build_batch_blocks(meta, messages, indices, out_dir, bi, len(batches), max_height, max_bytes)
        if extra_prompt:
            blocks.insert(1, ("text", f"用户额外关注点：{extra_prompt}"))
        info(f"  批次 {bi}/{len(batches)}：{len(indices)} 条消息...")
        text = call_chat(config, BATCH_SYSTEM_PROMPT, blocks, timeout=timeout)
        notes.append(f"## 第 {bi} 批（M{indices[0]+1:03d}–M{indices[-1]+1:03d}）\n\n{text}")

    stats_brief = json.dumps(meta.get("stats", {}), ensure_ascii=False, indent=2)
    lists_brief = digest_bundle.extracted_lists_text()
    reduce_blocks = [(
        "text",
        f"数据背景：会话 {meta['talkerName']}，发言人 {meta['senderLabel']}，时间范围 {meta['start']} ~ {meta['end']}。\n"
        f"统计信息：\n{stats_brief}\n\n自动提取的链接/文件/合并转发清单：\n{lists_brief}\n\n"
        + (f"用户特别要求：{extra_prompt}\n\n" if extra_prompt else "")
        + "以下是全部批次的详细笔记，请综合成最终汇总报告：\n\n"
        + "\n\n---\n\n".join(notes),
    )]
    info("正在汇总各批笔记生成最终报告...")
    final_md = call_chat(config, REDUCE_SYSTEM_PROMPT, reduce_blocks, max_tokens=16384, timeout=timeout)

    summary_path = os.path.join(out_dir, "summary.md")
    files = digest_bundle.attach_summary(
        meta=meta,
        summary_markdown=final_md,
        batch_notes=notes,
        llm_info={
            "model": config["model"],
            "baseUrl": config["base_url"],
            "apiFormat": config["api_format"],
            "batches": len(batches),
            "generatedAt": time.strftime("%Y-%m-%d %H:%M:%S"),
        },
    )

    res = {"summary": summary_path, "report": files["report"], "batches": len(batches), "model": config["model"]}
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return res


def cmd_summarize(
    global_options: GlobalOptions,
    *,
    out_dir: str,
    use_chatlog_llm: bool = False,
    base_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    api_format: str = "auto",
    batch_messages: int = 10,
    batch_images: int = 8,
    max_image_height: int = 6000,
    max_image_mb: float = 3.5,
    timeout: int = 240,
    prompt: str = "",
) -> dict:
    return summarize_digest(
        out_dir,
        base_url=base_url,
        api_key=api_key,
        model=model,
        api_format=api_format,
        use_chatlog_llm=use_chatlog_llm,
        chatlog_home=global_options.chatlog_home,
        batch_messages=batch_messages,
        batch_images=batch_images,
        max_height=max_image_height,
        max_bytes=int(max_image_mb * 1024 * 1024),
        extra_prompt=prompt or "",
        timeout=timeout,
    )
