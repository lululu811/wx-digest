"""Digest artifact bundle: output contract, message/timeline rendering, report assembly.

Owns the files in a digest output directory, the structured timeline sections,
quality labels, the single context-visibility rule, and report splicing so
`digest.py` and `llm.py` consume one document model instead of re-deriving
policy or searching rendered Markdown strings.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

QUALITY_LABELS = {
    "original": "原图",
    "hd": "高清图",
    "thumbnail": "缩略图",
    "missing": "未找到本地文件",
}

TIMELINE_HEADING = "## 数据概览与注意事项"


def quality_label(quality: str | None) -> str:
    q = quality or "missing"
    return QUALITY_LABELS.get(q, q)


def _plain_len(row: dict) -> int:
    if row.get("type") == 3:
        return 0
    return len((row.get("content") or "").strip())


def should_include_context(row: dict, *, context_all: bool, context_char_threshold: int) -> bool:
    ctx = row.get("context") or {}
    before, after = ctx.get("before", []), ctx.get("after", [])
    if not (before or after):
        return False
    if context_all:
        return True
    return row.get("quote") is None and _plain_len(row) <= context_char_threshold


def public_row(row: dict, contacts: dict, group_nicks: dict | None = None) -> dict:
    out = {k: v for k, v in row.items() if not k.startswith("_") and k != "ts"}
    c = contacts.get(row["sender"], {})
    gnick = (group_nicks or {}).get(row["sender"], "")
    out["senderName"] = row.get("senderName") or c.get("remark") or gnick or c.get("nick") or row["sender"]
    if gnick:
        out["groupNickname"] = gnick
    if out.get("type") == 3:
        out.setdefault("imageFile", None)
        out.setdefault("imageQuality", "missing")
    return out


def render_message_body(pub: dict) -> str:
    lines = []
    if pub.get("quote"):
        q = pub["quote"]
        lines.append(pub.get("reply") or pub.get("content", ""))
        qtxt = (q.get("content") or "").strip().replace("\n", "\n> ")
        lines.append(f"> 引用 {q.get('sender') or '群友'}：{qtxt}")
    elif pub.get("type") == 3:
        q = pub.get("imageQuality", "missing")
        qlabel = quality_label(q)
        lines.append(f"**图片（{qlabel}）**")
        if pub.get("imageFile"):
            lines.append(f"![{pub['time']}]({pub['imageFile']})")
        if q == "thumbnail":
            lines.append("> ⚠️ 本机仅下载了缩略图，未下载原图，图中细小文字可能不清晰。")
        elif q == "missing":
            lines.append("> ⚠️ 本地磁盘未找到对应图片缓存文件（可能已过期或从未下载）。")
        elif not pub.get("imageFile"):
            lines.append("> ⚠️ 图片文件未能导出或转换为可展示格式（已保留原始来源路径供排查）。")
    else:
        lines.append(pub.get("content", ""))
        if pub.get("url"):
            lines.append(f"- 链接：<{pub['url']}>")
        if pub.get("file_size"):
            mb = pub["file_size"] / (1024 * 1024)
            lines.append(f"- 文件大小：{mb:.2f} MB" if mb >= 1 else f"- 文件大小：{pub['file_size']} B")
        for it in pub.get("items") or []:
            lines.append(f"- {it}")
    return "\n".join(lines).strip()


def render_timeline_md(meta: dict, public_rows: list[dict], context_all: bool, context_char_threshold: int) -> str:
    stats = meta["stats"]
    lines = [
        f"# {meta['talkerName']} · {meta['senderLabel']} 图文时间线",
        "",
        TIMELINE_HEADING,
        "",
        f"- 会话：`{meta['talkerName']}`（`{meta['talker']}`）",
        f"- 筛选发言人：**{meta['senderLabel']}**" + (f"（`{meta['sender']}`）" if meta.get("sender") else "（未按人筛选，含群内全员）"),
        f"- 时间范围：`{meta['start']}` ~ `{meta['end']}`",
        f"- 生成时间：{meta['generatedAt']}",
        f"- 消息总数：**{stats['totalMessages']}** 条；按日期分布：" + "，".join(f"{d}: {c}" for d, c in stats["byDate"].items()),
        f"- 图片消息：**{stats['totalImages']}** 张；原图 {stats['imagesOriginal']}、高清 {stats['imagesHd']}、缩略图 {stats['imagesThumbnail']}、未找到/未导出 {stats['imagesMissing']}",
        f"- 带引用消息 {stats['quoteCount']} 条，带合并转发 {stats['mergedForwardCount']} 条，链接卡片 {stats['linkCardCount']} 条",
    ]
    if meta.get("unknownShards"):
        lines.append(
            "- ⚠️ **部分分片未纳入本次提取**：以下数据库因缺少可用密钥未解密同步，本报告统计不代表完整记录："
            + "、".join(f"`{r}`" for r in meta["unknownShards"])
        )
    if stats.get("timestampClusters"):
        lines.append("- **同秒密集入库提示**：以下时间点出现大量消息挤在同一秒（多为批量转发或多端同步的时间戳，而非逐条写作时间，图内原始日期/编号更值得参考）：")
        for c in stats["timestampClusters"]:
            lines.append(f"  - `{c['time']}`：{c['count']} 条，示例：{(' / '.join(c['samples'][:3]))[:120]}")

    lines += [
        "",
        "> 说明：`消息卡片`/`引用回复`/`周边上下文` 中的引用内容与其他群友发言仅用于理解指代背景；本人的观点请只看非引用正文。缩略图分辨率有限，引用其中数字前请留意标注。",
        "",
        "---",
        "",
        "## 完整图文时间线",
        "",
    ]

    cur_day = None
    for idx, pub in enumerate(public_rows, 1):
        if pub["date"] != cur_day:
            cur_day = pub["date"]
            lines += [f"## {cur_day}", ""]
        tag = "图片" if pub["type"] == 3 else ("引用回复" if pub.get("quote") else ("卡片/转发" if pub["type"] == 49 else f"类型{pub['type']}"))
        if pub["type"] == 1:
            tag = "文字"
        lines += [f"### [M{idx:03d}] {pub['time'][11:]} · {tag}", "", render_message_body(pub), ""]
        if should_include_context(pub, context_all=context_all, context_char_threshold=context_char_threshold):
            ctx = pub.get("context") or {}
            before, after = ctx.get("before", []), ctx.get("after", [])
            lines.append("<details><summary>周边群聊上下文（非本人发言，供理解上下文）</summary>")
            lines.append("")
            for b in before:
                lines.append(f"- `{b['time']}` **{b['senderName']}**：{b['content'][:300]}")
            lines.append(f"- **`{pub['time'][11:]}` 本人**：{render_message_body(pub).splitlines()[0][:120] if pub['type'] != 3 else '[图片]'}")
            for a in after:
                lines.append(f"- `{a['time']}` **{a['senderName']}**：{a['content'][:300]}")
            lines += ["", "</details>", ""]
        lines += ["---", ""]

    return "\n".join(lines)


def render_message_for_llm(
    idx: int,
    m: dict,
    *,
    context_char_threshold: int = 30,
    context_all: bool = False,
) -> str:
    lines = [
        f"[M{idx:03d}] {m['time']} · 类型{('图片' if m['type'] == 3 else ('引用回复' if m.get('quote') else m['type']))}"
    ]
    if m.get("quote"):
        lines.append("本人回复：" + (m.get("reply") or m.get("content") or ""))
        q = m["quote"]
        lines.append(f"被引用消息（{q.get('sender') or '群友'}）：{q.get('content') or ''}")
    elif m["type"] == 3:
        q = m.get("imageQuality", "missing")
        lines.append(f"（图片如下，画质：{quality_label(q)}，文件：{m.get('imageFile') or '无'}）")
    else:
        lines.append(m.get("content") or "")
        if m.get("url"):
            lines.append(f"链接 URL：{m['url']}")
        for it in m.get("items") or []:
            lines.append(f"  - {it}")
    if should_include_context(m, context_all=context_all, context_char_threshold=context_char_threshold):
        ctx = m.get("context") or {}
        lines.append("周边群友发言（仅背景，非本人所说）：")
        for c in (ctx.get("before", []) + ctx.get("after", []))[:8]:
            lines.append(f"  · {c['time']} {c['senderName']}: {c['content'][:180]}")
    return "\n".join(lines)


def collect_auto_links_and_files(public_rows: list[dict]) -> dict:
    links, files, merged = [], [], []
    for i, m in enumerate(public_rows, 1):
        if m.get("url"):
            links.append({"id": f"M{i:03d}", "time": m["time"], "title": m.get("content", ""), "url": m["url"]})
        if m["type"] == 49 and m["subType"] == 6 and m.get("content"):
            files.append({"id": f"M{i:03d}", "time": m["time"], "title": m["content"], "size": m.get("file_size")})
        if m.get("items"):
            merged.append({"id": f"M{i:03d}", "time": m["time"], "title": m.get("content", ""), "items": m["items"]})
    return {"links": links, "files": files, "mergedForwards": merged}


def timeline_body(timeline_md: str) -> str:
    body_start = timeline_md.find(TIMELINE_HEADING)
    return timeline_md[body_start:] if body_start >= 0 else timeline_md


def render_report_without_llm(meta: dict, timeline_md: str, auto_lists: dict, summarize_cmd: str) -> str:
    lines = [
        f"# {meta['talkerName']} · {meta['senderLabel']} 汇总底稿",
        "",
        "> 本报告由 `wx-digest digest` 自动生成（纯本地确定性提取，未调用任何远程大模型）。",
        "> 包含全部文字、解密图片、卡片链接、合并转发清单、引用和周边上下文。",
        "",
        "## 快速生成 AI 提炼摘要",
        "",
        "方式一（命令行直接调多模态大模型，自动逐批看图并合并）：",
        "",
        "```bash",
        summarize_cmd,
        "```",
        "",
        "方式二（把本目录交给支持看图的 AI 编程助手，如 Kimi Code / Claude Code / Codex）：",
        "让它读取本文件或 `timeline.md`，逐张查看 `images/` 下的图片，并把最终摘要写入 `summary.md`。",
        "",
        "## 自动提取的链接、文件与合并转发",
        "",
    ]
    if auto_lists["links"]:
        lines.append("### 链接")
        for x in auto_lists["links"]:
            lines.append(f"- [{x['id']} · {x['time']}] [{x['title']}]({x['url']}) — {x['url']}")
        lines.append("")
    if auto_lists["files"]:
        lines.append("### 文件卡片")
        for x in auto_lists["files"]:
            lines.append(f"- [{x['id']} · {x['time']}] {x['title']}")
        lines.append("")
    if auto_lists["mergedForwards"]:
        lines.append("### 合并转发内容")
        for x in auto_lists["mergedForwards"]:
            lines.append(f"- [{x['id']} · {x['time']}] **{x['title']}**")
            for it in x["items"]:
                lines.append(f"  - {it}")
        lines.append("")
    if not any(auto_lists.values()):
        lines += ["（本次范围内没有可解析的链接/文件/合并转发卡片）", ""]

    body = timeline_body(timeline_md)
    lines += ["---", "", body]
    return "\n".join(lines)


def render_messages_txt(out_abs: str, public_rows: list[dict]) -> str:
    txt_lines = []
    cur_day = None
    for m in public_rows:
        if m["date"] != cur_day:
            cur_day = m["date"]
            txt_lines.append(f"\n==================== {cur_day} ====================")
        txt_lines.append(f"{m['time'][11:]} {m['senderName']}({m['sender']})")
        if m["type"] == 3:
            txt_lines.append(f"[图片 {quality_label(m.get('imageQuality'))}] {m.get('imageFile') or '未导出'}")
            if m.get("imageFile"):
                txt_lines.append(os.path.join(out_abs, m["imageFile"]))
        else:
            txt_lines.append(render_message_body(m))
        txt_lines.append("")
    return "\n".join(txt_lines).strip() + "\n"


class DigestBundle:
    """One owner for a digest output directory and its report assembly."""

    FILES = {
        "manifest": "manifest.json",
        "messages": "messages.json",
        "messagesTxt": "messages.txt",
        "timeline": "timeline.md",
        "extractedLists": "extracted_lists.json",
        "report": "report.md",
        "summary": "summary.md",
        "summaryBatches": "summary_batches.md",
        "llmInfo": "llm_info.json",
    }

    def __init__(self, root: str):
        self.root = root
        self.out_abs = os.path.abspath(root)

    def _path(self, key: str) -> str:
        return os.path.join(self.root, self.FILES[key])

    def write(
        self,
        *,
        meta: dict,
        public_rows: list[dict],
        context_all: bool,
        context_char_threshold: int,
        summarize_cmd: str,
    ) -> dict:
        os.makedirs(self.root, exist_ok=True)
        manifest_meta = {
            **meta,
            "contextAll": bool(context_all),
            "contextCharThreshold": int(context_char_threshold),
        }
        timeline_md = render_timeline_md(manifest_meta, public_rows, context_all, context_char_threshold)
        auto_lists = collect_auto_links_and_files(public_rows)
        report_md = render_report_without_llm(manifest_meta, timeline_md, auto_lists, summarize_cmd)

        Path(self._path("manifest")).write_text(json.dumps(manifest_meta, ensure_ascii=False, indent=2), encoding="utf-8")
        Path(self._path("messages")).write_text(json.dumps(public_rows, ensure_ascii=False, indent=2), encoding="utf-8")
        Path(self._path("messagesTxt")).write_text(render_messages_txt(self.out_abs, public_rows), encoding="utf-8")
        Path(self._path("timeline")).write_text(timeline_md, encoding="utf-8")
        Path(self._path("extractedLists")).write_text(json.dumps(auto_lists, ensure_ascii=False, indent=2), encoding="utf-8")
        Path(self._path("report")).write_text(report_md, encoding="utf-8")
        return {
            "report": os.path.join(self.out_abs, self.FILES["report"]),
            "timeline": os.path.join(self.out_abs, self.FILES["timeline"]),
            "messagesJson": os.path.join(self.out_abs, self.FILES["messages"]),
            "messagesTxt": os.path.join(self.out_abs, self.FILES["messagesTxt"]),
        }

    def load(self) -> tuple[dict, list[dict]]:
        for name in (self.FILES["manifest"], self.FILES["messages"]):
            p = os.path.join(self.root, name)
            if not os.path.exists(p):
                raise RuntimeError(f"目录缺少 {name}，请先运行 wx-digest digest 生成底稿")
        meta = json.loads(Path(self._path("manifest")).read_text(encoding="utf-8"))
        messages = json.loads(Path(self._path("messages")).read_text(encoding="utf-8"))
        return meta, messages

    def extracted_lists_text(self) -> str:
        p = self._path("extractedLists")
        return Path(p).read_text(encoding="utf-8") if os.path.exists(p) else "{}"

    def timeline_body(self) -> str:
        p = self._path("timeline")
        timeline_md = Path(p).read_text(encoding="utf-8") if os.path.exists(p) else ""
        return timeline_body(timeline_md)

    def attach_summary(
        self,
        *,
        meta: dict,
        summary_markdown: str,
        batch_notes: list[str],
        llm_info: dict,
    ) -> dict:
        final_text = summary_markdown.rstrip()
        Path(self._path("summary")).write_text(final_text + "\n", encoding="utf-8")
        Path(self._path("summaryBatches")).write_text("\n\n---\n\n".join(batch_notes) + "\n", encoding="utf-8")
        body = self.timeline_body()
        report_md = (
            f"# {meta['talkerName']} · {meta['senderLabel']} 汇总报告\n\n"
            f"{final_text}\n\n---\n\n# 附录：原始图文时间线\n\n{body}\n"
        )
        report_path = os.path.join(self.out_abs, self.FILES["report"])
        Path(self._path("report")).write_text(report_md, encoding="utf-8")
        Path(self._path("llmInfo")).write_text(json.dumps(llm_info, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"summary": os.path.join(self.out_abs, self.FILES["summary"]), "report": report_path}
