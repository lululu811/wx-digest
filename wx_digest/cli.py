"""Command line entrypoint for wx-digest."""

from __future__ import annotations

import argparse
import os

from . import __version__, toolkit as tk
from .digest import cmd_digest
from .llm import cmd_summarize


def _add_llm_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--summarize", action="store_true", help="导出后立即调用多模态大模型生成 summary.md 并合成完整 report.md")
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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wx-digest",
        description="macOS 微信 4.x 本地聊天与图片提取工具箱：按人/群/时间段一键生成图文时间线（支持多模态大模型自动看图总结）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"wx-digest {__version__}")
    p.add_argument("--chatlog-home", default=os.path.expanduser("~/.chatlog"), help="chatlog 配置目录（用于自动发现 work_dir 与 data_dir，只读）")
    p.add_argument("--data-dir", default=None, help="微信账号原始数据目录（.../xwechat_files/xxx），默认从 chatlog-server.json 读取")
    p.add_argument("--db-dir", default=None, help="SQLite 目录：可传已解密明文镜像，也可直接传微信加密的 db_storage；默认自动从 data_dir/db_storage 解密到本地镜像缓存")
    p.add_argument("--db-key", default=None, help="数据库密钥（64 位 hex，对应 chatlog 的 data_key；也可用环境变量 WX_DIGEST_DB_KEY，或自动读取 chatlog-server.json 的 data_key）")
    p.add_argument("--db-cache-dir", default=None, help="数据库解密镜像缓存目录（默认 ~/.cache/wx-digest/db_mirror/<账号>-<hash>，权限 0700）")
    p.add_argument("--wxid", default=None, help="计算图片密钥用的 wxid（一般无需指定，脚本自动推导候选）")
    p.add_argument("--aes-key", default=None, help="高级：手动指定图片 AES 密钥（16 字符或 32 位 hex），跳过自动推导")
    p.add_argument("--xor-key", default=None, help="高级：手动指定图片尾段 XOR 字节（如 0x18 或 24），默认 0x18")

    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("digest", help="一键生成指定群/人的图文汇总底稿（时间线+解密图片+上下文+卡片/合并转发展开）", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    s.add_argument("--talker", required=True, help="群名/联系人昵称/备注/wxid/chatroom id（模糊匹配多个时会列出候选）")
    s.add_argument("--sender", default=None, help="只看某人的发言（昵称/备注/wxid）；不传则导出该群全体成员")
    s.add_argument("--start", default="yesterday", help="开始时间：YYYY-MM-DD、'YYYY-MM-DD HH:MM'、today/yesterday（可带 HH:MM）。默认昨天")
    s.add_argument("--end", default="today", help="结束时间（仅给日期默认包含到当天 23:59:59）。默认今天")
    s.add_argument("--keyword", default=None, help="只保留正文包含该关键词的目标发言（上下文仍按原群顺序匹配）")
    s.add_argument("--context-count", type=int, default=4, help="每条目标发言最多附带前后各几条其他群友发言（写入 JSON 及短消息 Markdown）")
    s.add_argument("--context-span", type=int, default=3600, help="查找周边上下文的最大时间窗口（秒）")
    s.add_argument("--context-char-threshold", type=int, default=30, help="正文长度不超过该字符数时在 Markdown 中自动展开上下文")
    s.add_argument("--context-all", action="store_true", help="在 Markdown 中对所有消息都展开上下文折叠块")
    s.add_argument("--cluster-threshold", type=int, default=8, help="同一秒消息数达到该值时标记为疑似批量转发/同步时间簇")
    s.add_argument("--no-thumbs", action="store_false", dest="allow_thumbs", default=True, help="禁用缩略图回退（只要原图/高清图，缺失标为 missing）")
    s.add_argument("--keep-wxgf", action="store_true", help="保留 wxgf 中间文件")
    s.add_argument("--out", required=True, help="输出目录（建议放在仓库的 output/ 下，已被 .gitignore 忽略）")
    s.add_argument("--first", action="store_true", help="名称模糊匹配多个候选时直接取第一个")
    _add_llm_opts(s)
    s.set_defaults(func=cmd_digest)

    sm = sub.add_parser("summarize", help="对已生成的 digest 目录重新运行多模态大模型总结（不重复解密图片）", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    sm.add_argument("--dir", required=True, help="之前 digest 输出目录（需含 manifest.json、messages.json 和 images/）")
    _add_llm_opts(sm)
    sm.set_defaults(func=cmd_summarize)

    sr = sub.add_parser("search", help="按关键词搜索联系人或群聊（显示 wxid / chatroom id）")
    sr.add_argument("keyword")
    sr.add_argument("--limit", type=int, default=20)
    sr.set_defaults(func=tk.cmd_search)

    r = sub.add_parser("rooms", help="列出群聊 ID 与群名（支持 --keyword 过滤）")
    r.add_argument("--keyword", default=None)
    r.set_defaults(func=tk.cmd_rooms)

    k = sub.add_parser("keygen", help="从本地 kvcomm 自动推导并验证图片 AES/XOR 密钥（缓存于 ~/.cache/wx-digest）")
    k.add_argument("--recompute", action="store_true", help="忽略缓存重新计算")
    k.add_argument("--scan-memory", action="store_true", help="kvcomm 失败时启用 lldb 内存扫描兜底（需 SIP 关闭且微信已打开大图）")
    k.add_argument("--write-chatlog-config", action="store_true", help="可选：把验证后的 img_key 写入 chatlog-server.json（自动备份）")
    k.set_defaults(func=tk.cmd_keygen)

    c = sub.add_parser("export-chat", help="导出指定群/人的聊天记录为 TXT/JSON（纯文字/卡片简写，不解密图片）", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    c.add_argument("--talker", required=True)
    c.add_argument("--sender", default=None)
    c.add_argument("--start", default=None, help="开始时间（支持 today/yesterday）")
    c.add_argument("--end", default=None, help="结束时间")
    c.add_argument("--keyword", default=None)
    c.add_argument("--format", choices=["txt", "json", "both"], default="txt")
    c.add_argument("--limit", type=int, default=0)
    c.add_argument("--out", default="./wechat_export")
    c.add_argument("--first", action="store_true")
    c.set_defaults(func=tk.cmd_export_chat)

    e = sub.add_parser("export-images", help="导出指定群/人在时间段内的图片并解密成 JPG", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    e.add_argument("--talker", required=True)
    e.add_argument("--sender", default=None)
    e.add_argument("--start", default=None)
    e.add_argument("--end", default=None)
    e.add_argument("--out", required=True)
    e.add_argument("--first", action="store_true")
    e.add_argument("--allow-thumbs", action="store_true", default=True)
    e.add_argument("--no-thumbs", action="store_false", dest="allow_thumbs")
    e.add_argument("--keep-wxgf", action="store_true")
    e.add_argument("--flat", action="store_true")
    e.set_defaults(func=tk.cmd_export_images)

    d = sub.add_parser("decrypt-dat", help="批量解密指定的 .dat 文件或目录为 JPG/PNG", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    d.add_argument("input", nargs="+")
    d.add_argument("--out", required=True)
    d.add_argument("--include-thumbs", action="store_true")
    d.add_argument("--keep-wxgf", action="store_true")
    d.set_defaults(func=tk.cmd_decrypt_dat)

    db = sub.add_parser("decrypt-db", help="把加密的 SQLCipher 4 数据库（含已提交 WAL）解密为明文 SQLite 文件", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    db.add_argument("input", help="单个 .db 文件路径，或包含 .db 的目录（如微信原始 db_storage）")
    db.add_argument("--out", required=True, help="输出文件路径（单文件模式）或输出目录（目录模式）")
    db.add_argument("--wal", default=None, help="可选：显式指定 -wal 路径（默认自动读取 <input>-wal，仅单文件模式）")
    db.set_defaults(func=tk.cmd_decrypt_db)

    return p


def main(argv=None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except KeyboardInterrupt:
        raise SystemExit(130)
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        tk.die(str(e))
