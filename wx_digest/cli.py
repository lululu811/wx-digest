"""Command line entrypoint for wx-digest.

Single parser composition root: global flags live here, while each command
module owns its own subparser options and explicit command parameters.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__, commands, digest, llm, mcp, messages
from .options import GlobalOptions

GLOBAL_VALUE_FLAGS = (
    "--chatlog-home",
    "--data-dir",
    "--db-dir",
    "--db-key",
    "--db-keys-file",
    "--db-cache-dir",
    "--wxid",
    "--aes-key",
    "--xor-key",
)


def normalize_global_argv(argv: list[str] | None) -> list[str]:
    """Allow value-taking global flags both before and after the subcommand name.

    Only exact known global flags (or `--flag=value` forms) are moved ahead of the
    subcommand; tokens after `--` are left untouched. If a subcommand option's value
    itself equals a global flag name (e.g. keyword literally `--db-key`), pass it as
    `--keyword=--db-key` to avoid being treated as a global flag.
    """
    src = list(sys.argv[1:] if argv is None else argv)
    moved: list[str] = []
    rest: list[str] = []
    i = 0
    while i < len(src):
        tok = src[i]
        if tok == "--":
            rest.extend(src[i:])
            break
        if tok in GLOBAL_VALUE_FLAGS:
            moved.append(tok)
            if i + 1 < len(src):
                moved.append(src[i + 1])
                i += 2
                continue
        elif tok.startswith("--") and "=" in tok and tok.split("=", 1)[0] in GLOBAL_VALUE_FLAGS:
            moved.append(tok)
        else:
            rest.append(tok)
        i += 1
    return moved + rest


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
    p.add_argument("--db-key", default=None, help="单一数据库密钥（64 位 hex，对应 chatlog 的 data_key；也可用环境变量 WX_DIGEST_DB_KEY，或自动读取 chatlog-server.json 的 data_key）")
    p.add_argument("--db-keys-file", default=None, help="按库密钥 JSON 映射文件路径（兼容 wx-cli 的 all_keys.json；也可用环境变量 WX_DIGEST_DB_KEYS_FILE；未给时自动只读尝试 ~/.wx-cli/all_keys.json）")
    p.add_argument("--db-cache-dir", default=None, help="数据库解密镜像缓存目录（默认 ~/.cache/wx-digest/db_mirror/<账号>-<hash>，权限 0700）")
    p.add_argument("--wxid", default=None, help="计算图片密钥用的 wxid（一般无需指定，脚本自动推导候选）")
    p.add_argument("--aes-key", default=None, help="高级：手动指定图片 AES 密钥（16 字符或 32 位 hex），跳过自动推导")
    p.add_argument("--xor-key", default=None, help="高级：手动指定图片尾段 XOR 字节（如 0x18 或 24），默认 0x18")

    sub = p.add_subparsers(dest="cmd", required=True)
    digest.register_cli(sub)
    llm.register_cli(sub)
    commands.register_cli(sub)
    mcp.register_cli(sub)
    return p


def _report_resolution_error(exc: messages.TargetResolutionError) -> None:
    if isinstance(exc, messages.TargetNotFoundError):
        print(f"[错误] {exc}", file=sys.stderr)
        return
    print(f"[提示] {exc}:", file=sys.stderr)
    for uid, item in getattr(exc, "matches", [])[:20]:
        extra = f"  群昵称: {item.get('groupNick')}" if item.get("groupNick") else ""
        print(f"  {uid}\t昵称: {item.get('nick')}  备注: {item.get('remark')}{extra}", file=sys.stderr)


def main(argv=None) -> None:
    parser = build_parser()
    args = parser.parse_args(normalize_global_argv(argv))
    globals_ = GlobalOptions.from_namespace(args)
    try:
        args.func(globals_, args)
    except KeyboardInterrupt:
        raise SystemExit(130)
    except SystemExit:
        raise
    except messages.TargetResolutionError as e:
        _report_resolution_error(e)
        raise SystemExit(3)
    except Exception as e:  # noqa: BLE001
        print(f"[错误] {e}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
