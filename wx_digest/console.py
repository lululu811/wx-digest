"""Small stderr logging helpers shared by CLI commands and pipeline modules."""

from __future__ import annotations

import sys


def info(msg: str) -> None:
    print(f"[信息] {msg}", file=sys.stderr)


def die(msg: str, code: int = 1) -> None:
    print(f"[错误] {msg}", file=sys.stderr)
    raise SystemExit(code)
