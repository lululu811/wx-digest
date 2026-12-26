"""Test package bootstrap: isolate HOME and clear host credential/cache env vars.

Executed before test modules are imported by `unittest discover -s tests` (and by
`python -m unittest tests.test_*`), ensuring tests never read real `~/.chatlog` or
`~/.wx-cli` and never inherit host `WX_DIGEST_*` / `XDG_CACHE_HOME` variables.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile

_ISOLATED_HOME = tempfile.mkdtemp(prefix="wx_digest_test_home_")
os.chmod(_ISOLATED_HOME, 0o700)

_ENV_KEYS_TO_CLEAR = (
    "WX_DIGEST_DB_KEY",
    "WX_DIGEST_DB_KEYS_FILE",
    "WX_DIGEST_DB_CACHE_DIR",
    "WX_DIGEST_CACHE_DIR",
    "WX_DIGEST_LLM_BASE_URL",
    "WX_DIGEST_LLM_API_KEY",
    "WX_DIGEST_LLM_MODEL",
    "WX_DIGEST_LLM_API_FORMAT",
    "XDG_CACHE_HOME",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "ANTHROPIC_API_KEY",
)

_SAVED_ENV: dict[str, str | None] = {}


def _restore_env() -> None:
    for k, v in _SAVED_ENV.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    shutil.rmtree(_ISOLATED_HOME, ignore_errors=True)


def _isolate() -> None:
    _SAVED_ENV["HOME"] = os.environ.get("HOME")
    os.environ["HOME"] = _ISOLATED_HOME
    for k in _ENV_KEYS_TO_CLEAR:
        _SAVED_ENV[k] = os.environ.get(k)
        os.environ.pop(k, None)


_isolate()
atexit.register(_restore_env)
