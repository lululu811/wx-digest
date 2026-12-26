"""Shared CLI global options passed explicitly into command modules."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class GlobalOptions:
    chatlog_home: str
    data_dir: str | None = None
    db_dir: str | None = None
    db_key: str | None = None
    db_keys_file: str | None = None
    db_cache_dir: str | None = None
    wxid: str | None = None
    aes_key: str | None = None
    xor_key: str | None = None

    @classmethod
    def from_namespace(cls, ns) -> "GlobalOptions":
        return cls(
            chatlog_home=ns.chatlog_home,
            data_dir=ns.data_dir,
            db_dir=ns.db_dir,
            db_key=ns.db_key,
            db_keys_file=getattr(ns, "db_keys_file", None),
            db_cache_dir=ns.db_cache_dir,
            wxid=ns.wxid,
            aes_key=ns.aes_key,
            xor_key=ns.xor_key,
        )
