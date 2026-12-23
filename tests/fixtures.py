"""Synthetic local SQLite + encrypted V4Format2 .dat fixture builder (no real user data)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import struct
from Crypto.Cipher import AES

TALKER = "12345678@chatroom"
TALKER_NAME = "示例测试群"
ALICE_WXID = "wxid_alice123"
ALICE_REMARK = "阿丽丝备注"
BOB_WXID = "wxid_bob456"

AES_KEY_STR = b"0123456789abcdef"
AES_KEY_HEX = AES_KEY_STR.hex()
XOR_KEY = 0x1F

BASE_DAY = "2026-12-20"


def _ts(hh: int, mm: int, ss: int) -> int:
    import datetime as dt

    return int(dt.datetime.strptime(f"{BASE_DAY} {hh:02d}:{mm:02d}:{ss:02d}", "%Y-%m-%d %H:%M:%S").timestamp())


def _quote_xml(reply: str, q_sender: str, q_content: str) -> str:
    return (
        f'<msg><appmsg appid="" sdkver="0"><title>{reply}</title><type>57</type>'
        f"<refermsg><type>1</type><content>{q_content}</content><displayname>{q_sender}</displayname></refermsg>"
        "</appmsg></msg>"
    )


def _link_xml(title: str, url: str) -> str:
    return f"<msg><appmsg><title>{title}</title><type>5</type><url>{url}</url></appmsg></msg>"


def _record_xml() -> str:
    return (
        '<msg><appmsg><title>示例合并转发</title><type>19</type></appmsg>'
        '<recorditem><info><datalist count="3">'
        '<dataitem datatype="8" datatitle=""><datatitle>01.Networking-2027.pdf</datatitle><sourcename>ResearchBot</sourcename></dataitem>'
        '<dataitem datatype="2"><datatitle></datatitle><sourcename>ResearchBot</sourcename></dataitem>'
        '<dataitem datatype="8"><datatitle>05.Software-Valuation.pdf</datatitle><sourcename>ResearchBot</sourcename></dataitem>'
        "</datalist></info></recorditem></msg>"
    )


def encrypt_v4_dat(payload: bytes, aes_key: bytes, xor_key: int, thumb: bool = False) -> bytes:
    aes_len = 60 if len(payload) > 120 else 16
    xor_len = 16 if len(payload) > 120 else 8
    part1 = payload[:aes_len]
    pad_len = ((aes_len // 16) * 16 + 16)
    part1_padded = part1 + b"\x00" * (pad_len - aes_len)
    enc1 = AES.new(aes_key, AES.MODE_ECB).encrypt(part1_padded)
    mid = payload[aes_len : len(payload) - xor_len]
    tail_plain = payload[len(payload) - xor_len :]
    tail_xor = bytes(b ^ (xor_key & 0xFF) for b in tail_plain)
    header = b"\x07\x08\x56\x32" + b"\x00\x00" + struct.pack("<II", aes_len, xor_len) + b"\x01"
    return header + enc1 + mid + tail_xor


def make_jpeg_bytes(tag: bytes) -> bytes:
    body = (tag * 80).ljust(1800, b"Q")
    return b"\xff\xd8\xff\xe0" + body + b"\xff\xd9"


class FixtureEnv:
    def __init__(self, root: str):
        self.root = root
        self.db_dir = os.path.join(root, "db_storage")
        self.data_dir = os.path.join(root, "xwechat_files", "test_account")
        self.cache_dir = os.path.join(root, "cache")
        for sub in ("contact", "message"):
            os.makedirs(os.path.join(self.db_dir, sub), exist_ok=True)
        self.img_dir = os.path.join(self.data_dir, "msg", "attach", "abcd1234", "2026-12", "Img")
        os.makedirs(self.img_dir, exist_ok=True)
        self.plain_payloads = {}
        self._build_dbs()

    def _write_dat(self, fname: str, payload: bytes, ct: int, dtype: int, svr_id: int, rcon) -> str:
        raw = encrypt_v4_dat(payload, AES_KEY_STR, XOR_KEY)
        path = os.path.join(self.img_dir, fname)
        with open(path, "wb") as f:
            f.write(raw)
        os.utime(path, (ct, ct))
        rcon.execute("INSERT INTO MessageResourceInfo(message_id, message_svr_id) VALUES (?, ?)", (svr_id, svr_id))
        rcon.execute("INSERT INTO MessageResourceDetail(message_id, type, size) VALUES (?, ?, ?)", (svr_id, dtype, len(raw)))
        self.plain_payloads[svr_id] = payload
        return path

    def _build_dbs(self):
        cdb = os.path.join(self.db_dir, "contact", "contact.db")
        con = sqlite3.connect(cdb)
        con.execute("CREATE TABLE contact(username TEXT PRIMARY KEY, nick_name TEXT, remark TEXT)")
        con.execute("CREATE TABLE chat_room(username TEXT)")
        con.executemany(
            "INSERT INTO contact VALUES (?, ?, ?)",
            [
                (TALKER, TALKER_NAME, ""),
                (ALICE_WXID, "Alice英文昵称", ALICE_REMARK),
                (BOB_WXID, "小鲍", ""),
            ],
        )
        con.execute("INSERT INTO chat_room VALUES (?)", (TALKER,))
        con.commit()
        con.close()

        rdb = os.path.join(self.db_dir, "message", "message_resource.db")
        rcon = sqlite3.connect(rdb)
        rcon.execute("CREATE TABLE MessageResourceInfo(message_id INTEGER, message_svr_id INTEGER)")
        rcon.execute("CREATE TABLE MessageResourceDetail(message_id INTEGER, type INTEGER, size INTEGER)")

        mdb = os.path.join(self.db_dir, "message", "message_0.db")
        mcon = sqlite3.connect(mdb)
        mcon.execute("CREATE TABLE Name2Id(user_name TEXT)")
        mcon.executemany("INSERT INTO Name2Id(rowid, user_name) VALUES (?, ?)", [(1, ALICE_WXID), (2, BOB_WXID)])
        tname = "Msg_" + hashlib.md5(TALKER.encode()).hexdigest()
        mcon.execute(
            f"CREATE TABLE {tname}(local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, "
            "real_sender_id INTEGER, create_time INTEGER, message_content TEXT, compress_content BLOB)"
        )

        # Build rows with explicit local_ids so same-second ordering is deterministic.
        rows = []
        lid = 1

        def add(hh, mm, ss, sender, ltype, content="", svr=None, local_id=None):
            nonlocal lid
            sid = svr or (900000 + lid)
            real_local = local_id if local_id is not None else lid
            lid = max(lid, real_local) + 1
            sid_num = 1 if sender == ALICE_WXID else 2
            lt_full = ltype[0] | (ltype[1] << 32) if isinstance(ltype, tuple) else ltype
            rows.append((real_local, sid, lt_full, sid_num, _ts(hh, mm, ss), content, None))

        # Same-second tie break: three Alice messages at 08:00:00 with local_id 10, 11, 12
        t1 = make_jpeg_bytes(b"ORIGINAL-1")
        t2 = make_jpeg_bytes(b"THUMBNAIL-2")
        add(7, 59, 58, BOB_WXID, 1, "开盘前大家都在看半设吗")
        add(7, 59, 59, BOB_WXID, 1, "今天盘面有点弱")
        rows.append((10, 910001, 1, 1, _ts(8, 0, 0), "第一条文字说明", None))
        rows.append((11, 910002, 3, 1, _ts(8, 0, 0), "", None))
        rows.append((12, 910003, 1, 1, _ts(8, 0, 0), "第一条图后面的补充", None))
        lid = 13
        self._write_dat("orig001.dat", t1, _ts(8, 0, 0), 131073, 910002, rcon)

        # Second image: thumbnail only at 08:01:00
        add(8, 1, 0, ALICE_WXID, 3, "", svr=910004)
        self._write_dat("thumb001_t.dat", t2, _ts(8, 1, 0), 262145, 910004, rcon)

        # Quote reply (local_type packs subType 57 into high 32 bits)
        add(9, 0, 0, ALICE_WXID, (49, 57), _quote_xml("怎么说，牛总可以申请吗？", "小鲍", "https://openai.com/voyager"))
        add(9, 0, 1, ALICE_WXID, (49, 5), _link_xml("源杰科技重大订单公告", "https://example.com/a?id=1&amp;b=2"))
        add(9, 0, 2, ALICE_WXID, (49, 19), _record_xml())

        # Short reply surrounded by Bob messages for context testing
        add(10, 0, 0, BOB_WXID, 1, "野人先生模式那种很难学会吧")
        add(10, 0, 10, ALICE_WXID, 1, "对")
        add(10, 0, 20, BOB_WXID, 1, "都是万中无一的")
        # Alice sends multiple consecutive messages: context before/after should skip Alice herself
        add(10, 0, 21, ALICE_WXID, 1, "学不来")
        add(10, 0, 22, ALICE_WXID, 1, "时间有限")

        # System message from Alice should be excluded
        add(10, 0, 30, ALICE_WXID, 10000, "撤回提示")

        # Batch cluster at 23:10:10: 9 messages in the same second
        for k in range(9):
            add(23, 10, 10, ALICE_WXID, 1, f"批量转发测试消息{k}")

        mcon.executemany(f"INSERT INTO {tname} VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        mcon.commit()
        mcon.close()
        rcon.commit()
        rcon.close()
