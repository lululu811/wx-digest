---
name: wx-digest
description: "macOS 微信 4.x 本地聊天按人/按群图文取证提取、wxgf 转 JPG 与多模态看图总结。把某群（或私聊）某人在一段时间内发的文字、图片、引用、链接卡片、合并转发抽成带画质的图文底稿（自动 wxgf→JPG、群名片识别、非本人上下文标注），可选调视觉模型生成汇总报告，或通过原生 MCP Server 查询和看图。"
---

# wx-digest

把 macOS 微信 4.x 里「某群/某人/某时间段」的发言连同**真正能打开看的图片**抽出来并做汇总。默认全程离线、只读源数据，不调用任何 LLM。

## 触发场景

- 「把 XX 群里阿丽这周发的图和观点整理一下」「提取某人昨天的研报长图」
- 「按人总结群聊」「看某人转发的图片讲了什么，和他自己的观点分开」
- 需要直接读取本机微信图片（尤其是微信 4.x `wxgf` 容器图片）喂给视觉模型
- 通过 MCP 工具查询微信会话、消息记录或查看单条图片

**不适用**：非 macOS 平台、微信 3.x 数据库格式、Windows/Linux 微信、自动抓取朋友圈正文（不支持）。本机未下载原图或已清理的图片无法凭空恢复（会标为 `missing`）。

## 前置条件与安装

- macOS + 微信 4.x（`.dat` 头 `07 08 56 32` / `31`）；Python 3.10+；`ffmpeg`（`wxgf` 转 JPG/PNG 必需，`brew install ffmpeg`）。
- 建议在仓库目录建虚拟环境并安装全部可选依赖（图片密钥验证和数据库页解密需要 `pycryptodome` 或 `cryptography`）：

```bash
cd /path/to/wx-digest
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
make build-helper   # 提前编译 bin/wxdat（不编译也会在首次遇到 wxgf 时自动 go build）
```

以下命令默认在仓库目录用 `.venv/bin/python -m wx_digest`（或激活 venv 后的 `wx-digest`）运行。若要用非 editable 安装跑 `wxgf`，设置 `WXDAT_HELPER_BIN=/path/to/bin/wxdat`。

## 密钥与目录（安全红线：绝不打印密钥）

### 数据库密钥（二选一，自动处理多库）

1. **单一密钥 `--db-key <64位hex>` / 环境变量 `WX_DIGEST_DB_KEY`**：显式给错时直接报 `DbKeyRejectedError`（HMAC 校验失败），绝不静默换别的密钥掩盖错误。
2. **多库密钥映射 `--db-keys-file <path.json>`**（环境变量 `WX_DIGEST_DB_KEYS_FILE`）：兼容 wx-cli 的 `all_keys.json`（键为 `contact/contact.db`、`message/message_0.db` 等相对 `db_storage` 路径，值为 `<64hex>` 或 `{"enc_key": "<64hex>"}`）。
   - **未给 `--db-key` 时自动只读尝试 `~/.wx-cli/all_keys.json`**（已跑过 `wx init` 的用户开箱即用，绝不改写该文件），以及 `~/.chatlog/chatlog-server.json` 的 `data_key`。
   - 多库模式下个别分片缺 key 会降级跳过并记入 `unknownShards`；但 **`contact.db` 或全部消息分片密钥都失败会直接报错**，绝不悄悄给出空报告。

### 图片密钥

默认从本地 `kvcomm` 自动推导并用磁盘 `.dat` 头与 `hardlink.db` MD5 校验（缓存 `0600`），无需指定；只有推导失败时才用 `--aes-key <16字符或32hex> --xor-key 0x18` 手动指定。

### 数据目录

- 默认从 `--chatlog-home`（默认 `~/.chatlog`）的 `chatlog-server.json` 推导 `data_dir`，或自动扫描 `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files` 下最近活跃的账号目录。
- `--data-dir` 指微信原始账号目录（含 `db_storage` 与 `msg/attach`）；`--db-dir` 可传明文镜像目录或加密 `db_storage`。加密的源库会自动解密到本地缓存镜像（目录 `0700`、文件 `0600`），**源库保持只读，不碰源 `-wal`/`-shm`**。

## CLI 常用命令

> 全局参数（`--db-key`、`--db-dir`、`--data-dir`、`--aes-key` 等）现在放子命令前面或后面都能识别；下面按「全局在前」写最清晰。

```bash
# 找群名 / 联系人 ID
python3 -m wx_digest search 群名关键字
python3 -m wx_digest rooms --keyword 群

# 一键生成某人图文底稿（不联网）
python3 -m wx_digest digest \
  --talker "群名" --sender "某人备注/昵称/群名片/wxid" \
  --start yesterday --end "today 12:00" \
  --out ./output/demo

# 不传 --sender 则导出全员；--no-thumbs 禁用缩略图回退；--context-all 每条都展开上下文

# 调用视觉大模型看图写总结（显式 opt-in，会上传所选文字与图片）
export WX_DIGEST_LLM_API_KEY="sk-..."   # 用环境变量传 Key，别写进 shell history
python3 -m wx_digest digest --talker "群名" --sender "某人" --start yesterday --out ./output/demo --summarize \
  --llm-base-url "https://api.openai.com/v1" --llm-model "模型名"

# 已导出目录换模型/换提示词重跑（不重复解密图片）
python3 -m wx_digest summarize --dir ./output/demo --prompt "重点提炼半导体观点" \
  --llm-base-url "https://api.openai.com/v1" --llm-model "模型名"

# 其他子命令
python3 -m wx_digest export-chat --talker "群名" --start 7d --format both --out ./output/chat
python3 -m wx_digest export-images --talker "群名" --sender "某人" --start yesterday --out ./output/pics --flat
python3 -m wx_digest decrypt-dat /path/to/Img --out ./output/dat   # 支持 V4 与 legacy XOR
python3 -m wx_digest decrypt-db /path/to/db_storage --out ./output/plain_dbs
```

**时间参数**支持：`YYYY-MM-DD`（`end` 默认到 `23:59:59`）、`"YYYY-MM-DD HH:MM[:SS]"`、ISO-8601、`today/yesterday/今天/昨天/前天`（可加 `HH:MM`）、`上周`/`上个月`/`本周`/`本月`（自然日历边界，`end` 给期末）、`30m/24h/7d/2w/1mo`（`mo` 按 30 天滚动折算）、`3天前/2小时前/10分钟前`（`N天前` 取自然日零点，`N个月前` 取自然月同日的零点）、Unix 秒时间戳。

## 原生 MCP Server（接入 Claude Desktop / Claude Code / Cursor）

```bash
python3 -m wx_digest mcp --print-config    # 打印可直接粘贴的 JSON 配置
python3 -m wx_digest mcp --strip-wxid      # 可选隐私模式：把 wxid_* 替换为会话内稳定化名
```

把 `--print-config` 输出的 JSON 合并进客户端 MCP 配置即可（已自动带上 `command` / `args` / `cwd`）。若数据源路径非默认，可用全局参数传入：

```bash
wx-digest --data-dir "/path/to/xwechat_files/<账号>" mcp
```

内置 6 个**离线本地工具**（不修改微信源数据、不触发 LLM 调用、不上传聊天数据或扫描进程内存；前 4 个为 `readOnlyHint: true`，后 2 个因向本地 `out_dir` 写入文件如实标注 `readOnlyHint: false`）：

| 工具 | 用途 |
|---|---|
| `wx_digest_search` | 按关键词找联系人 / 群聊（只读） |
| `wx_digest_rooms` | 列群聊 ID 与群名（只读） |
| `wx_digest_history` | 查消息记录，支持 `sender`/`keyword`/`latest` 倒序/`offset` 游标分页和字节预算截断（只读，游标保证前进） |
| `wx_digest_view_image` | 给 `talker` + `local_id`（或 `server_id`），**直接返回 MCP 原生 `image` 图片块**（`wxgf` 已转 JPG，长图自动切片；只读） |
| `wx_digest_export_images` | 批量导出时间段内图片到本地目录（写文件）并返回画质清单 |
| `wx_digest_digest` | 在本地目录生成完整图文底稿（写文件，`timeline.md` + `images/` 等），纯本地不调 LLM |

## 给 AI 看图写总结时的核对纪律（重要）

`digest` 产物目录包含：`manifest.json`（统计与元数据）、`timeline.md`（带 `[Mxxx]` 锚点的图文时间线）、`messages.json`、`extracted_lists.json`（链接/文件/合并转发汇总）、`images/` 和 `images/index.json`、未跑 LLM 时的 `report.md` 底稿。让编程 Agent 直接看图写总结时，请遵守：

1. **先看 `manifest.json`**：
   - 若 `unknownShards` 非空，说明部分消息库因缺 key 未纳入，**必须在总结开头声明覆盖不完整**，不得当作完整记录。
   - 查看 `stats.imagesThumbnail` 和 `stats.imagesMissing` 数量，明确告知用户有多少图只有缩略图或未找到本地文件。
2. **分清话是谁说的**：
   - `quote`（引用）里的内容是被引用人的原话，不是发言者本人观点；报告里「引用 xxx：…」只用于理解上下文。
   - `context` / `<details>` 折叠块里的「周边群聊上下文」是**其他群友发言（非本人）**，绝不能写成目标发言者的观点。
   - 区分「本人原创判断」与「他转发的文章/研报/新闻内容」。`senderName` 优先取备注，其次群名片（`groupNickname`）、昵称，wxid 在 `sender` 字段。
3. **图片细看与诚实标注**：
   - 逐张打开 `imageFile` 指向的真实文件读取核心数字、标的、出处和日期；标注为**缩略图**的图片若小字看不清，明确写「缩略图不清晰，待核对原图」，不要猜数字。
   - `manifest.json` 中 `stats.timestampClusters` 标出的「同秒密集入库」时间簇多为多端同步/批量转发，消息时间不等于内容原创时间，优先参考图片内原始日期。
4. 把最终汇总写入输出目录下的 `summary.md`（或用户指定位置），引用关键结论时附上 `[Mxxx]` 锚点编号便于回溯。

## 隐私与仓库红线

- 默认路径零联网。只有用户显式运行 `summarize` 或加 `--summarize` 时才把所选内容发给配置的 LLM。
- 绝不打印/提交数据库密钥、图片 AES 密钥、`all_keys.json`、`img_keys.json`、解密数据库或真实聊天图片。不要把私人输出目录放进 git 跟踪范围（仓库 `.gitignore` 已忽略 `output/`、`*.db*`、`*.dat`、`*keys*.json`）。
