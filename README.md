# wx-digest

[![Tests](https://github.com/lululu811/wx-digest/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/lululu811/wx-digest/actions/workflows/test.yml)

macOS 微信 4.x 本地聊天「按人图文提取 + 汇总」独立工具箱。支持一键把某个群里（或私聊中）某个人在一段时间内发的**文字、图片、引用回复、链接卡片、小程序、合并转发文件清单**抽出来，连同**解密后的图片**按原始顺序穿插排好，自动补充周边上下文，并可选调用多模态大模型逐批看图生成最终汇总报告。

> 适用平台：**macOS + 微信 4.x**（`.dat` 文件头 `07 08 56 32`，图片容器常为微信私有 `wxgf`）。
> 本仓库只包含代码和文档，不包含任何微信数据库、图片、密钥或聊天记录。

---

## 一、它能做什么

- **一键 `digest` 流程**：
  - 支持按群名 / 群 ID / 昵称 / 备注 / **群名片（群昵称）**定位群与发言人；能解析 `chat_room.ext_buffer` 群名片识别**不在通讯录里的非好友群成员**，未命名群自动回退 `SessionNoContactInfoTable` 会话标题；模糊匹配多候选时列出候选（含群名片）。
  - 文字与图片严格按 SQLite 的 `(create_time, local_id)` 顺序穿插，避免同秒消息图文错位。
  - **精确定位图片文件**：优先从 `message_resource.db` 的 `packed_info` 解析图片 MD5，走 `hardlink.db`（`dir2id` 关联）或 `msg/attach/<md5(chat)>/<YYYY-MM>/Img/<md5>.dat` 精确命中（避开同尺寸图片错配），未命中再回退资源档位 size+mtime 索引；支持 `V4Format1/2` 解密，`wxgf` 自动调用内置 Go 转换器 + `ffmpeg` 转标准 JPG。
  - 自动区分**原图 / 高清图 / 缩略图 / 本地未下载**（原图没点开过的图片只有 `_t.dat` 缩略图，报告里会明确标出，不会把缩略图冒充原图；转换失败的 `wxgf` 也不会当作图片喂给模型）。
  - 引用回复展开被引用原文；链接卡片提取真实 URL；合并转发卡片展开里面的 PDF/图片/文本清单（兼容 `recorditem` 内层 XML 被 HTML 实体转义的形式）。
  - 为短回复（如“对”“学不来”）自动附带前后其他群友发言作为上下文（标注清楚“非本人发言”）。
  - 自动检测同一秒大量消息集中入库的时间簇（通常是多端同步或批量转发，提醒读者参考图内原始时间）。
  - 支持自然语言与相对时间：`24h`/`7d`/`30m`/`2w`/`1mo`、`前天`/`大前天`/`上周`/`上个月`/`本周`/`3天前`/`2小时前` 等（`上周`/`上个月` 按自然日历周期边界取值）。
- **多库密钥与高速本地镜像**：
  - 支持 `--db-keys-file` 传入「按库路径 → 密钥」的 JSON 映射；未显式指定 `--db-key` 时会**只读自动复用 `~/.wx-cli/all_keys.json`**（已用过 `wx init` 的用户无需手抄密钥）和 chatlog `data_key`。
  - 镜像缓存支持 **WAL 增量刷新**：主 `.db` 未变、只有 `-wal` 新增消息时，只把已提交 WAL 页增量回放到镜像副本（不整库重解密），无变化时秒级命中缓存。
  - 个别非关键分片缺少密钥时（非严格多库降级模式下）跳过并清理旧缓存文件，在 `manifest.json`（`unknownShards`）与 `timeline.md` 中明确提示未纳入；若 `message_resource.db` 未纳入，对应图片标为 `missing` 而文字底稿照常产出；但 `contact.db` 或**全部消息分片**失败会直接报错，绝不悄悄给出残缺报告。
- **原生 MCP Server（`wx-digest mcp`）**：纯标准库实现的 stdio MCP 服务，提供 6 个 `wx_digest_*` 离线只读工具（查联系人/群、游标分页查消息、**直接返回原生 `image` 图片块看图**、批量导图、生成图文底稿），支持 `--strip-wxid` 脱敏和字节预算截断。详见「四、5」。
- **离线可用**：默认的所有提取、解密、报告底稿生成全部在本地完成，**不联网、不上传任何内容**，也不调用任何大模型。
- **可选多模态大模型自动总结**（`--summarize` 或独立 `summarize` 子命令）：
  - 分批把文字与真实图片一起发给视觉模型提取笔记，再合并成结构化最终报告（核心摘要、本人原创观点 vs 转发资料分离、主题深挖、图片索引、链接清单、待核实项）。
  - 支持 **OpenAI 兼容接口**（`/chat/completions`）与 **Anthropic 兼容接口**（`/v1/messages`，含 MiniMax `/anthropic` 风格地址自动识别）。
  - 超长研报/推文截图自动用 Pillow 切片（带少量重叠防断行），控制单次请求体积。
  - **显式 opt-in**：只有你主动加 `--summarize` 或运行 `summarize` 时，所选文字与图片才会发送给你配置的 LLM 接口。

---

## 二、前置条件与依赖

1. **微信原始加密数据库 + 数据库密钥（自带 SQLCipher 4 解密，不依赖 chatlog 后台解密）**：
   - 工具内置 SQLCipher 4 按页解密（PBKDF2-HMAC-SHA512 256,000 轮 + AES-256-CBC + HMAC-SHA512 校验）与 **WAL 已提交事务回放**，直接从微信原始 `<data_dir>/db_storage` 读取（源库保持只读），把所需子集（`contact.db`、`session.db`、`hardlink.db`、`message_resource.db`、`message_<数字>.db`）解密到本地明文镜像缓存。
   - **数据库密钥来源与优先级**：
     - 显式 `--db-key <64位hex>` 或环境变量 `WX_DIGEST_DB_KEY` 作为默认密钥（否则回退 chatlog `data_key`）。
     - 显式 `--db-keys-file <path.json>`（或环境变量 `WX_DIGEST_DB_KEYS_FILE`）提供按库映射时：映射内的库优先用映射密钥、也可由能通过 HMAC 验证的默认密钥兜底，若所有候选都失败则**直接报 `DbKeyRejectedError`**（显式写明的密钥错误不静默降级）；映射未列出的库用默认密钥尝试，失败则降级记入 `unknown_shards`（同传 `--db-key` 与 `--db-keys-file` 时也按此多库模式处理未映射分片）。
     - 未给 `--db-key` 且未给 `--db-keys-file` 时，还会**只读自动加载 `~/.wx-cli/all_keys.json`**（兼容 wx-cli 格式：值为 `"<64hex>"`、`"x'<64hex>'"` 或 `{"enc_key": "<64hex>"}`，键为 `contact/contact.db`、`message/message_0.db` 这类相对 `db_storage` 的路径）。自动加载的条目若失效则降级记入 `unknown_shards`。
     - 若完全没有任何密钥，且本机已有 chatlog 的明文镜像，会自动回退使用 chatlog 镜像；若显式给了单个 `--db-key`（无 `--db-keys-file`）且任意分片 HMAC 不匹配，直接报 `DbKeyRejectedError` 绝不静默换密钥或回退。密钥绝不打印到终端或写入报告（`.manifest.json` 只存 SHA-256 指纹）。
   - **本地镜像缓存**：默认写入 `~/.cache/wx-digest/db_mirror/<账号目录名>-<源路径hash>/`（目录 `0700`、数据库与 manifest 文件 `0600`），可用 `--db-cache-dir` 或环境变量 `WX_DIGEST_DB_CACHE_DIR` 更改。镜像同时记录源 `.db` 与 `-wal` 的 `(size, mtime_ns)`：两者都没变时直接命中；**主 `.db` 没变、只有 `-wal` 变了时只增量回放已提交 WAL 页到缓存副本**（微信活跃期最常见的变化），不再每次全量重解数 GB 主库；主 `.db` 变了才全量重解。副本文件头已修补为独立明文 SQLite，所有读取均为 `mode=ro` + `PRAGMA query_only=ON`。
   - **目录与路径参数**：
     - `--data-dir`：微信原始账号目录（`.../xwechat_files/<账号目录>`，含 `db_storage` 和 `msg/attach`），默认从 `chatlog-server.json` 的 `data_dir` 读取，或从系统 `xwechat_files` 目录自动推导。
     - `--db-dir`：可传**已解密的明文镜像目录**（含明文 `contact/contact.db` 时直接使用、零解密开销，完全兼容旧的 chatlog 镜像用法），也可直接传**微信加密的 `db_storage` 目录**（自动解密到镜像缓存）。默认不传时自动使用 `<data_dir>/db_storage`。
   - **注意区分两类密钥**：`--db-key` 是打开 SQLite 数据库的 32 字节原始密钥（64 位 hex）；`--aes-key` 是解密图片 `.dat` 的 16 字节 AES 密钥（图片密钥可自动推导，见下条），两者不要混用。
2. **图片密钥**：工具会从微信本地 `kvcomm` 缓存文件推导候选 AES/XOR 密钥，并用磁盘上真实 `.dat` 文件的解密头与 MD5 自动校验（**不需要扫进程内存**）。推导成功后缓存在 `~/.cache/wx-digest/img_keys.json`（权限 `0600`），下次直接复用并复核。
3. **命令行工具与运行环境**：
   - Python **3.10+**；数据库页 AES-CBC 与图片 AES-ECB 解密都需要 `pycryptodome` 或 `cryptography`（装其一即可）；zstd 压缩消息需要 `zstandard`（或系统 `zstd` 命令，或 Python 3.14+ 内置 `compression.zstd`）。
   - `ffmpeg`（转换 `wxgf` 必需，`brew install ffmpeg`）。
   - Go（首次遇到 `wxgf` 而 `bin/wxdat` 不存在时自动编译，也可提前 `make build-helper`；Go 模块只用 `mp4ff` 和 `uuid`，CGO 非必需）。
   - Pillow（可选，仅 `--summarize` 时用于长图切片/压缩）。

---

## 三、安装

推荐使用**可编辑模式**安装，这样 `helper/` Go 源码目录与 `bin/wxdat` 路径始终和代码对应：

```bash
cd wx-digest
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
make build-helper   # 可选：提前编译 bin/wxdat（不编译也会在首次需要时自动 go build）
```

安装后可以直接用 `wx-digest` 命令，或不装包直接在仓库根目录运行 `python3 -m wx_digest`。

仓库根目录自带面向 AI 编程助手（Claude Code / Codex / Cursor / Kimi Code 等）的 **`SKILL.md`**，可按 `skills` CLI 规范安装或放入 Agent 的 skills 目录，让 Agent 自动掌握命令用法、密钥来源与「看图写总结」的核对纪律。

> 如果用了非 editable 的 `pip install .` 且图片出现 wxgf，请用环境变量 `WXDAT_HELPER_DIR=/path/to/wx-digest/helper` 指向仓库里的 Go helper 目录，或用 `WXDAT_HELPER_BIN` 指定已编译的 `wxdat` 路径。

---

## 四、快速上手（最常用的 `digest`）

### 1. 先找群名和发言人 wxid（可选，直接传昵称也行）

```bash
wx-digest search 群名关键字
wx-digest rooms --keyword 群
wx-digest search 对方昵称
```

### 2. 一键生成某人「昨天全天 + 今天上午」图文底稿

```bash
wx-digest digest \
  --talker "示例群名称" \
  --sender "某群友昵称或备注" \
  --start yesterday \
  --end "today 12:00" \
  --out ./output/demo_digest
```

`--talker` 支持群名/备注/群名关键字/wxid，`--sender` 支持**备注、昵称、群名片（群昵称）、wxid**（非通讯录好友群成员按群名片也能命中）。

`--start` / `--end` 支持：
- `YYYY-MM-DD`（作为结束时间默认包含到当天 `23:59:59`）
- `"YYYY-MM-DD HH:MM"` 或 `"YYYY-MM-DD HH:MM:SS"`，以及 ISO-8601（如 `2026-12-20T08:30:00`）和 Unix 秒时间戳
- `today` / `yesterday` / `前天` / `大前天` / `今天` / `昨天`（可加时刻如 `"today 12:00"`）
- 自然日历周期：`上周`（上周一 `00:00` 到上周日 `23:59:59`）、`本周`、`上个月`、`本月`（`end` 默认包含期末最后一秒）
- 相对时长与偏移：`30m` / `24h` / `7d` / `2w` / `1mo`、`3天前` / `2小时前` / `10分钟前` / `2周前`
- `--start` 默认 `yesterday`，`--end` 默认 `today`（即默认拉昨天+今天）
- 其他常用参数：`--no-thumbs`（不要缩略图，只要原图/高清图）、`--context-count 4`（每条前后各带几条上下文）、`--context-all`（所有消息都展开上下文）、`--keyword`（按正文关键词过滤目标发言）。

不传 `--sender` 则导出该群时间范围内的**全体成员**图文。

如果本机没有 chatlog 配置文件，显式指定微信账号目录与数据库密钥即可独立运行（首次自动解密数据库子集到本地镜像缓存）：

```bash
WX_DIGEST_DB_KEY="<64位hex数据库密钥>" wx-digest \
  --data-dir "/path/to/xwechat_files/<账号目录>" \
  --aes-key <16字符或32位hex图片密钥> --xor-key 0x18 \
  digest --talker "示例群名称" --sender "某群友昵称" --start yesterday --out ./output/demo_digest
```

### 3. 导出后直接调大模型看图写总结

```bash
export WX_DIGEST_LLM_BASE_URL="https://api.openai.com/v1"
export WX_DIGEST_LLM_API_KEY="sk-你的密钥"
export WX_DIGEST_LLM_MODEL="支持看图的模型名"

wx-digest digest \
  --talker "示例群名称" \
  --sender "某群友昵称" \
  --start yesterday --end "today 12:00" \
  --out ./output/demo_digest \
  --summarize
```

如果已经导出过、想换模型/提示词重新总结（**不会重新解密图片**）：

```bash
wx-digest summarize --dir ./output/demo_digest --prompt "重点提炼其中的半导体与机器人观点" \
  --llm-base-url "https://api.openai.com/v1" --llm-model "模型名"
# API Key 用环境变量 WX_DIGEST_LLM_API_KEY 传入，避免留在 shell history
```

如果希望直接复用本机 chatlog 里已配好的 `llm_*` 参数，**显式加** `--use-chatlog-llm` 即可（默认绝不会去读它的 `llm_api_key`）。若 Base URL 形如 `https://api.minimaxi.com/anthropic`，`--llm-api-format auto` 会自动走 Anthropic `/v1/messages` 协议；模型本身需具备图片理解能力才能提取图片内容。

### 4. 用 AI 编程助手（Kimi Code / Claude Code / Codex）看本地图片写总结

不配置任何 API Key 时，也可以让支持看图的工具型 Agent 直接读 `output/demo_digest/`：
> “读取这个目录的 `timeline.md` 和 `images/` 下的图片，按本人原创观点与转发资料分开汇总，图片里的核心数字也要提取，把结果写到 `summary.md`。”

### 5. 通过原生 MCP Server 接入客户端

`wx-digest mcp` 启动纯标准库 stdio MCP Server（不依赖 Node/Rust/额外包）：

```bash
# 打印可直接合并到 Claude Desktop / Claude Code / Cursor 配置的 JSON
wx-digest mcp --print-config

# 也可以手动指定数据源路径（全局参数放前放后均可）
wx-digest --data-dir "/path/to/xwechat_files/<账号>" mcp

# 可选隐私模式：向客户端返回文本前把 wxid_* 替换为会话内稳定化名；--max-bytes 调字节预算（默认 256 KiB）
wx-digest mcp --strip-wxid --max-bytes 131072
```

示例 MCP 配置（若已 `pip install` 可直接用 `"command": "wx-digest", "args": ["mcp"]`）：

```json
{
  "mcpServers": {
    "wx-digest": {
      "command": "/path/to/wx-digest/.venv/bin/python",
      "args": ["-m", "wx_digest", "mcp"]
    }
  }
}
```

内置 **6 个离线本地工具**（全部声明 `destructiveHint: false`；不修改微信源数据、不联网。前 4 个查询/看图工具 `readOnlyHint: true`，后 2 个向指定 `out_dir` 写入结果文件的工具如实标注 `readOnlyHint: false`）：

| 工具 | 作用 | `readOnlyHint` |
|---|---|---|
| `wx_digest_search` | 按关键词搜索联系人与群聊 | `true` |
| `wx_digest_rooms` | 列出群聊 ID 与群名（支持关键词过滤） | `true` |
| `wx_digest_history` | 查询消息记录，支持 `sender`/`keyword`/`latest` 倒序、`offset`/`next_offset`/`has_more` 游标翻页与字节预算截断 | `true` |
| `wx_digest_view_image` | 传 `talker` + `local_id`（或 `server_id`），**直接返回 MCP 原生 `image` 图片块**（`wxgf` 已转 JPG、长图自动压缩切片），视觉模型可直接看图 | `true` |
| `wx_digest_export_images` | 批量导出时间段内图片到本地目录（写入图片文件）并返回画质/状态清单 | `false` |
| `wx_digest_digest` | 在本地目录生成完整图文底稿（写入 `timeline.md`/`report.md`/`images/` 等），返回统计与文件路径 | `false` |

MCP 模式下工具**永不自动调用 LLM**（不上传数据到任何外部服务）、**永不执行进程内存扫描**；stdout 只输出 JSON-RPC 协议帧，日志与内部 `print` 全部与协议流隔离。字节预算按最终 result 真实线上字节数计算；遇到单条消息本身就超预算时自动截断该条文本字段并标记 `itemTruncated`，**保证 `next_offset` 严格前进不空转死循环**。`--strip-wxid` 同时覆盖正常响应和错误响应文本。

---

## 五、输出目录说明

`digest` 在 `--out` 下生成（项目 `.gitignore` 已忽略 `output/`）：

| 文件 / 目录 | 内容 |
|---|---|
| `report.md` | 主报告。未跑 LLM 时是「链接/文件/合并转发清单 + 完整图文时间线」底稿；跑过 `summarize` 后变为「AI 最终摘要 + 完整图文时间线附录」 |
| `summary.md` | 仅运行过 LLM 总结后生成，纯最终汇总正文 |
| `timeline.md` | 按时间顺序穿插的完整图文时间线，带 `[M001]` 锚点编号、原图/缩略图标注、折叠的周边上下文 |
| `messages.json` | 结构化消息数组（含 `sender`(wxid)、`senderName`（备注 > 群名片 > 昵称）、非空时的 `groupNickname`、`imageFile`、`imageQuality`、`quote`、`url`、`items`、`context` 等字段） |
| `messages.txt` | 纯文本时间线，方便 grep 和快速浏览 |
| `manifest.json` | 元数据与统计（数量、画质分布、同秒集中时间簇等）；若多库模式下有分片缺密钥未纳入，会列出 `unknownShards` 数组并在 `timeline.md` 顶部明示 |
| `extracted_lists.json` | 单独汇总的链接、文件卡片、合并转发子项列表 |
| `images/` | 解密后的 JPG/PNG 成品图片，及 `images/index.json`（图片与磁盘原始 `.dat` 的对应关系、质量、serverId/localId） |
| `summary_batches.md` / `llm_info.json` | 仅跑 LLM 后生成：分批中间笔记（便于溯源核对）与非敏感的模型信息（**不含 API Key**） |

---

## 六、底层子命令

保留并解耦了原工具箱的全部原子能力：

```bash
# 推导/验证图片密钥（结果缓存在 ~/.cache/wx-digest/img_keys.json）
wx-digest keygen
wx-digest keygen --recompute

# 仅导文字/卡片简写（TXT/JSON）
wx-digest export-chat --talker "群名" --sender "昵称" --start 2026-01-01 --end 2026-01-31 --format both --out ./output/chat

# 仅导某人图片并解密成 JPG
wx-digest export-images --talker "群名" --sender "昵称" --start 2026-01-01 --end 2026-01-31 --out ./output/pics --flat

# 直接批量解密已有的 .dat 文件或目录
wx-digest decrypt-dat /path/to/Img --out ./output/dec_dat --include-thumbs

# 单独把 SQLCipher 4 数据库解密成明文 SQLite 文件（自动合并已提交 WAL）
wx-digest --db-key <64位hex> decrypt-db /path/to/contact.db --out ./output/contact_plain.db
# 可选显式指定 WAL 文件（默认自动找 <input>-wal）：
wx-digest --db-key <64位hex> decrypt-db /path/to/contact.db --wal /path/to/contact.db-wal --out ./output/contact_plain.db
# 批量导出整个 db_storage 目录下所有 .db（目录模式导出全部 .db，不只是 wx-digest 所需子集）：
WX_DIGEST_DB_KEY="<64位hex>" wx-digest decrypt-db /path/to/db_storage --out ./output/plain_dbs

# 多库不同密钥：传 JSON 密钥映射文件（兼容 wx-cli all_keys.json）解密或建镜像
wx-digest --db-keys-file /path/to/all_keys.json decrypt-db /path/to/db_storage --out ./output/plain_dbs
```

`decrypt-dat` 除 `V4Format1/2` 外也支持无 15 字节头的 legacy 单字节 XOR `.dat` 自动解包（含 webp/bmp 格式识别）。

高级场景如果已经有图片密钥，也可以跳过 `kvcomm` 推导：`--aes-key <16字符或32位hex> --xor-key 0x18`。**全局参数（`--db-dir`、`--data-dir`、`--db-key`、`--db-keys-file`、`--aes-key` 等）放在子命令名前面或后面均可**（`--key=value` 写法也支持），推荐统一放在子命令前保持清晰：

```bash
wx-digest --aes-key 30313233343536373839616263646566 --xor-key 0x18 decrypt-dat /path/a.dat --out ./output/dec
# 下面这种放在子命令后面也能正确解析：
wx-digest decrypt-dat /path/a.dat --out ./output/dec --aes-key 30313233343536373839616263646566 --xor-key 0x18
```

---

## 七、隐私与安全说明

- **只读源数据**：加密源库只用 Python 裸读字节做页解密，不交给 SQLite 打开，绝不触碰源 `-wal`/`-shm`；明文库连接均为 `mode=ro` 并开启 `query_only`（明文库导出用 SQLite backup API 读取一致快照）。`~/.wx-cli/all_keys.json` 与 chatlog 配置也只读不改写。解密后的数据库镜像、图片和报告只写到本地缓存目录或 `--out` 指定目录。
- **密钥与镜像本地保护**：数据库密钥只用于本地派生页密钥（不写日志、不进 manifest，manifest 只存 SHA-256 指纹）；镜像缓存目录权限 `0700`、文件 `0600`、临时文件校验后原子替换落盘。镜像同步期间同时校验源 `.db` 和 `-wal` 的前后 `(size, mtime_ns)`，有并发写入自动重试。图片密钥缓存写入 `~/.cache/wx-digest/img_keys.json`（`0600`）。不要把镜像缓存、密钥文件或 `.env` 复制进仓库目录或提交进 git；不再需要时可手动删除 `~/.cache/wx-digest/db_mirror/`。
- **远程上传边界**：默认 `digest`（不带 `--summarize`）、`decrypt-*`、`export-*` 和 **全部 MCP 工具**完全不联网。只有显式运行 `summarize` / 加 `--summarize` 时，所选消息文本和图片才会发给你指定的大模型服务；请确认你信任该服务再开启。
- **.gitignore**：已忽略数据库文件（`*.db*`）、`.dat`、`.wxgf`、`output/`、`.env`、`*keys*.json` 和编译产物 `bin/wxdat`，避免误把私人数据或密钥推到远端仓库。推送前仍建议跑一下 `git status` 人工确认。

---

## 八、开发与测试

```bash
make test
```

测试完全本地运行（`make test` 开启 `-W error::ResourceWarning` 严格检查，并通过临时 `HOME` 隔离确保不读取真实 `~/.wx-cli` 或 `~/.chatlog`）：
- 基础链路：合成 `.dat`（真实 AES-ECB 加密 + XOR 尾段）与临时 SQLite 库验证图文穿插、缩略图回退、合并转发解析、上下文截取、长图切片，以及 OpenAI/Anthropic 双协议请求格式（本地 `127.0.0.1` mock HTTP 服务）。
- 数据库与镜像（`test_db_crypto.py` / `test_db_source.py`）：用合成密钥和 `SQLITE_FCNTL_RESERVE_BYTES=80` 构造 SQLCipher 4 加密库与 WAL，覆盖已提交/未提交事务、checksum 损坏、错误密钥、**仅 WAL 变化时的增量刷新（不触发全量解密、重放幂等、稳定性围栏重试）**、多库密钥环、`all_keys.json` 只读复用、部分分片未知密钥降级（清理过期镜像 + `unknownShards` 上报）与显式错 `--db-key` 严格报错。
- 图片与身份（`test_image_store.py` / `test_identity_time.py`）：覆盖 `packed_info` MD5、`hardlink.db` 与 `<md5(chat)>` 精确路径定位（同尺寸诱饵不误配、精确命中零目录遍历）、`wxgf` 转换失败保护、legacy XOR、群名片 protobuf 解析与非好友按群名片提取、未命名群标题回退、转义 `recorditem` 解析、自然语言/相对时间与全局参数位置归一化。
- MCP（`test_mcp.py`）：覆盖 JSON-RPC 生命周期、双帧格式解析、分页与字节预算截断、`--strip-wxid` 脱敏、原生 `image` 块返回、MCP 永不调 LLM 校验，以及真实子进程 stdio 通信与干净退出。CI 拆成两个独立 workflow：
- `.github/workflows/test.yml`（`Tests`）：每次 push/PR 在 `ubuntu-latest`（Python 3.12，秒级分配 runner，单测均为合成数据与跨平台 SQLite 接口）上自动执行 `make build-helper` 与 `make test`；
- `.github/workflows/macos-test.yml`（`Tests (macOS)`）：**仅在 Actions 页面手动点击 `Run workflow` 时触发**，在 `macos-latest` 上跑真 macOS 测试（不参与 push 自动触发，因此日常 push 的运行记录里只有全绿的 job，不会出现灰掉的 `Skipped` job；当前 GitHub macOS ARM64 runner 容量紧张，手动跑若排队超时可重试或在本机跑 `make test`）。

本地运行测试时 `make test` 会自动优先使用仓库内 `.venv/bin/python`（不存在时才回退系统 `python3`），不激活虚拟环境也能直接跑。

## 代码来源与致谢

- Python 图片密钥推导与 `.dat` 解析逻辑抽取自本机 chatlog 项目的 `scripts/wechat-toolkit/wx_toolkit.py`，并做了路径/缓存解耦、时间解析与卡片解析增强。
- `wx_digest/db_crypto.py` 的 SQLCipher 4 页布局（4096 页 / 80 字节 reserve / PBKDF2-HMAC-SHA512 / salt ^ 0x3a 的 MAC 密钥派生 / HMAC-SHA512 规则）、WAL 校验链与已提交前缀回放、解密后文件头修补参考并移植自 [WeFlow](https://github.com/334456777/WeFlow) 的 `crates/weflow-native/src/sqlcipher.rs`（WeFlow 根仓库为 Unlicense / 公共领域）。未使用 WeFlow 的进程断点/钩子取钥模块。
- `helper/internal/wxgf/wxgf.go` 来自 chatlog 项目（`github.com/sjzar/chatlog`，Apache-2.0 许可证）的 `pkg/util/dat2img/wxgf.go`（仅将包名从 `dat2img` 改为 `wxgf`；微信 wxgf 容器拆包与 HEVC 解码封装，底层调用外部 `ffmpeg` 与 `github.com/Eyevinn/mp4ff`），上游注释中提及 `tujiaw/wechat_dat_to_image` 与 `LC044/WeChatMsg` 作格式背景参考。完整第三方来源与随附许可证声明见 [`NOTICE`](./NOTICE)。

## 许可证

本项目以 **Apache License 2.0** 开源（见根目录 [`LICENSE`](./LICENSE) 与 [`NOTICE`](./NOTICE)）：

- 你可以自由使用、修改、再分发（含商业用途），但需保留 `LICENSE` 与 `NOTICE` 中的版权和第三方声明。
- `helper/internal/wxgf/wxgf.go` 派生自 Apache-2.0 的 `sjzar/chatlog`（`wxgf.go` 头部已按 Apache-2.0 第 4 节注明修改）；`wx_digest/db_crypto.py` 页解密参数与 WAL 规则参考自 Unlicense（公共领域）的 WeFlow `sqlcipher.rs`，不含任何 CC BY-NC-SA 取钥代码。
- 编译 Go 助手 `bin/wxdat` 时会链接 MIT 许可的 `Eyevinn/mp4ff` 与 BSD-3-Clause 许可的 `google/uuid`，其许可证全文已收录在 `NOTICE` 中（对外分发编译好的 `bin/wxdat` 时请一并附带 `LICENSE` 与 `NOTICE`）。
- 本仓库不包含任何微信数据库、密钥、图片或聊天记录；本工具仅供学习和研究，用于只读解析**你自己的**本地数据，请遵守相关法律法规及各平台服务条款。
