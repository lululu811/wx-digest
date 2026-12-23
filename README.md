# wx-digest

macOS 微信 4.x 本地聊天「按人图文提取 + 汇总」独立工具箱。支持一键把某个群里（或私聊中）某个人在一段时间内发的**文字、图片、引用回复、链接卡片、小程序、合并转发文件清单**抽出来，连同**解密后的图片**按原始顺序穿插排好，自动补充周边上下文，并可选调用多模态大模型逐批看图生成最终汇总报告。

> 适用平台：**macOS + 微信 4.x**（`.dat` 文件头 `07 08 56 32`，图片容器常为微信私有 `wxgf`）。
> 本仓库只包含代码和文档，不包含任何微信数据库、图片、密钥或聊天记录。

---

## 一、它能做什么

- **一键 `digest` 流程**：
  - 支持按群名 / 群 ID / 昵称 / 备注定位群与发言人（自动处理模糊匹配多候选）。
  - 文字与图片严格按 SQLite 的 `(create_time, local_id)` 顺序穿插，避免同秒消息图文错位。
  - 自动解密微信 `V4Format2` `.dat` 图片（纯 Python AES-ECB + XOR），`wxgf` 自动调用内置 Go 转换器 + `ffmpeg` 转标准 JPG。
  - 自动区分**原图 / 高清图 / 缩略图 / 本地未下载**（原图没点开过的图片只有 `_t.dat` 缩略图，报告里会明确标出）。
  - 引用回复展开被引用原文；链接卡片提取真实 URL；合并转发卡片展开里面的 PDF/图片/文本清单。
  - 为短回复（如“对”“学不来”）自动附带前后其他群友发言作为上下文（标注清楚“非本人发言”）。
  - 自动检测同一秒大量消息集中入库的时间簇（通常是多端同步或批量转发，提醒读者参考图内原始时间）。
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
   - **数据库密钥来源（按优先级）**：全局参数 `--db-key <64位hex>` → 环境变量 `WX_DIGEST_DB_KEY` → 只读复用 `~/.chatlog/chatlog-server.json` 中已有的 `data_key`。密钥绝不打印到终端或写入报告。若以上都没有，且本机已有 chatlog 的明文镜像，会自动回退使用 chatlog 镜像。
   - **本地镜像缓存**：默认写入 `~/.cache/wx-digest/db_mirror/<账号目录名>-<源路径hash>/`（目录 `0700`、数据库与 manifest 文件 `0600`），可用 `--db-cache-dir` 或环境变量 `WX_DIGEST_DB_CACHE_DIR` 更改。镜像按源 `.db` / `-wal` 的 `(size, mtime_ns)` 与密钥指纹增量复用：首次解密后，后续查询只重解有变动的库（本机实测约 2.3GB 首次约 10 秒，二次复用约 2 秒）。副本文件头已修补为独立明文 SQLite，所有读取均为 `mode=ro` + `PRAGMA query_only=ON`。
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

`--start` / `--end` 支持：
- `YYYY-MM-DD`（作为结束时间默认包含到当天 `23:59:59`）
- `"YYYY-MM-DD HH:MM"` 或 `"YYYY-MM-DD HH:MM:SS"`
- `today` / `yesterday`（也支持 `今天` / `昨天`），可追加时刻如 `"today 12:00"`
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

---

## 五、输出目录说明

`digest` 在 `--out` 下生成（项目 `.gitignore` 已忽略 `output/`）：

| 文件 / 目录 | 内容 |
|---|---|
| `report.md` | 主报告。未跑 LLM 时是「链接/文件/合并转发清单 + 完整图文时间线」底稿；跑过 `summarize` 后变为「AI 最终摘要 + 完整图文时间线附录」 |
| `summary.md` | 仅运行过 LLM 总结后生成，纯最终汇总正文 |
| `timeline.md` | 按时间顺序穿插的完整图文时间线，带 `[M001]` 锚点编号、原图/缩略图标注、折叠的周边上下文 |
| `messages.json` | 结构化消息数组（含 `imageFile`、`imageQuality`、`quote`、`url`、`items`、`context` 等字段） |
| `messages.txt` | 纯文本时间线，方便 grep 和快速浏览 |
| `manifest.json` | 元数据与统计（数量、画质分布、同秒集中时间簇等） |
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
```

高级场景如果已经有图片密钥，也可以跳过 `kvcomm` 推导：`--aes-key <16字符或32位hex> --xor-key 0x18`。注意这类全局参数（含 `--db-dir`、`--data-dir` 等）按标准 argparse 规则要放在**子命令名前面**，例如：

```bash
wx-digest --aes-key 30313233343536373839616263646566 --xor-key 0x18 decrypt-dat /path/a.dat --out ./output/dec
```

---

## 七、隐私与安全说明

- **只读源数据**：所有源 SQLite 连接均为 `mode=ro` 并开启 `query_only`（明文库导出用 SQLite backup API 读取一致快照）；不会写入或修改微信 `xwechat_files` 原始目录。解密后的数据库镜像、图片和报告只写到本地缓存目录或 `--out` 指定目录。
- **密钥与镜像本地保护**：数据库密钥只用于本地派生页密钥（不写日志、不进 manifest）；镜像缓存目录权限 `0700`、文件 `0600`、原子替换落盘。图片密钥缓存写入 `~/.cache/wx-digest/img_keys.json`（`0600`）。不要把镜像缓存、密钥文件或 `.env` 复制进仓库目录或提交进 git；不再需要时可手动删除 `~/.cache/wx-digest/db_mirror/`。
- **远程上传边界**：默认 `digest`（不带 `--summarize`）完全不联网。只有显式运行 `summarize` / 加 `--summarize` 时，所选消息文本和图片才会发给你指定的大模型服务；请确认你信任该服务再开启。
- **.gitignore**：已忽略数据库文件（`*.db*`）、`.dat`、`.wxgf`、`output/`、`.env`、`*keys*.json` 和编译产物 `bin/wxdat`，避免误把私人数据或密钥推到远端仓库。推送前仍建议跑一下 `git status` 人工确认。

---

## 八、开发与测试

```bash
make test
```

测试完全本地运行：使用运行时生成的合成 `.dat`（真实 AES-ECB 加密 + XOR 尾段）和临时 SQLite 库验证图文穿插、缩略图回退、合并转发解析、上下文截取、长图切片和 OpenAI/Anthropic 双协议请求格式（用本地 `127.0.0.1` mock HTTP 服务接收请求）；`tests/test_db_crypto.py` 额外用合成密钥和 `SQLITE_FCNTL_RESERVE_BYTES=80` 构造 SQLCipher 4 加密库与 WAL（含已提交/未提交事务、checksum 损坏、错误密钥、增量镜像缓存），不访问外部网络、不读真实用户目录。

## 代码来源与致谢

- Python 图片密钥推导与 `.dat` 解析逻辑抽取自本机 chatlog 项目的 `scripts/wechat-toolkit/wx_toolkit.py`，并做了路径/缓存解耦、时间解析与卡片解析增强。
- `wx_digest/db_crypto.py` 的 SQLCipher 4 页布局（4096 页 / 80 字节 reserve / PBKDF2-HMAC-SHA512 / salt ^ 0x3a 的 MAC 密钥派生 / HMAC-SHA512 规则）、WAL 校验链与已提交前缀回放、解密后文件头修补参考并移植自 [WeFlow](https://github.com/334456777/WeFlow) 的 `crates/weflow-native/src/sqlcipher.rs`（WeFlow 根仓库为 Unlicense / 公共领域）。未使用 WeFlow 的进程断点/钩子取钥模块。
- `helper/internal/wxgf/wxgf.go` 来自同项目 `pkg/util/dat2img/wxgf.go`（微信 wxgf 容器拆包与 HEVC 解码封装，底层调用 `ffmpeg` 与 `github.com/Eyevinn/mp4ff`），注释中参考了 `tujiaw/wechat_dat_to_image` 与 `LC044/WeChatMsg`。
