# AGENTS.md

macOS 微信 4.x 本地聊天与图片按人提取工具（`wx-digest`）。核心零第三方强依赖（Python 标准库），可选 Pillow / pycryptodome / zstandard。

## 布局与模块边界

- `wx_digest/db_crypto.py`：SQLCipher 4（微信 4.x / WCDB）页密码学实现（PBKDF2-HMAC-SHA512 + AES-256-CBC + HMAC-SHA512）、已提交 WAL 校验回放、文件头修补与单库原子落盘。移植自 WeFlow `sqlcipher.rs`（Unlicense），不含也不引入其 CC BY-NC-SA 的进程 hook 取钥代码。
- `wx_digest/db_source.py`：数据库来源与镜像策略拥有者——chatlog 配置发现、`--db-key`/环境变量/配置的密钥解析、明文镜像与加密源选择、镜像缓存布局（`ensure_db_mirror` / `needed_mirror_relpath`）、`DbKeyMissingError` / `DbKeyRejectedError` 区分，以及只读 SQLite 打开。
- `wx_digest/messages.py`：消息存储与身份解析——联系人与群聊加载、返回结构化结果的 `resolve_entity`（不在查找内退出进程）、时间解析、zstd/消息内容格式化与统一分片查询 `query_messages`。
- `wx_digest/image_keys.py`：图片 AES/XOR 密钥推导与校验——kvcomm 候选、`ImageKey` 值（AES 字节 + xor）、hardlink MD5 校验、缓存（`0600`）、记忆扫描兜底适配；调用方不再解析宽 dict。
- `wx_digest/image_store.py`：V4Format2 `.dat` 解密、磁盘 `.dat` 索引与定位、`wxgf` 转换助手调用，以及 `digest` / `export-images` / `decrypt-dat` 共用的图片输出生命周期；返回结构化条目，不泄漏 `raw_wxgf` 中间态。
- `wx_digest/bundle.py`：digest 输出目录契约（`manifest.json` / `messages.json` / `timeline.md` / `report.md` 等）、时间线与质量标签渲染、统一周边上下文可见性规则、LLM 摘要拼接。
- `wx_digest/digest.py`：一键 `digest` 编排——`(create_time, local_id)` 顺序、目标过滤、图片关联、周边上下文、时间簇统计；渲染/落盘委托给 `bundle.py`。
- `wx_digest/llm.py`：可选多模态总结（OpenAI 与 Anthropic 协议，stdlib `urllib` 实现），默认不开启；密钥绝不写入日志或输出文件。
- `wx_digest/commands.py`：`search`、`rooms`、`keygen`、`export-chat`、`export-images`、`decrypt-dat`、`decrypt-db` 子命令及其选项定义，核心函数接收显式参数。
- `wx_digest/cli.py` / `wx_digest/options.py` / `wx_digest/console.py`：唯一 argparse 组合根（全局参数在子命令前解析、解析错误退出码 3 呈现）、`GlobalOptions` 与 stderr 日志助手。
- `helper/`：独立 Go module（`wxdat-helper`），把 `wxgf` 转 JPG/PNG（依赖 `mp4ff`、`uuid` 与外部 `ffmpeg`）；产物 `bin/wxdat` 不入库。
- `tests/`：`unittest` 测试，全部使用合成数据和临时 SQLite，不读真实用户目录、不访问外部网络（LLM 用 `127.0.0.1` mock）。

## 常用命令

- 测试：`make test`（或 `python3 -W error::ResourceWarning -m unittest discover -s tests -v`）
- 编译图片转换器：`make build-helper`（运行期找不到 `bin/wxdat` 也会自动编译）
- 本地试运行（输出到 `./output/`，已 gitignore）：`python3 -m wx_digest --help`

## 约束

- 源数据只读：源 SQLite 连接保持 `mode=ro` + `PRAGMA query_only=ON`（明文库复制用 backup API）；不改写微信原始目录，也不触碰源 `-wal`。
- 数据库镜像：只镜像 wx-digest 查询所需的库子集（`db_source.needed_mirror_relpath`），目录权限 `0700`、文件与 manifest `0600`；显式给错 `--db-key` 时必须直接报 HMAC/密钥错误（`DbKeyRejectedError`），禁止静默回退到其他镜像掩盖错误。
- 隐私红线：严禁打印或记录数据库密钥（`data_key` / `--db-key`）；严禁把真实 API Key、图片 AES/XOR 密钥、真实聊天库、解密图片或私人输出提交入库；测试夹具只用虚构密钥与数据。
- 离线优先：任何默认提取路径不得联网；联网只能发生在用户显式触发 `summarize` / `--summarize` 时。

## Agent skills

### Issue tracker

Issues live in GitHub Issues for `lululu811/wx-digest` (via the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Five canonical labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` + `docs/adr/` at repo root). See `docs/agents/domain.md`.
