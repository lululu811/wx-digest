# AGENTS.md

macOS 微信 4.x 本地聊天与图片按人提取工具（`wx-digest`）。核心零第三方强依赖（Python 标准库），可选 Pillow / pycryptodome / zstandard。

## 布局与模块边界

- `wx_digest/db_crypto.py`：SQLCipher 4（微信 4.x / WCDB）页解密（PBKDF2-HMAC-SHA512 + AES-256-CBC + HMAC-SHA512）、已提交 WAL 校验回放、文件头修补、原子落盘与按需增量本地镜像（`ensure_db_mirror`）。移植自 WeFlow `sqlcipher.rs`（Unlicense），不含也不引入其 CC BY-NC-SA 的进程 hook 取钥代码。
- `wx_digest/toolkit.py`：底层能力（`resolve_db_key` / `resolve_db_dir` 密钥与镜像目录解析、联系人/群解析、SQLite 只读查询、V4Format2 `.dat` AES-ECB+XOR 解密、kvcomm 图片密钥推导与 MD5 校验、wxgf 调用、基础导出与 `decrypt-db` 子命令）。
- `wx_digest/digest.py`：一键 `digest` 流程——`(create_time, local_id)` 严格穿插、图片关联解密、引用/链接/合并转发展开、周边上下文、时间簇异常、Markdown/JSON/TXT 输出。
- `wx_digest/llm.py`：可选多模态总结（OpenAI 与 Anthropic 协议，stdlib `urllib` 实现），默认不开启；密钥绝不写入日志或输出文件。
- `wx_digest/cli.py`：argparse 入口；全局参数（`--db-dir`、`--data-dir`、`--aes-key` 等）在子命令前解析。
- `helper/`：独立 Go module（`wxdat-helper`），把 `wxgf` 转 JPG/PNG（依赖 `mp4ff`、`uuid` 与外部 `ffmpeg`）；产物 `bin/wxdat` 不入库。
- `tests/`：`unittest` 测试，全部使用合成数据和临时 SQLite，不读真实用户目录、不访问外部网络（LLM 用 `127.0.0.1` mock）。

## 常用命令

- 测试：`make test`（或 `python3 -W error::ResourceWarning -m unittest discover -s tests -v`）
- 编译图片转换器：`make build-helper`（运行期找不到 `bin/wxdat` 也会自动编译）
- 本地试运行（输出到 `./output/`，已 gitignore）：`python3 -m wx_digest --help`

## 约束

- 源数据只读：源 SQLite 连接保持 `mode=ro` + `PRAGMA query_only=ON`（明文库复制用 backup API）；不改写微信原始目录，也不触碰源 `-wal`。
- 数据库镜像：只镜像 wx-digest 查询所需的库子集（`needed_mirror_relpath`），目录权限 `0700`、文件与 manifest `0600`；显式给错 `--db-key` 时必须直接报 HMAC/密钥错误，禁止静默回退到其他镜像掩盖错误。
- 隐私红线：严禁打印或记录数据库密钥（`data_key` / `--db-key`）；严禁把真实 API Key、图片 AES/XOR 密钥、真实聊天库、解密图片或私人输出提交入库；测试夹具只用虚构密钥与数据。
- 离线优先：任何默认提取路径不得联网；联网只能发生在用户显式触发 `summarize` / `--summarize` 时。
