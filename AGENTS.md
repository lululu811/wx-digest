# AGENTS.md

macOS 微信 4.x 本地聊天与图片按人提取工具（`wx-digest`）。核心零第三方强依赖（Python 标准库），可选 Pillow / pycryptodome / zstandard。

## 布局与模块边界

- `wx_digest/db_crypto.py`：SQLCipher 4（微信 4.x / WCDB）页密码学实现（PBKDF2-HMAC-SHA512 + AES-256-CBC + HMAC-SHA512）、已提交 WAL 校验回放、基于已有明文副本的 WAL 增量回放（`refresh_plain_with_wal`）、密钥页 1 HMAC 预检（`verify_db_key`）、文件头修补与单库原子落盘（前后同时校验 `.db` 与 `-wal` 稳定性围栏）。移植自 WeFlow `sqlcipher.rs`（Unlicense），不含也不引入其 CC BY-NC-SA 的进程 hook 取钥代码。
- `wx_digest/db_source.py`：数据库来源、密钥环与镜像策略拥有者——chatlog 配置发现、`KeyRing`（`--db-key`/环境变量/配置的默认密钥 + `--db-keys-file`/只读自动 `~/.wx-cli/all_keys.json` 的按库密钥映射）、明文镜像与加密源选择、WAL 增量镜像缓存（`ensure_db_mirror` / `needed_mirror_relpath` / `read_mirror_info`）、`DbKeyMissingError` / `DbKeyRejectedError` 区分，以及只读 SQLite 打开。
- `wx_digest/messages.py`：消息存储与身份解析——联系人与群聊加载（`SessionNoContactInfoTable` 未命名群标题回退）、`chat_room.ext_buffer`/`room_data` 群昵称解析（`load_group_nicknames`）、`resolve_entity` / `resolve_talker` / `resolve_sender_in_chat`（返回结构化结果，不在查找内退出进程）、自然语言与相对时间解析 `parse_time`、zstd/消息内容 XML 格式化与统一分片查询 `query_messages`。
- `wx_digest/image_keys.py`：图片 AES/XOR 密钥推导与校验——kvcomm 候选、`ImageKey` 值（AES 字节 + xor）、hardlink MD5 校验、缓存（`0600`）、记忆扫描兜底适配；调用方不再解析宽 dict。
- `wx_digest/image_store.py`：V4Format1/2 `.dat` 解密（`decrypt-dat` 额外支持 legacy XOR 自动识别）、精确资源定位（`packed_info` MD5 → `hardlink.db` `dir2id` 按 MD5 定向查询 / `<md5(chat)>` 目录约定，未命中再懒加载 size+mtime 兜底；严禁 `server_id=0` 跨行匹配）、`wxgf` 转换助手调用（未转成 JPG/PNG 的 wxgf 绝不作为可看图暴露），以及 `digest` / `export-images` / `decrypt-dat` 共用的图片输出生命周期（图片文件 `0600`；`message_resource.db` 未纳入镜像时图片降级为 `missing` 而非中断文字底稿）。
- `wx_digest/bundle.py`：digest 输出目录契约（`manifest.json` / `messages.json` / `timeline.md` / `report.md` 等）、时间线与质量标签渲染、统一周边上下文可见性规则、LLM 摘要拼接。
- `wx_digest/digest.py`：一键 `digest` 编排——`(create_time, local_id)` 顺序、目标过滤、图片关联、周边上下文、时间簇统计；渲染/落盘委托给 `bundle.py`。
- `wx_digest/llm.py`：可选多模态总结（OpenAI 与 Anthropic 协议，stdlib `urllib` 实现），默认不开启；密钥绝不写入日志或输出文件。
- `wx_digest/commands.py`：`search`、`rooms`、`keygen`、`export-chat`、`export-images`、`decrypt-dat`、`decrypt-db` 子命令及其选项定义，核心函数接收显式参数。
- `wx_digest/mcp.py`：纯标准库 MCP stdio Server（JSON-RPC 2.0，换行 JSON 与 `Content-Length` 双帧解析）与 `mcp` 子命令；6 个 `wx_digest_*` 本地工具（4 个查询/看图工具 `readOnlyHint=true`，`export_images`/`digest` 两个写本地输出目录的工具 `readOnlyHint=false`），字节预算按最终 result 线上字节数截断且游标严格前进（单条超限截断该条保证 `next_offset >= offset+1`），`--strip-wxid` 同时覆盖正常与错误响应，`view_image` 返回原生 `image` 块；stdout 只写协议帧，内部 `print` 全部重定向，永不调用 LLM、不上传数据或扫描进程内存。
- `wx_digest/cli.py` / `wx_digest/options.py` / `wx_digest/console.py`：唯一 argparse 组合根（`normalize_global_argv` 兼容全局参数放子命令前后，目标解析错误退出码 3 呈现）、`GlobalOptions` 与 stderr 日志助手。
- `helper/`：独立 Go module（`wxdat-helper`），把 `wxgf` 转 JPG/PNG（依赖 `mp4ff`、`uuid` 与外部 `ffmpeg`）；产物 `bin/wxdat` 不入库。
- `tests/`：`unittest` 测试，全部使用合成数据和临时 SQLite，不读真实用户目录、不访问外部网络（LLM 用 `127.0.0.1` mock）。

## 常用命令

- 测试：`make test`（或 `python3 -W error::ResourceWarning -m unittest discover -s tests -v`）
- 编译图片转换器：`make build-helper`（运行期找不到 `bin/wxdat` 也会自动编译）
- 本地试运行（输出到 `./output/`，已 gitignore）：`python3 -m wx_digest --help`

## 约束

- 源数据只读：源 SQLite 连接保持 `mode=ro` + `PRAGMA query_only=ON`（明文库复制用 backup API）；不改写微信原始目录，也不触碰源 `-wal`。
- 数据库镜像与密钥环：只镜像 wx-digest 查询所需的库子集（`db_source.needed_mirror_relpath`），目录权限 `0700`、文件与 manifest `0600`、解密图片 `0600`；严格矩阵：`KeyRing.candidates_for` 返回的 `strict` 为 True 时所有候选密钥 HMAC 失败即抛 `DbKeyRejectedError`（覆盖：显式 `--db-key`/`WX_DIGEST_DB_KEY` 且无 `--db-keys-file` 时的全部库；以及 `--db-keys-file` 显式映射条目在所有候选含默认密钥兜底都失败时），禁止静默回退掩盖错误。非严格分片（自动 `~/.wx-cli/all_keys.json` 条目、给了 `--db-keys-file` 但未列在其中的回退分片）缺密钥可降级跳过，但**必须删除镜像目录里该分片的旧文件**防止读到陈旧快照，并写入 `.manifest.json` 的 `unknown_shards` 与产物 `manifest.json` 的 `unknownShards`（在 `timeline.md` 明示）；`contact.db` 或全部 `message_*` 分片密钥失败时必须报错并清理旧文件，绝不产出静默残缺镜像。`tests/__init__.py` 在测试包导入时全局隔离临时 `HOME` 并清除宿主 `WX_DIGEST_*`/`XDG_CACHE_HOME`/API Key 环境变量；端到端测试还应显式传临时 `--chatlog-home`，绝不读取真实用户目录。
- 隐私红线：严禁打印或记录数据库密钥（`data_key` / `--db-key`）；严禁把真实 API Key、图片 AES/XOR 密钥、真实聊天库、解密图片或私人输出提交入库；测试夹具只用虚构密钥与数据。
- 离线优先：任何默认提取路径不得联网；联网只能发生在用户显式触发 `summarize` / `--summarize` 时。
- 许可证与来源声明：项目以 **Apache-2.0** 开源（根目录 `LICENSE`），第三方来源与依赖许可证全文集中在 `NOTICE`。严禁引入 CC BY-NC-SA 或其他非商业限制条款代码；新增/更新第三方来源代码时须确认许可证兼容、在修改过的来源文件头部注明修改内容（Apache-2.0 第 4 节）并同步更新 `NOTICE` 与 `pyproject.toml` 的 `license-files`。

## Agent skills

### Issue tracker

Issues live in GitHub Issues for `lululu811/wx-digest` (via the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Five canonical labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` + `docs/adr/` at repo root). See `docs/agents/domain.md`.
