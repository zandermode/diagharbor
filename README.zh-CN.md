# DiagHarbor（诊断港）

**所有诊断，一个工作台。**

[English](README.md) | **简体中文**

[![CI](https://github.com/zandermode/diagharbor/actions/workflows/ci.yml/badge.svg)](https://github.com/zandermode/diagharbor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zandermode/diagharbor?sort=semver)](https://github.com/zandermode/diagharbor/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

DiagHarbor 是一个通用、与格式无关、隐私优先的支持包（support bundle）取证工作台。它可以从多种来源导入诊断包，将其归一化为统一的认知型中间表示（IR），然后对证据进行浏览、搜索、关联、对比、验证、脱敏和报告——**全部在你自己的机器上完成**。

它不是日志查看器，也不是监控工具，而是面向支持工程师、SRE、平台团队和事件响应人员的证据工作台，用于处理来自客户、现场工程师和生产主机的诊断包。

> 状态：**v0.9.0 — 团队基础设施（自建诊断中心、团队权限、诊断包管理与故障分析）。** v0.9.0 实现了产品路线图的第四阶段：`diag-center` crate 与 `diagharbor-center` 自建服务器（HTTP API v1：健康检查、成员管理、诊断包上传/列表/详情/报告/时间线/搜索/下载/删除以及多包 `analyze`；Bearer 令牌仅以 SHA-256 哈希存储；角色 `admin`/`member`/`viewer`）、`diag-harbor center ...` 客户端命令以及 [docs/CENTER.md](docs/CENTER.md)。v0.8.0 实现了产品路线图的第三阶段：`diag-issue` crate 与 `diag-harbor issue` 命令（脱敏问题单草稿、通过 GitHub/GitLab/Jira HTTP API 创建问题单且令牌仅来自环境变量、`--collect` 一键采集打包）、`diagharbor::issue` 门面以及 [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)。v0.7.0 实现了产品路线图的第二阶段：版本化的[格式规范](docs/SPECIFICATION.md)（可通过 `diag-harbor spec` 与 `diag-harbor schema` 查看）、DiagHarbor 采集包的 JSON Schema（`schemas/collection.schema.json`）、面向插件的 WebAssembly 客户端 SDK（`diag-plugin-sdk`）及参考插件（`diag-plugin-example`，示例 Acme WASM 胶囊格式）、`plugin-verify` 与 `--require-plugin-signature` 策略，以及稳定的开发者 API 门面 crate [`diagharbor`](docs/DEVELOPER_API.md)（打开、搜索、时间线、对比、合并、报告、采集）。v0.6.0 实现了产品路线图的第一阶段：`diag-harbor collect` 只读采集本地系统信息（主机/操作系统、硬件、进程、网络接口、DNS），可选日志尾部（`--log`、`--system-logs`），并写出 DiagHarbor 采集包（目录或 `.zip`），默认脱敏（`--no-redact` 可关闭）；新的 `diagharbor-collect` 适配器可将采集包重新导入统一 IR，桌面端适配器列表与徽章也已识别它。v0.5.3 将 macOS 的 CI 与 Release 任务迁移到 Intel `macos-15-intel` runner，并构建通用（`x86_64` + `arm64`）macOS 应用/dmg，避免 GitHub 托管 arm64 runner 容量不足导致 v0.5.0–v0.5.2 的 macOS 任务被取消；应用代码与 0.5.0 相同。v0.5.2 为 Linux 端到端测试解析 `/usr/bin/WebKitWebDriver`（tauri-driver 需要路径而非裸命令名）；应用代码与 0.5.0 相同。 v0.5.0 将简体中文语言包从桌面界面扩展到 Rust 后端与 CLI：桌面后端在展示边界本地化 API 错误、适配器显示名称、内置发现项的标题/描述、限制说明、备注、源检查细节与导入进度，而规范 IR、SQLite 数据与 JSON 键仍保持英文；前端在启动和每次切换语言时同步后端语言。`diag-harbor --lang zh-CN`（或 `DIAGHARBOR_LANG=zh-CN`）可本地化所有命令的 `--help`、人类可读文本输出、详细日志与 CLI 自身错误信息，`--json` 仍保留稳定的英文键。中文词典改为按需加载的独立 chunk，英文用户不再下载它。CI 在 Windows、Linux、macOS 上运行无界面的桌面 `--smoke-test`，并新增在 `xvfb` 下驱动真实 Tauri 应用的 Linux GUI 端到端任务；桌面包元数据（`package.json`、`package-lock.json`、`tauri.conf.json`）统一为 0.5.0。v0.4.x 引入了可切换的简体中文桌面界面、独立的[英文版](README.md)与中文版 README、项目徽章与页面按需加载。自 v0.1.0 起已实现：沙箱化 WebAssembly 插件运行时（`diag-adapter-wasm`、CLI `--plugin`、桌面设置页）与可选的分离式插件签名；CLI 与桌面端通过终止辅助运行进程强制执行 30 秒墙钟截止时间；AES 加密 ZIP（AE-1/AE-2）与 AES-256 加密 7z（含加密文件头）；不可移植条目名的百分号编码；加密签名密钥文件（Argon2id + AES-256-GCM）与桌面端密钥生成/签名/本地固定可信公钥；基于内容哈希的诊断包更新检测；报告模板与品牌信息；Ed25519 签名清单；跨主机合并（`diag-merge`）；声明式分析笔记本（`diag-notebook`）；内存中的嵌套归档检查（ZIP/7z/TAR/GZ/XZ）；SUSE `supportconfig` 适配器；`proptest` 属性测试；`fuzz/` 下的 `cargo-fuzz` 目标与每周 CI 模糊测试；Vitest 组件测试与 Windows WebDriver/tauri-driver 端到端脚本；基于公开上游样例包的验证；Docker 构建的 Linux `.deb`/`.rpm` 包；以及 Windows、Linux、macOS 上的 GitHub Actions 构建与测试。各平台的确切验证情况见 [docs/TESTING.md](docs/TESTING.md)。下文所有“已实现”的功能均有真实代码与测试支撑；未实现或仅部分提供的能力在[未实现 / 已知限制](#未实现--已知限制)中明确列出。另见 [docs/ROADMAP.md](docs/ROADMAP.md)。

---

## 为什么选择 DiagHarbor

- **与格式无关的导入** — 支持 ZIP、7z、TAR、TAR.GZ、TAR.XZ 与普通目录，按内容而非扩展名识别；AES 加密的 ZIP 条目与 AES-256 加密的 7z 归档（含加密文件头）可使用口令读取（ZipCrypto 仍被明确拒绝）。
- **适配器体系** — 独立的适配器覆盖 SOSReport、SUSE supportconfig、Replicated Troubleshoot Support Bundle、DevDiag Capsule、ReproPack、DiagHarbor 采集包（DiagHarbor Collection），以及通用归档（Generic Archive）回退。不受支持的上游版本会被明确拒绝，而不是猜测解析。
- **认知诚实** — 每个值和发现都标注为 `Observed`（已观测）、`Inferred`（推断）或 `Unknown`（未知）。发现始终为 `Inferred`；完整性绝不被伪装成真实性。
- **加固的归档读取** — 不释放到磁盘、不跟随符号链接，限制条目数/大小/压缩比/嵌套深度，支持协作式取消。
- **默认仅本地运行** — 无网络调用、无遥测、不自动上传；桌面端 CSP 阻止所有远程来源。
- **离线报告** — 独立的 HTML 报告（内联 CSS、严格 CSP、数据转义、无脚本、无外部请求），同时支持 Markdown 与 JSON 导出。

## 功能一览

| 领域 | 已实现的能力 |
| --- | --- |
| 通用导入 | 按内容识别 ZIP / 7z / TAR / TAR.GZ / TAR.XZ / 目录；流式读取；进度事件与取消；针对归档炸弹、路径穿越、符号链接、设备、FIFO、重复路径的严格限制；不可移植文件名（`:`、`?`、`*`、保留设备名、尾部点号）通过百分号编码转换为安全键 |
| 适配器 | SOSReport、SUSE supportconfig（`beta`，supportutils 3.x）、Replicated Troubleshoot、DevDiag Capsule、ReproPack、DiagHarbor 采集包（`diagharbor-collect`）、Generic Archive；基于置信度的适配器注册表选择，并明确拒绝不支持的版本 |
| 系统采集 | `diag-harbor collect`（`diag-collect`）：只读采集本地系统信息为 DiagHarbor 采集包（目录或 `.zip`）——主机/操作系统/硬件信息、进程、网络接口与 DNS、`--log` / `--system-logs` 日志尾部（`--max-log-bytes`）、默认脱敏（`--no-redact`）、覆盖保护（`--force`）、`--json` 摘要；输出可通过 `diagharbor-collect` 适配器重新导入 |
| 加密归档 | 内存中解密 AES 加密 ZIP（AE-1/AE-2）与 AES-256 加密 7z（含加密文件头）（CLI `--archive-passphrase-env`，桌面导入口令仅保存在会话内存中）；ZipCrypto 条目被明确拒绝 |
| 统一 IR | `DiagnosticBundle` 包含元数据、来源、主机、操作系统、硬件、运行时、软件包、服务、容器、进程、网络、文件、日志、事件、发现与证据，均带出处和信任状态；JSON Schema Draft 2020-12 校验 |
| 资源管理器 | 三栏界面（文件树、安全查看器、元数据）；原始分块查看器（编码错误提示、二进制十六进制预览）；JSON/YAML/TOML 格式化；内容/日志搜索与路径搜索；单文件 SHA-256 |
| 时间线 | 多日志来源合并后的 UTC 归一化时间线；仅带明确 UTC/数字偏移的时间戳才成为有日期事件；无时区、syslog 与 `-00:00` 时间戳保持无日期并保留原文；类型/严重程度/来源/文本/时间范围筛选；上下文事件 |
| 诊断包对比 | 系统字段、运行时、软件包、服务、容器、网络、文件、日志文件、事件计数与分来源计数的前后对比；行级文本差异；ADDED / REMOVED / MODIFIED / UNCHANGED / UNKNOWN；文件仅按规范化路径匹配 |
| 证据与完整性 | SHA-256 清单生成、Schema 校验、文件与诊断包字段验证、明确的“完整性 ≠ 真实性”声明；可选分离式 Ed25519 签名（`keygen`、`manifest --sign-key`、`verify --signature --public-key`），仅在完整性通过、签名有效且预期公钥匹配时升级为 `signed_trusted`；可选口令保护密钥文件（Argon2id + AES-256-GCM）；验证失败 CLI 退出码 6；桌面证据页支持清单预览/保存、密钥生成、签名、本地固定可信公钥与签名验证 |
| 嵌套归档 | 导入时标记嵌套的 ZIP/7z/TAR/TAR.GZ/TAR.XZ 条目，可按需**在内存中**打开（绝不释放），并设有明确的深度/总量/单文件预算及同样的名称/符号链接/压缩比检查——CLI `nested` 与桌面嵌套页 |
| 脱敏 | 内置检测器覆盖 API 密钥、访问令牌、密码、JWT、Bearer 令牌、私钥、数据库 URL、邮箱、IP、电话号码与敏感环境变量；自定义正则规则；白名单；脱敏前后预览；原始数据绝不修改 |
| 报告 | 独立离线 HTML（内联 CSS、`default-src 'none'` CSP）、Markdown 摘要与 JSON 导出；模板 `standard` / `executive` / `minimal`；可选组织名、页脚与校验过的强调色；默认自动脱敏；可选差异与验证章节；拒绝覆盖输入文件或已有输出 |
| 合并与笔记本 | `diag-merge`：跨诊断包的合并 UTC 时间线、按主机标签、主机摘要与基于锚点的时间关联聚类（标记 `cross_host`）——CLI `merge` 与桌面合并页；`diag-notebook`：声明式、确定性的已保存查询（搜索、时间线、发现筛选——不含脚本），存储于本地 SQLite——CLI `notebook` 与桌面笔记本页 |
| 桌面应用 | Tauri 2 + React 19 + TypeScript + Tailwind，共 12 个页面：仪表盘（内容哈希源变更检测与原地重新导入）、导入（可选归档口令）、资源管理器、时间线、对比、发现、嵌套归档、合并（分页预览）、笔记本、报告（模板与品牌）、证据（清单、密钥生成、签名、固定可信公钥与签名验证）、设置（语言选择、WASM 插件加载/移除、可选签名验证）——每个视图都调用真实的 Rust 后端；界面支持 English / 简体中文切换 |
| 开放标准 | 版本化[格式规范](docs/SPECIFICATION.md)（规范 v1.0：IR、采集包、清单、报告、插件 ABI）、`schemas/` 下的 JSON Schema（bundle、event、finding、manifest、collection）、`diag-harbor spec` / `diag-harbor schema` 命令、插件 SDK [`diag-plugin-sdk`](crates/diag-plugin-sdk) 与参考插件 [`diag-plugin-example`](crates/diag-plugin-example)、稳定开发者 API 门面 [`diagharbor`](docs/DEVELOPER_API.md) |
| 问题单集成 | [`diag-issue`](crates/diag-issue) crate + `diag-harbor issue`：为 GitHub Issues、GitLab Issues 与 Jira 生成脱敏的 Markdown 问题单草稿（摘要、按严重度排序的发现、限制、来源说明）；`--create` 通过跟踪平台 HTTP API 创建（GitHub Bearer、GitLab `PRIVATE-TOKEN`、Jira Basic 认证），令牌仅从环境变量读取；`--collect OUT` 一键采集打包；`diagharbor::issue` 门面；见 [INTEGRATIONS.md](docs/INTEGRATIONS.md) |
| 诊断中心 | [`diag-center`](crates/diag-center) crate + `diagharbor-center` 自建服务器（HTTP API v1）+ `diag-harbor center` 客户端：诊断包上传/列表/详情/报告/时间线/搜索/下载/删除、多包跨主机 `analyze`，团队成员角色 `admin`/`member`/`viewer` 与 SHA-256 哈希存储的 Bearer 令牌；见 [CENTER.md](docs/CENTER.md) |
| CLI | `diag-harbor` 提供 `inspect`、`files`、`search`、`timeline`、`diff`、`manifest`、`verify`、`export`、`collect`、`issue`、`center`（`health`/`whoami`/`push`/`list`/`show`/`report`/`timeline`/`search`/`analyze`/`download`/`delete`/`users`/`user-add`/`user-delete`）、`spec`、`schema`、`plugin-verify`、`adapters`、`keygen`、`plugin-sign`、`merge`、`nested`、`notebook`（`add`/`list`/`run`/`delete`）；支持 `--json`；稳定的错误码与退出码 |
| 可扩展性 | `DiagnosticAdapter` trait、`AdapterRegistry::register`、参考适配器 [`crates/diag-adapter-example`](crates/diag-adapter-example)、通过 `diag-adapter-wasm` 实现的沙箱化 WebAssembly 插件（零宿主导入、内存/燃料/大小限制、硬 30 秒墙钟截止时间、分离式 Ed25519 插件签名与 `plugin-sign`/`plugin-verify` 校验、可选 `--require-plugin-signature`、宿主侧 IR 净化）、插件 SDK [`diag-plugin-sdk`](crates/diag-plugin-sdk) 与参考插件 [`diag-plugin-example`](crates/diag-plugin-example)，详见 [docs/ADAPTER_SDK.md](docs/ADAPTER_SDK.md) |

## 快速开始

### 环境要求

- Rust 1.93+（已在 Windows 11 上使用 Rust 1.100.1 MSVC 工具链测试）
- Node.js 20+ 与 npm（用于桌面界面）
- 对应平台的 Tauri 2 依赖（Windows 需要 WebView2）

### 构建并测试核心与 CLI

```powershell
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

CLI 可执行文件位于 `target/debug/diag-harbor`（或 `target/release/diag-harbor`）。

### 使用 CLI

```powershell
# 将本地系统信息采集为 DiagHarbor 采集包（目录或 .zip）；默认开启脱敏
diag-harbor collect -o C:\bundles\local-collection.zip --log C:\logs\app.log
diag-harbor inspect C:\bundles\local-collection.zip

# 诊断包摘要（ZIP、7z、TAR、TAR.GZ、TAR.XZ 或目录）
diag-harbor inspect C:\bundles\sosreport-host-2026.tar.xz

# 输出完整的统一诊断 IR（JSON）
diag-harbor inspect --json C:\bundles\sosreport-host-2026.tar.xz

# 列出条目（可筛选）
diag-harbor files C:\bundles\bundle.zip --path var/log --category log

# 流式内容搜索（支持正则、上下文与筛选）
diag-harbor search C:\bundles\bundle.zip "connection refused" --regex --context 2 --ext .log

# UTC 时间线；无日期事件单独列出
diag-harbor timeline C:\bundles\bundle.zip --from 2025-01-01T00:00:00Z --severity error,warning

# 对比两个诊断包（变更前 vs 变更后）
diag-harbor diff C:\bundles\before.tar.gz C:\bundles\after.tar.gz --json

# 完整性清单（拒绝覆盖）与验证（失败退出码 6）
diag-harbor manifest C:\bundles\bundle.zip -o C:\evidence\manifest.json
diag-harbor verify C:\bundles\bundle.zip --manifest C:\evidence\manifest.json

# 签名清单：生成本地 Ed25519 密钥、对清单原始字节签名、用预期公钥验证
diag-harbor keygen C:\keys\diagharbor.key.json
diag-harbor manifest C:\bundles\bundle.zip -o C:\evidence\manifest.json --sign-key C:\keys\diagharbor.key.json
diag-harbor verify C:\bundles\bundle.zip --manifest C:\evidence\manifest.json --signature C:\evidence\manifest.json.sig.json --public-key C:\keys\diagharbor.key.json

# 口令保护的签名密钥（Argon2id + AES-256-GCM），口令从环境变量读取
$env:DIAG_KEY_PASSPHRASE = "..."
diag-harbor keygen C:\keys\diagharbor.key.json --passphrase-env DIAG_KEY_PASSPHRASE
diag-harbor manifest C:\bundles\bundle.zip -o C:\evidence\manifest.json --sign-key C:\keys\diagharbor.key.json --passphrase-env DIAG_KEY_PASSPHRASE

# AES 加密 ZIP 或 7z：口令从环境变量读取，绝不通过命令行参数传递
$env:DIAG_ARCHIVE_PASSPHRASE = "..."
diag-harbor --archive-passphrase-env DIAG_ARCHIVE_PASSPHRASE inspect C:\bundles\encrypted.zip

# 默认脱敏的离线 HTML 报告；可选差异与验证章节；模板与品牌信息
diag-harbor export C:\bundles\bundle.zip --format html -o report.html --diff-with C:\bundles\after.zip --manifest C:\evidence\manifest.json
diag-harbor export C:\bundles\bundle.zip --format html -o exec.html --template executive --organization "Platform SRE" --footer "Confidential" --accent "#1f6feb"

# 将多个诊断包合并为一条 UTC 时间线，并生成跨主机关联聚类
diag-harbor merge C:\bundles\web-01.zip C:\bundles\db-01.zip --label web --label db --window 5m

# 在内存中检查嵌套归档（先列出候选，再预览限定大小的文件）
diag-harbor nested C:\bundles\bundle.zip
diag-harbor nested C:\bundles\bundle.zip logs/support.tar.gz --file var/log/app.log --max-bytes 8192

# 已保存的确定性笔记本（存储于本地 SQLite 数据库）
diag-harbor notebook add "errors-last-day" --description "Errors and warnings in logs" --search "error" --ext .log --min-finding-severity error
diag-harbor notebook list
diag-harbor notebook run errors-last-day C:\bundles\bundle.zip --max-hits 100

# 加载沙箱化的第三方 WebAssembly 适配器插件（可重复的全局参数）
diag-harbor --plugin C:\plugins\acme-adapter.wasm inspect C:\bundles\bundle.zip --json
diag-harbor --plugin C:\plugins\acme-adapter.wasm adapters --json

# 对插件的 .wasm 原始字节签名，并在加载时验证签名
diag-harbor plugin-sign C:\plugins\acme-adapter.wasm --sign-key C:\keys\diagharbor.key.json
diag-harbor --plugin C:\plugins\acme-adapter.wasm --plugin-signature C:\plugins\acme-adapter.wasm.sig.json --plugin-public-key C:\keys\diagharbor.key.json adapters --json

# 本地化 CLI 输出（帮助、文本输出、日志与错误信息）；JSON 保留稳定的英文键
diag-harbor --lang zh-CN inspect C:\bundles\bundle.zip
$env:DIAGHARBOR_LANG = "zh-CN"; diag-harbor --help
```

CLI 语言可通过全局参数 `--lang <en|zh-CN>` 或环境变量 `DIAGHARBOR_LANG` 指定，默认英文。HTML/Markdown 报告模板的固定标题与标签仍为英文；发现项、限制说明与备注等源自诊断包的内容会在渲染前本地化。确切范围与仍存在的限制见 [docs/LOCALIZATION.md](docs/LOCALIZATION.md)。

笔记本数据库默认位于平台数据目录（Windows 为 `%APPDATA%\dev.diagharbor.workbench\diagharbor.db`），可通过 `--db` 或 `DIAGHARBOR_DB` 覆盖。桌面应用默认将数据库和报告存储在 `%APPDATA%\dev.diagharbor.workbench\`；可设置 `DIAGHARBOR_DATA_DIR` 隔离数据目录（端到端测试使用）。

所有命令都支持 `--json`；错误以 JSON 输出到 stderr，退出码保持稳定：

| 退出码 | 含义 | 错误码 |
| --- | --- | --- |
| 0 | 成功 | — |
| 2 | CLI 用法错误（Clap） | — |
| 3 | 未找到 / IO | `E_NOT_FOUND`、`E_ENTRY_NOT_FOUND`、`E_IO` |
| 4 | 无效归档 / 安全违规 / 超出限制 | `E_INVALID_ARCHIVE`、`E_SECURITY`、`E_LIMIT` |
| 5 | 不支持的格式 / 解析 / Schema / 适配器错误 | `E_UNSUPPORTED_FORMAT`、`E_PARSE`、`E_SCHEMA`、`E_ADAPTER` |
| 6 | 验证失败 | `E_VERIFICATION` |
| 7 | 导出被拒绝或失败（如覆盖保护） | `E_EXPORT` |
| 8 | 数据库错误 | `E_DATABASE` |
| 10 | 其他 | `E_OTHER` |
| 130 | 已取消 | `E_CANCELLED` |

### 运行桌面应用

```powershell
cd apps\desktop
npm install
npm run tauri dev        # 开发模式：Vite 运行在 :1420 + Tauri 窗口
```

构建发布版与 Windows NSIS 安装包：

```powershell
cd apps\desktop
npm run tauri build -- --bundles nsis
```

产物位于 `apps\desktop\src-tauri\target\release\`（可执行文件）与 `apps\desktop\src-tauri\target\release\bundle\nsis\`（安装包）。

### 前端检查

```powershell
cd apps\desktop
npm run lint
npm run typecheck
npm test          # Vitest 组件/单元测试（模拟 Tauri IPC）
npm run build
```

桌面端 WebDriver 端到端测试（Windows 本地使用 `tauri-driver` + 匹配的 `msedgedriver`；Linux 在 CI 中使用 `tauri-driver` + `WebKitWebDriver` 与 `xvfb-run`）：

```powershell
cd apps\desktop
npm run build:e2e     # 使用 src-tauri/tauri.e2e.conf.json 的发布构建（仅测试用远程调试）
npm run e2e           # node e2e/desktop-e2e.mjs；DIAGHARBOR_APP / MSEDGEDRIVER / TAURI_DRIVER 可覆盖默认值
```

无界面后端自检（无需显示服务器；Windows、Linux、macOS 均可运行）：

```powershell
# Linux/macOS：apps/desktop/src-tauri/target/release/diagharbor-desktop --smoke-test
# Windows 发布版为 GUI 子系统程序，需通过 Start-Process 捕获输出：
Start-Process -FilePath apps\desktop\src-tauri\target\release\diagharbor-desktop.exe -ArgumentList '--smoke-test' -Wait -NoNewWindow -RedirectStandardOutput smoke.json
Get-Content smoke.json
```

成功时输出 JSON 摘要（`"ok": true`、版本、语言、适配器/文件/事件/发现数量、报告大小）并以 0 退出。

E2E 配置独立于生产 `tauri.conf.json`，仅用于 `build:e2e`；发布前请重新执行普通发布构建（`npm run tauri build`）。详见 [docs/TESTING.md](docs/TESTING.md#desktop-end-to-end-test)。

## 项目结构

```
DiagHarbor/
├── Cargo.toml                     # Rust workspace
├── LICENSE                        # Apache-2.0
├── README.md / README.zh-CN.md    # 英文 / 中文说明
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── docs/                          # 架构、数据模型、格式支持、适配器 SDK、格式规范、开发者 API、问题单集成、诊断中心、安全、路线图、测试
├── schemas/                       # JSON Schema（诊断包、事件、发现、清单）
├── crates/
│   ├── diag-core/                 # IR 模型、错误、确定性分析规则
│   ├── diag-archive/              # 格式识别 + 加固的归档读取器
│   ├── diag-schema/               # JSON Schema 校验 + 版本兼容
│   ├── diag-parser/               # 文本解码、时间戳、结构化文档、日志行
│   ├── diag-adapters/             # 适配器 trait/注册表、导入管线、各适配器
│   ├── diag-adapter-wasm/         # 沙箱化 WebAssembly 插件运行时（wasmi，ABI v1）
│   ├── diag-plugin-sdk/           # WebAssembly 插件客户端 SDK（ABI v1）
│   ├── diag-plugin-example/       # 参考 WebAssembly 插件（Acme WASM 胶囊）
│   ├── diagharbor/                # 稳定开发者 API 门面 crate
│   ├── diag-collect/              # 本地系统采集为 DiagHarbor 采集包
│   ├── diag-issue/                # 问题跟踪平台集成（GitHub、GitLab、Jira）
│   ├── diag-center/               # 自建诊断中心服务器、客户端与 HTTP API v1
│   ├── diag-search/               # 流式内容搜索 + 路径搜索
│   ├── diag-timeline/             # 时间线构建与上下文窗口
│   ├── diag-diff/                 # 结构化与行级诊断包对比
│   ├── diag-evidence/             # SHA-256 清单、Ed25519 签名、验证
│   ├── diag-redact/               # 内置 + 自定义脱敏规则
│   ├── diag-report/               # 离线 HTML / Markdown / JSON 报告、模板、品牌
│   ├── diag-store/                # SQLite 持久化（诊断包、报告、设置、笔记本）
│   ├── diag-merge/                # 跨主机合并与关联聚类
│   ├── diag-notebook/             # 确定性已保存分析笔记本
│   ├── diag-cli/                  # `diag-harbor` 命令行接口
│   ├── diag-tests/                # 跨 crate 安全、适配器与管线测试
│   └── diag-adapter-example/      # 参考第三方适配器（AcmeDiag 示例格式）
├── fuzz/                          # cargo-fuzz 目标（独立 workspace；每周 CI 计划）
├── apps/desktop/                  # Tauri 2 + React + TypeScript 桌面应用（12 个页面）
└── .github/workflows/             # CI：Rust 检查、前端检查、多系统构建
```

## 安全要点

- 归档**绝不释放到磁盘**；条目通过经过校验的 `ArchiveReader` 按需读取。嵌套归档仅在明确请求时打开，完全在内存中进行，并受深度/总量/大小预算限制。
- 打开时即拒绝路径穿越、绝对路径、盘符/UNC 路径、控制字符和规范化后的重复路径。真实 Linux 诊断包中的不可移植名称（sysfs PCI 地址/ cgroup 名称中的冒号、`< > " | ? *`、尾部点号/空格、Windows 保留设备名）会通过百分号编码转换为安全键，而不是中止导入；规范化路径中绝不含冒号、反斜杠或保留设备名。
- 符号链接、硬链接、FIFO 与设备会被列出，但绝不跟随或打开（`E_SECURITY` / `NotRegularFile`）。
- 默认限制：50,000 个条目、单条目 128 MiB、解压总量 1 GiB、超过 1 MiB 时压缩比 100:1、嵌套深度 2。测试中使用更严格的限制。
- 导入内容是不可信文本。查看器仅渲染 React 文本节点；报告 HTML 转义所有源自诊断包的值（包括品牌字段）；桌面应用使用严格 CSP，HTML 报告预览运行在 `sandbox=""` iframe 中。
- 脱敏是安全网而非保证——导出前请务必预览。SHA-256 完整性校验只证明内部一致性，**不**证明真实性或来源。只有完整性通过、Ed25519 签名对清单原始字节有效且你提供的预期公钥匹配时，签名清单才会达到 `signed_trusted`；本地密钥文件不是 PKI。密钥默认不加密，可选 Argon2id + AES-256-GCM 口令保护；口令从环境变量或桌面输入框读取，绝不写入磁盘。
- 加密归档：AES 加密 ZIP 条目（AE-1/AE-2）与 AES-256 加密 7z（含加密文件头）在内存中解密。ZipCrypto 加密的 ZIP 条目被明确拒绝（`zip` crate 将其解密标注为未经审查且可能不安全）。其他加密容器（RAR、加密 TAR 变体）不支持。桌面归档口令仅在当前应用会话的内存中保留。
- WebAssembly 适配器插件（`--plugin` / 桌面设置页）运行在 `wasmi` 沙箱中：零宿主导入、每次调用全新存储、64 MiB 内存上限、确定性燃料预算、30 秒墙钟截止时间、受限的输入/输出/探测读取，以及宿主侧 IR 净化（发现强制为 `Inferred`，真实性强制为 `NotVerified`，并通过 Schema 校验）。在 CLI 与桌面应用中，每次插件调用运行于辅助子进程，**到达截止时间即被终止**（硬抢占）；未提供 runner 的库嵌入者保留软性工作线程截止时间。分离式 Ed25519 插件签名可对照预期公钥验证；未签名插件仍被接受。桌面加载的插件以“路径 + SHA-256 + 可选签名信息”持久化，并在启动时重新校验。

完整说明见 [docs/SECURITY.md](docs/SECURITY.md) 与 [SECURITY.md](SECURITY.md)。

## 构建安装包

### Windows（NSIS）

需要 Rust MSVC 工具链、Node.js、WebView2（Windows 11 已预装），以及首次构建时的网络访问（供 Tauri 下载 NSIS，若尚未缓存）。

```powershell
cd apps\desktop
npm install
npm run tauri build -- --bundles nsis
```

输出：

- 可执行文件：`apps\desktop\src-tauri\target\release\diagharbor-desktop.exe`
- 安装包：`apps\desktop\src-tauri\target\release\bundle\nsis\DiagHarbor_0.9.0_x64-setup.exe`

安装包使用按用户安装模式（`currentUser`），标识符为 `dev.diagharbor.workbench`。

### Linux（`.deb` / `.rpm`）

Linux 包在 Docker 中构建（`rust:1.100.1-bookworm`、Node 22.24.0、WebKitGTK 4.1 开发包），并由 GitHub Release 工作流在 `ubuntu-22.04` 上构建；产物附加到对应的 GitHub Release。

## 未实现 / 已知限制

DiagHarbor 对自身不做的能力保持诚实。以下内容在当前代码库中**未实现**或仅部分提供：

- **国际化 — 界面、后端错误/派生数据与 CLI 文本；报告模板与第三方内容仍为英文** — 桌面界面内置手工维护的简体中文词典（`apps/desktop/src/lib/locales/`，约 980 个键，作为按需加载的 `zh-CN` chunk 输出），侧边栏与设置页均可切换语言。桌面后端本地化 API 错误、适配器显示名称、内置发现项标题/描述、限制说明、备注、源检查细节与导入进度；CLI 通过 `--lang zh-CN` 或 `DIAGHARBOR_LANG` 本地化 `--help`、人类可读输出、日志与 CLI 自身错误。**未本地化**：HTML/Markdown 报告模板的固定标题与标签、原始日志/文件内容、导入的第三方诊断包自带的发现项、操作系统/软件包/服务名称、部分 Rust/OS/SQLite 底层错误细节，以及 clap 内置解析错误措辞（常见短语除外）。`--json` 输出保留英文键与枚举值。详见 [docs/LOCALIZATION.md](docs/LOCALIZATION.md)。
- **前端产物体积** — 页面 chunk 与中文词典均按需加载，首屏与每个用户只加载所需内容：英文用户下载入口（`index` 约 48 kB、React 19 运行时约 223 kB、`tauri` 约 1.4 kB、CSS 约 30 kB；gzip 合计约 93 kB），且永远不会下载 `zh-CN-*.js`（约 68 kB 原始 / 约 26.6 kB gzip）；中文用户按需追加该 chunk。**全部**输出 chunk 合计约 596 kB 原始 / 约 186 kB gzip；代码拆分不会缩小安装包内所有 chunk 的总和（两种语言与 React 运行时都会随包发布），但会减少单个用户实际下载的字节数。v0.5.0 已清理未使用的词典键；进一步缩减需要移除语言包或替换 React 运行时。
- **平台验证 — Windows 完整验证；Linux 与 macOS 在 CI 中完成无界面验证，Linux GUI E2E 在 CI 的 xvfb 下运行；未在物理 macOS/Linux 桌面硬件上验证** — 核心、CLI、桌面后端与桌面前端已在 **Windows 11 x64** 上构建与测试，包括 WebDriver E2E 脚本与无界面 `diagharbor-desktop --smoke-test`。GitHub Actions CI 在 runner 可用时于 Windows、Linux、macOS 上运行 Rust workspace 测试（fmt、clippy `-D warnings`、测试）、前端检查、桌面后端测试、应用打包与无界面 `--smoke-test`（Windows 与 Linux 在 v0.5.2 通过；v0.5.3 全部 CI 任务通过，包括 `macos-15-intel` 的 Rust 测试、桌面构建、`--smoke-test` 与 `x86_64` + `arm64` 通用包；此前 2026-12-29 GitHub 托管 arm64 macOS runner 因容量限制不可用），并包含 Linux GUI 端到端任务（`desktop-e2e-linux`）：构建 Tauri 应用，并在 `xvfb-run` 下通过 `tauri-driver`/`WebKitWebDriver` 驱动真实应用——该任务在 v0.5.2 通过（运行 52452795080）。Linux 与 macOS 的验证路径是这些 CI 任务，**不能替代**在物理 Linux/macOS 机器上运行安装包——当前环境没有 macOS 主机，也没有 Linux 桌面。`tauri-driver` 不支持 macOS（WKWebView 无 WebDriver），因此 macOS 仅由无界面冒烟测试与后端/前端测试覆盖。详见 [docs/TESTING.md](docs/TESTING.md#platform-verification)。
- **问题单集成（部分）** — `diag-issue` / `diag-harbor issue` 可生成脱敏草稿并通过 GitHub、GitLab、Jira 的 REST API 创建问题单；令牌仅从环境变量读取，诊断包归档不会自动上传（需手动附加）。HTTP 层在测试中仅针对本地模拟服务器验证，未连接真实跟踪平台。Jira 使用 REST API v2 `/rest/api/2/issue` 端点与 Basic 认证（邮箱 + API 令牌）。
- **诊断中心（部分）** — `diag-center` / `diagharbor-center` 是最小化的自建 HTTP/1.1 服务器（每连接一个线程、仅 `Content-Length` 请求体，不含 TLS 终止、分块请求体、keep-alive、限流或 CORS），适用于可信内网或置于 TLS 终止反向代理之后；每个数据目录只运行一个服务进程；桌面端暂无诊断中心界面，目前仅 CLI 客户端（`diag-harbor center ...`）访问它。上传的归档按原样存储（报告脱敏在渲染时进行），上传内容整体读入内存（默认上限 512 MiB）。
- **WASM 插件隔离（部分）** — 运行时、CLI `--plugin` 与桌面设置页加载均已实现并测试。分离式 Ed25519 插件签名可验证（`plugin-sign`、`plugin-verify`、`--plugin-signature`/`--plugin-public-key`、桌面设置页字段），CLI 的 `--require-plugin-signature` 会拒绝未签名插件；但默认仍接受未签名插件，桌面端尚无强制签名开关，插件签名复用本地密钥文件信任模型，而非 PKI。ABI 为基于线性内存的 JSON，而非 WASI。
- **签名清单（部分）** — 支持 Ed25519 分离签名与验证（CLI 与桌面证据页）；密钥为本地文件，不是 PKI 或透明日志；密钥默认不加密（可选口令保护）。未提供或未固定预期公钥时，有效签名仍保持 `not_verified`。
- **加密归档（部分）** — 支持带口令读取 AES 加密 ZIP 条目与 AES-256 加密 7z（含嵌套归档）；ZipCrypto 被明确拒绝；RAR、加密 TAR 变体等不支持。
- **嵌套归档** — 导入时仅做标记，仅在显式请求时打开（`nested`），绝不自动释放或递归解析。
- **二进制文件内容分析** — 二进制文件仅被列出、计算哈希并以十六进制预览。
- **修复动作** — DiagHarbor 绝不修改被分析主机，也不执行诊断包内脚本。
- **云/远程导入、协作、遥测** — 有意不实现；代码中不存在网络功能。
- **模糊测试** — `fuzz/` 下有 `fuzz_archive`、`fuzz_parser`、`fuzz_redact` 目标，已在 Windows 冒烟运行并在 Linux Docker 中进行较长时间会话（无崩溃）；`.github/workflows/fuzz.yml` 每周运行（默认每个目标 60 秒）。这些有限会话**不等同于持续模糊测试**；Windows nightly/ASAN 构建因 `sevenz_rust2.dll` 链接问题无法运行，模糊测试在 Linux 上执行。
- **桌面 UI 自动化测试（部分）** — `npm test` 共 19 个 Vitest 测试，覆盖 API 层、格式化、i18n 翻译/插值与语言切换、设置页插件加载校验、合并分页；另有 5 个桌面后端单元测试与 `cargo clippy --all-targets -- -D warnings`，无界面 `--smoke-test` 在 CI 的 Windows、Linux、macOS 上覆盖适配器注册表、诊断包导入、报告渲染、本地存储与本地化。WebDriver E2E 脚本（导入、仪表盘、发现、资源管理器、设置、证据）在 Windows 本地（`msedgedriver`）验证通过，并在 CI 的 Linux `xvfb` 环境（`WebKitWebDriver`）中运行；macOS 未运行 E2E。
- **真实诊断包验证（部分）** — SOSReport 与 Replicated Troubleshoot 已基于公开上游样例包验证；SUSE supportconfig、DevDiag Capsule、ReproPack 目前仅依赖合成夹具，仍需使用真实、经授权且脱敏的厂商诊断包进行验证。
- **Beta 适配器** — SUSE supportconfig、DevDiag Capsule 与 ReproPack 为 `beta`：依据上游源码实现并使用合成夹具，上游格式可能变化。
- **系统采集（部分）** — `diag-harbor collect` 覆盖主机/操作系统/硬件信息、进程、网络接口与 DNS，以及默认脱敏的日志尾部采集。不采集软件包、服务、容器、内核日志（`journalctl`/`dmesg`）、已安装软件或磁盘/文件系统使用情况；采集只运行一组固定的只读命令（`uname`、`ps`/`tasklist`、`ip`/`ifconfig`/`ipconfig`、`sysctl`/`sw_vers`/`ver`，Windows 上另用 PowerShell 获取运行时间与内存），并受时间与大小限制。清单中的事实由采集器自行报告，脱敏声明未经独立验证。Windows 已在本地实际运行；Linux 与 macOS 的采集器仅由 CI 测试覆盖（当前环境没有物理 Linux/macOS 主机）。桌面端没有采集界面——入口是 CLI，桌面应用通过 `diagharbor-collect` 适配器导入生成的采集包。
- **更多适配器** — `journalctl` 诊断包、Kubernetes 集群转储、`docker save` 诊断、Windows `Get-ComputerInfo`/`msinfo` 等需要先完成上游验证，目前未包含。
- **诊断包更新检测** — 桌面端比较源的 SHA-256 内容哈希（普通文件按大小/mtime/SHA-256；目录源按相对路径、大小与内容哈希的树哈希）；仅元数据变化会报告为未变化并附说明。未作为 CLI 命令提供。

## 文档

- [架构](docs/ARCHITECTURE.md)
- [数据模型](docs/DATA_MODEL.md)
- [格式支持](docs/FORMAT_SUPPORT.md)
- [适配器 SDK](docs/ADAPTER_SDK.md)
- [格式规范](docs/SPECIFICATION.md)
- [开发者 API](docs/DEVELOPER_API.md)
- [问题单集成](docs/INTEGRATIONS.md)
- [诊断中心](docs/CENTER.md)
- [安全](docs/SECURITY.md)
- [本地化](docs/LOCALIZATION.md)
- [测试](docs/TESTING.md)
- [路线图](docs/ROADMAP.md)
- [贡献指南](CONTRIBUTING.md)
- [变更日志](CHANGELOG.md)

## 上游格式参考

适配器实现依据以下上游源码与文档编写：

- SOSReport — [`sosreport/sos`](https://github.com/sosreport/sos)
- SUSE supportconfig — [`openSUSE/supportutils`](https://github.com/openSUSE/supportutils)（`bin/supportconfig`、`bin/supportconfig.rc`，脚本版本 3.2.14）
- Replicated Troubleshoot Support Bundle — [`replicatedhq/troubleshoot`](https://github.com/replicatedhq/troubleshoot)
- DevDiag Capsule — [`meedoomastafa/devdiag`](https://github.com/meedoomastafa/devdiag)
- ReproPack — [`snarang181/repropack`](https://github.com/snarang181/repropack)
- DiagHarbor 采集包 — 由本仓库的 `diag-harbor collect` 生成（见 [docs/FORMAT_SUPPORT.md](docs/FORMAT_SUPPORT.md#diagharbor-collection-diagharbor-collect--stable)）

## 许可证

Apache License 2.0 — 见 [LICENSE](LICENSE)。
