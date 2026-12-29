//! Simplified Chinese catalog for the `diag-harbor` CLI.
//!
//! Keys are the canonical English source strings. Placeholders use
//! `{name}` and are filled by [`super::tf`].

pub(super) fn lookup(key: &str) -> Option<&'static str> {
    Some(match key {
        // ------------------------------------------------------------------
        // clap help: global / top level
        // ------------------------------------------------------------------
        "DiagHarbor — Universal Support Bundle Workbench CLI" => {
            "DiagHarbor — 通用支持包工作台 CLI"
        }
        "Inspect, search, compare, verify and export diagnostic support bundles. Fully local: nothing is uploaded." => {
            "检查、搜索、对比、校验并导出诊断支持包。完全本地运行：不会上传任何数据。"
        }
        "Emit machine-readable JSON on stdout. Errors are emitted as JSON on stderr" => {
            "在 stdout 输出机器可读的 JSON。错误以 JSON 形式输出到 stderr"
        }
        "Increase log verbosity on stderr (-v, -vv)" => "提高 stderr 日志详细程度（-v、-vv）",
        "Load a sandboxed WebAssembly adapter plugin (.wasm). May be repeated. Plugins run with no host imports, bounded memory and a fuel budget" => {
            "加载沙箱化的 WebAssembly 适配器插件（.wasm）。可重复指定。插件运行时无宿主导入、内存受限并有燃料预算"
        }
        "Name of an environment variable holding the passphrase for AES-encrypted ZIP or 7z bundles. The passphrase is never accepted on argv" => {
            "保存 AES 加密 ZIP 或 7z 诊断包口令的环境变量名。口令不会通过命令行参数传入"
        }
        "Detached Ed25519 signature JSON for every `--plugin`. Requires --plugin-public-key; the signature is verified before the plugin loads" => {
            "每个 `--plugin` 对应的分离式 Ed25519 签名 JSON。需要同时指定 --plugin-public-key；插件加载前会先校验签名"
        }
        "Expected Ed25519 public key (hex or key JSON file) for signed `--plugin` verification. Requires --plugin-signature" => {
            "用于校验已签名 `--plugin` 的预期 Ed25519 公钥（十六进制或密钥 JSON 文件）。需要同时指定 --plugin-signature"
        }
        "Language for CLI help and human-readable output: en or zh-CN. Defaults to $DIAGHARBOR_LANG or en" => {
            "CLI 帮助与人类可读输出的语言：en 或 zh-CN。默认取 $DIAGHARBOR_LANG 或 en"
        }

        // clap auto-generated help flags / subcommands
        "Print help" => "显示帮助信息",
        "Print version" => "显示版本信息",
        "Print help (see more with '--help')" => "显示帮助（使用 '--help' 查看更多）",
        "Print help (see a summary with '-h')" => "显示帮助（使用 '-h' 查看摘要）",
        "Print this message or the help of the given subcommand(s)" => {
            "显示本帮助信息或指定子命令的帮助"
        }
        "Print help for the subcommand(s)" => "显示子命令的帮助",

        // ------------------------------------------------------------------
        // clap help: subcommands and arguments
        // ------------------------------------------------------------------
        "Import a bundle, run detection and rules, and print a summary or full IR JSON" => {
            "导入诊断包，运行检测与规则，并打印摘要或完整 IR JSON"
        }
        "Bundle path (ZIP, 7z, TAR, TAR.GZ, TAR.XZ or directory)" => {
            "诊断包路径（ZIP、7z、TAR、TAR.GZ、TAR.XZ 或目录）"
        }
        "Include the full Unified Diagnostic IR in JSON output (implied by --json)" => {
            "在 JSON 输出中包含完整的统一诊断 IR（使用 --json 时隐含启用）"
        }
        "List archive entries known to the imported bundle" => "列出已导入诊断包中的归档条目",
        "Case-insensitive substring filter on the path" => "对路径进行不区分大小写的子串过滤",
        "Exact category filter (log, config, json, yaml, toml, env, text, binary, ...)" => {
            "精确匹配类别过滤（log、config、json、yaml、toml、env、text、binary 等）"
        }
        "Maximum number of rows" => "返回的最大行数",
        "Search file contents (streaming) across the bundle" => "在诊断包内流式搜索文件内容",
        "Literal text, or a regex when --regex is set" => {
            "字面文本；指定 --regex 时按正则表达式处理"
        }
        "Lines of context before and after each hit" => "每个命中位置前后显示的上下文行数",
        "Case-insensitive substring filter on the archive path" => {
            "对归档路径进行不区分大小写的子串过滤"
        }
        "Restrict to extensions, e.g. --ext .log --ext .conf" => {
            "限定扩展名，例如 --ext .log --ext .conf"
        }
        "Inspect nested archives inside a bundle without extracting them to disk" => {
            "检查诊断包内的嵌套归档，不将其解压到磁盘"
        }
        "Nested archive entry path inside the bundle. Omit to list candidates" => {
            "诊断包内嵌套归档的条目路径。省略时列出候选条目"
        }
        "File inside the nested archive to preview (bounded, read-only)" => {
            "要预览的嵌套归档内文件（有大小上限，只读）"
        }
        "Maximum bytes returned for --file (1-4194304)" => "--file 返回的最大字节数（1-4194304）",
        "Maximum nesting depth allowed (1-4)" => "允许的最大嵌套深度（1-4）",
        "Maximum total uncompressed bytes allowed inside the nested archive" => {
            "嵌套归档内允许的最大解压总字节数"
        }
        "Show the merged timeline; undated events are listed separately" => {
            "显示合并后的时间线；无日期事件单独列出"
        }
        "Inclusive lower bound, RFC 3339 (e.g. 2025-01-01T00:00:00Z)" => {
            "起始时间下界（含），RFC 3339 格式（例如 2025-01-01T00:00:00Z）"
        }
        "Inclusive upper bound, RFC 3339" => "结束时间上界（含），RFC 3339 格式",
        "Event kinds (comma separated): error,warning,info,debug,system,network,security,process,service" => {
            "事件类型（逗号分隔）：error,warning,info,debug,system,network,security,process,service"
        }
        "Severities (comma separated): critical,error,warning,info,debug,unknown" => {
            "严重级别（逗号分隔）：critical,error,warning,info,debug,unknown"
        }
        "Case-insensitive substring filter on evidence path" => {
            "对证据路径进行不区分大小写的子串过滤"
        }
        "Case-insensitive substring filter on message/component" => {
            "对消息/组件进行不区分大小写的子串过滤"
        }
        "Compare two bundles (before vs after)" => "对比两个诊断包（变更前与变更后）",
        "Skip line-level text diffs; only hashes and structured records are compared" => {
            "跳过行级文本差异，仅比较哈希与结构化记录"
        }
        "Merge timelines and findings from multiple bundles for cross-host correlation" => {
            "合并多个诊断包的时间线与发现项，用于跨主机关联分析"
        }
        "Bundle paths (ZIP, 7z, TAR, TAR.GZ, TAR.XZ or directory). At least one" => {
            "诊断包路径（ZIP、7z、TAR、TAR.GZ、TAR.XZ 或目录）。至少提供一个"
        }
        "Optional display labels in the same order as bundles (repeat per bundle)" => {
            "可选的显示标签，顺序与诊断包一致（每个诊断包重复一次）"
        }
        "Correlation cluster window: seconds with optional suffix (30s, 5m, 1h). Events starting within the window of a cluster's first event are grouped. Use 0s to disable clustering" => {
            "关联聚类时间窗口：秒数，可带后缀（30s、5m、1h）。在聚类首个事件之后窗口内开始的事件会被归为一组。使用 0s 可禁用聚类"
        }
        "Maximum dated and undated events kept per list (1-100000)" => {
            "每个列表保留的带日期与无日期事件最大数量（1-100000）"
        }
        "Generate a SHA-256 integrity manifest for a bundle" => {
            "为诊断包生成 SHA-256 完整性清单"
        }
        "Write the manifest to a new file (refuses to overwrite). Prints to stdout otherwise" => {
            "将清单写入新文件（拒绝覆盖已有文件）。省略时打印到 stdout"
        }
        "Sign the written manifest with this Ed25519 key file (from `keygen`). Requires --output" => {
            "使用此 Ed25519 密钥文件（由 `keygen` 生成）对写入的清单签名。需要 --output"
        }
        "Path for the detached signature JSON (default: <output>.sig.json). Refuses to overwrite" => {
            "分离式签名 JSON 的路径（默认：<output>.sig.json）。拒绝覆盖已有文件"
        }
        "Name of an environment variable holding the passphrase for an encrypted key file. The passphrase itself is never accepted as an argument" => {
            "保存加密密钥文件口令的环境变量名。口令本身不会作为参数传入"
        }
        "Verify a bundle against a manifest. Exit code 6 when verification fails" => {
            "根据清单校验诊断包。校验失败时退出码为 6"
        }
        "Path to a manifest JSON file produced by `manifest`" => {
            "由 `manifest` 生成的清单 JSON 文件路径"
        }
        "Detached signature JSON file to check against the exact manifest bytes" => {
            "用于校验清单原始字节的分离式签名 JSON 文件"
        }
        "Expected Ed25519 public key (hex), or a path to a key/signature JSON file containing `public_key`. With --signature, a matching key allows authenticity `signed_trusted`; without it the embedded key is self-asserted" => {
            "预期的 Ed25519 公钥（十六进制），或包含 `public_key` 的密钥/签名 JSON 文件路径。配合 --signature 时，密钥匹配可判定真实性为 `signed_trusted`；否则内嵌密钥仅为自我声明"
        }
        "Sign a WebAssembly adapter plugin (.wasm) with an Ed25519 key, producing a detached signature JSON over the exact module bytes" => {
            "使用 Ed25519 密钥为 WebAssembly 适配器插件（.wasm）签名，生成覆盖模块原始字节的分离式签名 JSON"
        }
        "WebAssembly plugin module to sign" => "要签名的 WebAssembly 插件模块",
        "Ed25519 signing key file (from `keygen`). Requires --output" => {
            "Ed25519 签名密钥文件（由 `keygen` 生成）。需要 --output"
        }
        "Signature output path (default: <wasm>.sig.json). Refuses to overwrite" => {
            "签名输出路径（默认：<wasm>.sig.json）。拒绝覆盖已有文件"
        }
        "Name of an environment variable holding the passphrase for an encrypted signing key file" => {
            "保存加密签名密钥文件口令的环境变量名"
        }
        "Generate a local Ed25519 signing keypair for manifest signatures" => {
            "生成用于清单签名的本地 Ed25519 签名密钥对"
        }
        "New file to store the signing key. Refuses to overwrite existing files. Without --passphrase-env the private key is stored unencrypted" => {
            "保存签名密钥的新文件。拒绝覆盖已有文件。未指定 --passphrase-env 时私钥以未加密形式保存"
        }
        "Name of an environment variable holding a passphrase. When set, the private key is encrypted with Argon2id + AES-256-GCM" => {
            "保存口令的环境变量名。设置后私钥将使用 Argon2id + AES-256-GCM 加密"
        }
        "Export a standalone report (HTML, Markdown or JSON)" => {
            "导出独立报告（HTML、Markdown 或 JSON）"
        }
        "Output file. Refuses to overwrite existing files unless --force is given. Prints to stdout when omitted" => {
            "输出文件。未指定 --force 时拒绝覆盖已有文件。省略时打印到 stdout"
        }
        "Allow overwriting an existing output file. Original input bundles are never overwritten" => {
            "允许覆盖已有输出文件。原始输入诊断包永远不会被覆盖"
        }
        "Disable the default redaction pass. Reports may then contain secrets" => {
            "禁用默认脱敏处理。报告可能包含敏感信息"
        }
        "Include a comparison against another bundle" => "包含与另一个诊断包的对比",
        "Include an integrity verification section using this manifest file" => {
            "使用此清单文件包含完整性校验章节"
        }
        "Override the report title" => "覆盖报告标题",
        "Report section template: standard (all sections), executive or minimal" => {
            "报告章节模板：standard（全部章节）、executive 或 minimal"
        }
        "Organization name shown in the report header and footer" => {
            "显示在报告页眉和页脚中的组织名称"
        }
        "Extra footer line for the report" => "报告的额外页脚行",
        "Accent colour for HTML reports (#rrggbb). Invalid values are ignored" => {
            "HTML 报告的主题色（#rrggbb）。无效值将被忽略"
        }
        "Collect local system information into a DiagHarbor Collection (directory or .zip). Read-only and fully local: nothing is uploaded" => {
            "将本地系统信息采集为 DiagHarbor 采集包（目录或 .zip）。只读且完全本地：不会上传任何数据"
        }
        "Output directory, or a .zip archive path. Refuses to overwrite existing output unless --force is given" => {
            "输出目录或 .zip 归档路径。未指定 --force 时拒绝覆盖已有输出"
        }
        "Disable the default redaction pass. Collected files may then contain secrets" => {
            "禁用默认脱敏处理。采集到的文件可能包含敏感信息"
        }
        "Log file to include (repeatable). The last --max-log-bytes bytes are kept" => {
            "要包含的日志文件（可重复指定）。仅保留最后 --max-log-bytes 字节"
        }
        "Also include well-known system logs where the platform provides them" => {
            "同时包含平台提供的常见系统日志"
        }
        "Maximum bytes kept per log file (tail)" => "每个日志文件保留的最大字节数（取末尾）",
        "Allow replacing an existing output directory or archive" => {
            "允许替换已有的输出目录或归档"
        }
        "Save and run local analysis notebooks (saved deterministic queries)" => {
            "保存并运行本地分析笔记本（保存的确定性查询）"
        }
        "List registered adapters and their maturity" => "列出已注册的适配器及其成熟度",
        "Save a deterministic query as a notebook in the local database" => {
            "将确定性查询保存为本地数据库中的笔记本"
        }
        "Notebook name (must be unique in the database)" => "笔记本名称（在数据库中必须唯一）",
        "Optional description" => "可选描述",
        "Content search text (literal, or regex with --regex)" => {
            "内容搜索文本（字面文本；配合 --regex 时为正则表达式）"
        }
        "Treat --search as a regular expression" => "将 --search 视为正则表达式",
        "Case-sensitive search" => "区分大小写搜索",
        "Case-insensitive substring filter on archive paths for --search" => {
            "对 --search 的归档路径进行不区分大小写的子串过滤"
        }
        "Extension filter for --search, e.g. --ext .log (repeatable)" => {
            "--search 的扩展名过滤，例如 --ext .log（可重复）"
        }
        "Timeline event kinds (comma separated)" => "时间线事件类型（逗号分隔）",
        "Timeline severities (comma separated)" => "时间线严重级别（逗号分隔）",
        "Timeline message/component substring filter" => "时间线消息/组件子串过滤",
        "Timeline evidence path substring filter" => "时间线证据路径子串过滤",
        "Findings: keep findings at least this severe (critical, error, warning, info, debug)" => {
            "发现项：仅保留不低于此严重级别的发现项（critical、error、warning、info、debug）"
        }
        "Findings: exact category filter (case-insensitive)" => {
            "发现项：精确类别过滤（不区分大小写）"
        }
        "Local database path (default: $DIAGHARBOR_DB or the desktop app database)" => {
            "本地数据库路径（默认：$DIAGHARBOR_DB 或桌面应用数据库）"
        }
        "List saved notebooks" => "列出已保存的笔记本",
        "Run a saved notebook against a bundle (by id or exact name)" => {
            "对诊断包运行已保存的笔记本（按 id 或精确名称）"
        }
        "Notebook id or exact name" => "笔记本 id 或精确名称",
        "Delete a saved notebook (by id or exact name)" => {
            "删除已保存的笔记本（按 id 或精确名称）"
        }

        // ------------------------------------------------------------------
        // Runtime: logging
        // ------------------------------------------------------------------
        "Opening {path} for streaming search" => "正在打开 {path} 进行流式搜索",
        "Importing 'before' bundle" => "正在导入“变更前”诊断包",
        "Importing 'after' bundle" => "正在导入“变更后”诊断包",
        "Reading manifest" => "正在读取清单",
        "Reading signature" => "正在读取签名",
        "Opening bundle and verifying" => "正在打开诊断包并校验",
        "Importing bundle" => "正在导入诊断包",
        "Importing comparison bundle" => "正在导入对比诊断包",
        "Loaded WASM plugin '{id}' v{version} from {path} (sha256 {sha})" => {
            "已加载 WASM 插件 '{id}' v{version}，来自 {path}（sha256 {sha}）"
        }

        // ------------------------------------------------------------------
        // Runtime: CLI-owned errors
        // ------------------------------------------------------------------
        "failed to serialize JSON output: {e}" => "序列化 JSON 输出失败：{e}",
        "unknown file category '{c}' (valid: log, config, json, yaml, toml, env, text, binary, command_output, package_list, service_status, manifest, nested_archive, other)" => {
            "未知文件类别 '{c}'（有效值：log, config, json, yaml, toml, env, text, binary, command_output, package_list, service_status, manifest, nested_archive, other）"
        }
        "invalid RFC 3339 timestamp '{s}': {e}" => "无效的 RFC 3339 时间戳 '{s}'：{e}",
        "--from must not be later than --to" => "--from 不能晚于 --to",
        "unknown event kind '{k}'" => "未知事件类型 '{k}'",
        "unknown severity '{other}'" => "未知严重级别 '{other}'",
        "--file requires a nested archive entry path" => "--file 需要提供嵌套归档条目路径",
        "empty duration" => "时长为空",
        "millisecond windows are not supported; use seconds (s), minutes (m) or hours (h)" => {
            "不支持毫秒级窗口；请使用秒（s）、分钟（m）或小时（h）"
        }
        "invalid duration '{raw}' (examples: 30s, 5m, 1h, 0s)" => {
            "无效的时长 '{raw}'（示例：30s、5m、1h、0s）"
        }
        "duration '{raw}' is too large" => "时长 '{raw}' 过大",
        "{n} --label value(s) supplied for {m} bundle(s); labels must match bundles in order" => {
            "提供了 {n} 个 --label 值，但有 {m} 个诊断包；标签数量必须与诊断包一一对应"
        }
        "--regex, --case-sensitive, --search-path and --ext require --search" => {
            "--regex、--case-sensitive、--search-path 和 --ext 需要配合 --search 使用"
        }
        "notebook not found: {name}" => "未找到笔记本：{name}",
        "environment variable '{var}' is not set; it must hold the signing key passphrase" => {
            "环境变量 '{var}' 未设置；它必须包含签名密钥口令"
        }
        "environment variable '{var}' is empty; it must hold the signing key passphrase" => {
            "环境变量 '{var}' 为空；它必须包含签名密钥口令"
        }
        "--sign-key requires --output so the exact signed manifest bytes are stored" => {
            "--sign-key 需要配合 --output，以便保存被签名的清单原始字节"
        }
        "--signature-out requires --sign-key" => "--signature-out 需要配合 --sign-key",
        "--passphrase-env requires --sign-key" => "--passphrase-env 需要配合 --sign-key",
        "WASM plugin not found: {path}" => "未找到 WASM 插件：{path}",
        "{path} is not a regular file" => "{path} 不是普通文件",
        "WASM plugin {path} is {size} bytes, limit is {limit} bytes" => {
            "WASM 插件 {path} 大小为 {size} 字节，上限为 {limit} 字节"
        }
        "public key file is not valid JSON: {e}" => "公钥文件不是有效的 JSON：{e}",
        "{path} does not contain a public_key field" => "{path} 不包含 public_key 字段",
        "manifest not found: {path}" => "未找到清单：{path}",
        "manifest file is {size} bytes, limit is {limit} bytes" => {
            "清单文件大小为 {size} 字节，上限为 {limit} 字节"
        }
        "--public-key requires --signature" => "--public-key 需要配合 --signature",
        "refusing to write output over input file {path}" => "拒绝将输出写入输入文件 {path}",
        "refusing to overwrite existing file {path} (pass --force to replace it)" => {
            "拒绝覆盖已有文件 {path}（传入 --force 可替换）"
        }
        "--diff-with must refer to a different bundle" => "--diff-with 必须指向不同的诊断包",
        "--plugin-signature and --plugin-public-key must be supplied together" => {
            "--plugin-signature 与 --plugin-public-key 必须同时提供"
        }
        "--plugin-signature/--plugin-public-key require at least one --plugin" => {
            "--plugin-signature/--plugin-public-key 至少需要一个 --plugin"
        }
        "WASM plugin '{name}' ({path}) declares id '{id}', which collides with an adapter that is already registered; refusing to override it" => {
            "WASM 插件 '{name}'（{path}）声明的 id '{id}' 与已注册的适配器冲突；拒绝覆盖"
        }
        "integrity verification failed or was incomplete" => "完整性校验失败或不完整",
        "manifest signature verification failed" => "清单签名校验失败",

        // ------------------------------------------------------------------
        // Runtime: inspect / files / search
        // ------------------------------------------------------------------
        "{app} {version} — bundle inspection" => "{app} {version} — 诊断包检查",
        "Bundle ID      : {v}" => "诊断包 ID      : {v}",
        "Title          : {v}" => "标题           : {v}",
        "Adapter        : {name} ({id}) v{version}" => "适配器         : {name} ({id}) v{version}",
        "Format         : {v}" => "格式           : {v}",
        "Source file    : {v}" => "源文件         : {v}",
        "Source SHA-256 : {v}" => "源文件 SHA-256 : {v}",
        "not computed" => "未计算",
        "Parse status   : {v}" => "解析状态       : {v}",
        "Authenticity   : {v} (integrity is not authenticity)" => {
            "真实性         : {v}（完整性不等于真实性）"
        }
        "Host / OS      : {host} / {os}" => "主机 / 系统    : {host} / {os}",
        "unknown" => "未知",
        "Entries        : {count} ({bytes} uncompressed bytes)" => {
            "条目           : {count} 个（解压后 {bytes} 字节）"
        }
        "Logs / events  : {logs} log sources / {events} events ({errors} errors, {warnings} warnings, {undated} undated)" => {
            "日志 / 事件    : {logs} 个日志源 / {events} 个事件（{errors} 错误，{warnings} 警告，{undated} 无日期）"
        }
        "Structured     : {packages} packages, {services} services, {containers} containers" => {
            "结构化数据     : {packages} 个软件包，{services} 个服务，{containers} 个容器"
        }
        "Findings       : {count} ({critical} critical)" => {
            "发现项         : {count} 个（{critical} 个严重）"
        }
        "Findings:" => "发现项：",
        "  [{rule}] {severity} ({trust}, {category}): {title}" => {
            "  [{rule}] {severity}（{trust}，{category}）：{title}"
        }
        "Limitations:" => "限制：",
        "Showing {shown} of {total} files." => "显示 {shown} / {total} 个文件。",
        "{hits} hit(s){truncated} · {scanned} file(s) scanned · {binary} binary skipped · {filtered} filtered out" => {
            "命中 {hits} 处{truncated} · 已扫描 {scanned} 个文件 · 跳过 {binary} 个二进制文件 · 过滤掉 {filtered} 个"
        }
        " (truncated)" => "（已截断）",

        // ------------------------------------------------------------------
        // Runtime: timeline
        // ------------------------------------------------------------------
        "undated" => "无日期",
        "\nUndated events (no explicit timezone; NOT placed on the UTC axis):" => {
            "\n无日期事件（无明确时区；不放在 UTC 时间轴上）："
        }
        "no timestamp" => "无时间戳",
        "{shown} dated event(s) shown of {matched} matched; {undated} undated matched{truncated}" => {
            "显示 {shown} / {matched} 个匹配的带日期事件；匹配到 {undated} 个无日期事件{truncated}"
        }
        "; output truncated" => "；输出已截断",

        // ------------------------------------------------------------------
        // Runtime: diff
        // ------------------------------------------------------------------
        "Bundle diff" => "诊断包对比",
        "  before: {title} ({id})" => "  变更前: {title} ({id})",
        "  after : {title} ({id})" => "  变更后: {title} ({id})",
        "  files : {added} added, {removed} removed, {modified} modified, {unchanged} unchanged, {unknown} unknown" => {
            "  文件  : 新增 {added}，删除 {removed}，修改 {modified}，未变 {unchanged}，未知 {unknown}"
        }
        "  packages: {pa} added, {pr} removed, {pm} modified · services changed: {sc} · containers changed: {cc}" => {
            "  软件包: 新增 {pa}，删除 {pr}，修改 {pm} · 服务变更：{sc} · 容器变更：{cc}"
        }
        "  runtime changed: {r} · network changed: {n} · system fields changed: {s}" => {
            "  运行时变更：{r} · 网络变更：{n} · 系统字段变更：{s}"
        }
        "  events: {eb} -> {ea} ({ed}) · errors: {erb} -> {era} ({erd}) · warnings: {wb} -> {wa} ({wd})" => {
            "  事件: {eb} -> {ea}（{ed}）· 错误: {erb} -> {era}（{erd}）· 警告: {wb} -> {wa}（{wd}）"
        }
        "  text: +{add} / -{del} lines across {files} file(s)" => {
            "  文本: +{add} / -{del} 行，涉及 {files} 个文件"
        }

        // ------------------------------------------------------------------
        // Runtime: nested
        // ------------------------------------------------------------------
        "No entries look like nested archives." => "没有看起来是嵌套归档的条目。",
        "Nested archive candidates in {title} ({count}):" => {
            "{title} 中的嵌套归档候选（{count} 个）："
        }
        "\nNested archives are never auto-expanded. Run `nested <bundle> <entry>` to inspect one in memory." => {
            "\n嵌套归档永远不会自动展开。运行 `nested <bundle> <entry>` 可在内存中检查其中一个。"
        }
        "Nested archive: {entry} ({format}, depth {depth})" => {
            "嵌套归档：{entry}（{format}，深度 {depth}）"
        }
        "  entries: {count} ({bytes} uncompressed bytes)" => {
            "  条目: {count} 个（解压后 {bytes} 字节）"
        }
        "  limits : depth <= {depth}, total <= {total} bytes, entry <= {entry} bytes" => {
            "  限制  : 深度 <= {depth}，总计 <= {total} 字节，单条目 <= {entry} 字节"
        }
        "\nFile: {path} ({size} bytes, showing {returned} bytes{truncated}{utf8})" => {
            "\n文件：{path}（{size} 字节，显示 {returned} 字节{truncated}{utf8}）"
        }
        ", truncated" => "，已截断",
        ", not valid UTF-8 (lossy)" => "，不是有效的 UTF-8（已按有损方式显示）",
        "\nNested archive opened in memory only; nothing was extracted to disk." => {
            "\n嵌套归档仅在内存中打开；未向磁盘解压任何内容。"
        }

        // ------------------------------------------------------------------
        // Runtime: merge
        // ------------------------------------------------------------------
        "Cross-host merged view" => "跨主机合并视图",
        "  bundles   : {n}" => "  诊断包    : {n}",
        "  events    : {dated} dated ({shown} shown), {undated} undated ({undated_shown} shown){truncated}" => {
            "  事件      : {dated} 个带日期（显示 {shown} 个），{undated} 个无日期（显示 {undated_shown} 个）{truncated}"
        }
        " [truncated]" => " [已截断]",
        "  findings  : {n}" => "  发现项    : {n}",
        "  clusters  : {n} (window {window}s){capped}" => {
            "  聚类      : {n} 个（窗口 {window} 秒）{capped}"
        }
        " [capped]" => " [已达上限]",
        "\nHosts:" => "\n主机：",
        "  - {label} [{id}] hostname={hostname} os={os} dated={dated} undated={undated} findings={findings}" => {
            "  - {label} [{id}] 主机名={hostname} 系统={os} 带日期={dated} 无日期={undated} 发现项={findings}"
        }
        "\nFindings (most severe first):" => "\n发现项（按严重程度降序）：",
        "  - [{severity}] {host} {rule}: {title} (inferred by rule)" => {
            "  - [{severity}] {host} {rule}：{title}（由规则推断）"
        }
        "\nCorrelation clusters (window {window}s):" => "\n关联聚类（窗口 {window} 秒）：",
        "  - {start} .. {end}  hosts: {hosts}  events: {count} ({errors} error, {warnings} warning){cross}" => {
            "  - {start} .. {end}  主机: {hosts}  事件: {count}（{errors} 错误，{warnings} 警告）{cross}"
        }
        "  CROSS-HOST" => "  跨主机",
        "\nMerged timeline ({dated} dated event(s), showing up to {limit}):" => {
            "\n合并时间线（{dated} 个带日期事件，最多显示 {limit} 个）："
        }
        "  ... {n} more dated event(s) omitted; use --json or raise --limit" => {
            "  ... 还有 {n} 个带日期事件已省略；可使用 --json 或提高 --limit"
        }
        "\nUndated events ({n}; not placed on the UTC axis):" => {
            "\n无日期事件（{n} 个；不放在 UTC 时间轴上）："
        }
        "  ... {n} more undated event(s) omitted; use --json or raise --limit" => {
            "  ... 还有 {n} 个无日期事件已省略；可使用 --json 或提高 --limit"
        }
        "\nNotes:" => "\n备注：",

        // ------------------------------------------------------------------
        // Runtime: notebook
        // ------------------------------------------------------------------
        "Notebook saved: {name} ({id})" => "笔记本已保存：{name}（{id}）",
        "  database: {path}" => "  数据库: {path}",
        "  query   : {query}" => "  查询   : {query}",
        "No saved notebooks in {path}." => "{path} 中没有已保存的笔记本。",
        "Notebook: {name} ({id})" => "笔记本：{name}（{id}）",
        "Bundle  : {title} [{id}]" => "诊断包: {title} [{id}]",
        "Search  : \"{query}\" — {hits} hit(s), {scanned} file(s) scanned, {binary} skipped (binary), {filtered} skipped (filter){truncated}" => {
            "搜索    : \"{query}\" — 命中 {hits} 处，已扫描 {scanned} 个文件，跳过 {binary} 个（二进制），跳过 {filtered} 个（过滤）{truncated}"
        }
        "Timeline: {dated} dated ({shown} shown), {undated} undated{truncated}" => {
            "时间线  : {dated} 个带日期（显示 {shown} 个），{undated} 个无日期{truncated}"
        }
        "  [undated] {severity} {message} ({path})" => "  [无日期] {severity} {message} ({path})",
        "Findings: {n}" => "发现项：{n}",
        "  [{severity}] {rule}: {title} ({category}, {trust})" => {
            "  [{severity}] {rule}：{title}（{category}，{trust}）"
        }
        "Deleted notebook: {name} ({id})" => "已删除笔记本：{name}（{id}）",

        // ------------------------------------------------------------------
        // Runtime: manifest / keygen / plugin-sign / verify
        // ------------------------------------------------------------------
        "Manifest written to {path}" => "清单已写入 {path}",
        "Signature written to {path}" => "签名已写入 {path}",
        "Key id      : {v}" => "密钥 ID     : {v}",
        "Public key  : {v}" => "公钥        : {v}",
        "Share the public key out of band; verification trusts a signature only when --public-key matches it." => {
            "请通过带外方式分享公钥；仅当 --public-key 匹配时校验才会信任该签名。"
        }
        "Ed25519 signing key generated" => "已生成 Ed25519 签名密钥",
        "  key file  : {v}" => "  密钥文件  : {v}",
        "  key id    : {v}" => "  密钥 ID   : {v}",
        "  public key: {v}" => "  公钥      : {v}",
        "  encrypted : {v}" => "  已加密    : {v}",
        "yes (Argon2id + AES-256-GCM)" => "是（Argon2id + AES-256-GCM）",
        "no" => "否",
        "  WARNING   : {v}" => "  警告      : {v}",
        "  Note      : local keys are not a PKI or identity certificate; share the public key out of band." => {
            "  说明      : 本地密钥不是 PKI 或身份证书；请通过带外方式分享公钥。"
        }
        "WASM plugin signed" => "WASM 插件已签名",
        "  wasm       : {v}" => "  wasm       : {v}",
        "  signature  : {v}" => "  签名       : {v}",
        "  key id     : {v}" => "  密钥 ID    : {v}",
        "  public key : {v}" => "  公钥       : {v}",
        "  wasm sha256: {v}" => "  wasm sha256: {v}",
        "  Note       : local keys are not a PKI; share the public key out of band and load with --plugin-signature/--plugin-public-key." => {
            "  说明       : 本地密钥不是 PKI；请通过带外方式分享公钥，并使用 --plugin-signature/--plugin-public-key 加载。"
        }
        "Integrity verification" => "完整性校验",
        "  bundle      : {v}" => "  诊断包      : {v}",
        "  manifest    : {v}" => "  清单        : {v}",
        "  schema      : {v}" => "  结构        : {v}",
        "valid" => "有效",
        "INVALID ({errors})" => "无效（{errors}）",
        "  result      : {v}" => "  结果        : {v}",
        "INTEGRITY VERIFIED" => "完整性已验证",
        "FAILED / INCOMPLETE" => "失败 / 不完整",
        "  signature   : not provided" => "  签名        : 未提供",
        "matches supplied key" => "与提供的密钥匹配",
        "DOES NOT match supplied key" => "与提供的密钥不匹配",
        "no expected key supplied (self-asserted)" => "未提供预期密钥（自我声明）",
        "  signature   : {status} (key {key}, {trusted}){detail}" => {
            "  签名        : {status}（密钥 {key}，{trusted}）{detail}"
        }
        "  authenticity: {v}" => "  真实性      : {v}",
        "SIGNED_TRUSTED — signature verified against supplied key; not a PKI identity" => {
            "SIGNED_TRUSTED — 签名已通过提供的密钥校验；不代表 PKI 身份"
        }
        "INTEGRITY VERIFIED ONLY — origin not authenticated" => {
            "仅完整性已验证 — 来源未经认证"
        }
        "NOT VERIFIED — integrity is not authenticity" => "未校验 — 完整性不等于真实性",
        "  files       : {total} total, {ok} ok, {mismatched} mismatched, {missing} missing, {unexpected} unexpected, {unreadable} unreadable" => {
            "  文件        : 共 {total}，正常 {ok}，不匹配 {mismatched}，缺失 {missing}，多余 {unexpected}，无法读取 {unreadable}"
        }
        "  bundle      : {checked} field(s) checked, {mismatched} mismatched" => {
            "  诊断包      : 已检查 {checked} 个字段，{mismatched} 个不匹配"
        }
        "  - {status} {field}: expected {expected}, actual {actual}" => {
            "  - {status} {field}：预期 {expected}，实际 {actual}"
        }
        "  - Unexpected {entry}" => "  - 多余条目 {entry}",
        "  note        : {note}" => "  备注        : {note}",

        // ------------------------------------------------------------------
        // Runtime: enum values shown in text output
        // ------------------------------------------------------------------
        "critical" => "严重",
        "error" => "错误",
        "warning" => "警告",
        "info" => "信息",
        "debug" => "调试",
        "system" => "系统",
        "network" => "网络",
        "security" => "安全",
        "process" => "进程",
        "service" => "服务",
        "stable" => "稳定",
        "beta" => "测试版",
        "experimental" => "实验性",
        "Parsed" => "已解析",
        "Partial" => "部分解析",
        "Unparsed" => "未解析",
        "Failed" => "失败",
        "Pending" => "待处理",
        "NotVerified" => "未验证",
        "IntegrityVerifiedOnly" => "仅完整性已验证",
        "SignedTrusted" => "已签名且可信",
        "Observed" => "观测",
        "Inferred" => "推断",
        "Unknown" => "未知",
        "logs" => "日志",
        "services" => "服务",
        "containers" => "容器",
        "reliability" => "可靠性",
        "data_quality" => "数据质量",
        "config" => "配置",
        "packages" => "软件包",
        "host" => "主机",
        "runtime" => "运行时",
        "network_config" => "网络配置",
        "hardware" => "硬件",
        "other" => "其他",
        "Yes" => "是",
        "No" => "否",

        // ------------------------------------------------------------------
        // Runtime: export / adapters / errors
        // ------------------------------------------------------------------
        "Exported {format} report ({version}, redaction {redaction}) to {path}" => {
            "已导出 {format} 报告（{version}，脱敏 {redaction}）到 {path}"
        }
        "on" => "开启",
        "OFF" => "关闭",
        "Collecting local system information" => "正在采集本地系统信息",
        "refusing to overwrite existing output {path} (pass --force to replace it)" => {
            "拒绝覆盖已有输出 {path}（如需替换请指定 --force）"
        }
        "Collected {files} file(s) into {path} (redaction {redaction})" => {
            "已采集 {files} 个文件到 {path}（脱敏 {redaction}）"
        }
        "--max-log-bytes must be greater than 0" => "--max-log-bytes 必须大于 0",

        // ------------------------------------------------------------------
        // Stage 2 (v0.7.0): spec / schema / plugin-verify / signed plugins
        // ------------------------------------------------------------------
        "Refuse to load any --plugin that is not verified by --plugin-signature and --plugin-public-key. Unsigned plugins are rejected instead of loaded" => {
            "拒绝加载任何未经 --plugin-signature 与 --plugin-public-key 校验的 --plugin。未签名插件会被拒绝而不是加载"
        }
        "Print the DiagHarbor format specification version and bundled schema inventory" => {
            "输出 DiagHarbor 格式规范版本及内置 JSON Schema 清单"
        }
        "Print a bundled JSON Schema (bundle, event, finding, manifest, collection or all)" => {
            "输出内置 JSON Schema（bundle、event、finding、manifest、collection 或 all）"
        }
        "Verify a detached Ed25519 signature over a WebAssembly plugin module" => {
            "校验 WebAssembly 插件模块的分离式 Ed25519 签名"
        }
        "Verify a detached Ed25519 signature over a WebAssembly plugin module. Exit code 6 when verification fails." => {
            "校验 WebAssembly 插件模块的分离式 Ed25519 签名。校验失败时退出码为 6。"
        }
        "Verify a detached Ed25519 signature over a WebAssembly plugin module. Exit code 6 when verification fails" => {
            "校验 WebAssembly 插件模块的分离式 Ed25519 签名。校验失败时退出码为 6"
        }
        "Schema name: bundle, event, finding, manifest, collection or all. Omit to list names" => {
            "Schema 名称：bundle、event、finding、manifest、collection 或 all。省略则列出所有名称"
        }
        "WebAssembly plugin module to verify" => "要校验的 WebAssembly 插件模块",
        "Detached signature JSON produced by `plugin-sign`" => {
            "由 `plugin-sign` 生成的分离式签名 JSON"
        }
        "Expected Ed25519 public key (hex or key JSON file)" => {
            "预期的 Ed25519 公钥（十六进制或密钥 JSON 文件）"
        }
        "{app} format specification v{version}" => "{app} 格式规范 v{version}",
        "  IR schema            : {v}" => "  IR schema            : {v}",
        "  Collection schema    : {v}" => "  采集包 schema        : {v}",
        "  Adapter API          : v{v}" => "  适配器 API           : v{v}",
        "  Plugin ABI           : v{v}" => "  插件 ABI             : v{v}",
        "  Report format        : {v}" => "  报告格式             : {v}",
        "  Bundled JSON Schemas : {v}" => "  内置 JSON Schema     : {v}",
        "  Specification        : docs/SPECIFICATION.md" => "  规范文档             : docs/SPECIFICATION.md",
        "unknown schema '{name}' (expected bundle, event, finding, manifest, collection or all)" => {
            "未知的 schema '{name}'（可选：bundle、event、finding、manifest、collection 或 all）"
        }
        "--require-plugin-signature requires --plugin-signature and --plugin-public-key" => {
            "--require-plugin-signature 需要同时提供 --plugin-signature 与 --plugin-public-key"
        }
        "WASM plugin signature verified" => "WASM 插件签名校验通过",
        "WASM plugin signature verification failed" => "WASM 插件签名校验失败",
        "  status     : {v}" => "  状态       : {v}",
        "  trusted key: {v}" => "  可信公钥   : {v}",
        "  detail     : {v}" => "  详情       : {v}",
        "match" => "匹配",
        "mismatch" => "不匹配",
        "error[{code}]: {message}" => "错误[{code}]：{message}",

        // ------------------------------------------------------------------
        // Stage 3 (v0.8.0): issue tracker integrations
        // ------------------------------------------------------------------
        "Draft or create a GitHub, GitLab or Jira issue from a diagnostic bundle" => {
            "根据诊断包起草或创建 GitHub、GitLab 或 Jira 问题单"
        }
        "Bundle path. Omit when using --collect to collect the local system first" => {
            "诊断包路径。使用 --collect 先采集本地系统时可省略"
        }
        "Issue tracker: github, gitlab or jira" => "问题跟踪平台：github、gitlab 或 jira",
        "GitHub repository (owner/repo) or GitLab project path / numeric id" => {
            "GitHub 仓库（owner/repo）或 GitLab 项目路径 / 数字 ID"
        }
        "Jira project key (required for --target jira)" => "Jira 项目键（--target jira 时必填）",
        "Jira base URL, e.g. https://acme.atlassian.net. Defaults to $JIRA_BASE_URL" => {
            "Jira 基础 URL，例如 https://acme.atlassian.net。默认读取 $JIRA_BASE_URL"
        }
        "Override the tracker API base URL (GitHub Enterprise, self-hosted GitLab, Jira)" => {
            "覆盖跟踪平台的 API 基础 URL（GitHub Enterprise、自建 GitLab、Jira）"
        }
        "Issue title override" => "覆盖问题单标题",
        "Label to apply (repeatable)" => "要添加的标签（可重复指定）",
        "Jira issue type name (default Bug)" => "Jira 问题类型名称（默认 Bug）",
        "Extra note appended to the issue body (for example where the bundle is attached)" => {
            "附加到问题单正文末尾的补充说明（例如诊断包附件的存放位置）"
        }
        "Disable the default redaction pass over the issue title and body" => {
            "禁用对问题单标题和正文的默认脱敏处理"
        }
        "Maximum number of findings included in the issue body" => {
            "问题单正文中包含的最大发现数量"
        }
        "Create the issue through the tracker API. Without this flag only the draft is printed" => {
            "通过跟踪平台 API 创建问题单。不加此参数时仅打印草稿"
        }
        "Environment variable holding the API token (defaults: GITHUB_TOKEN/GH_TOKEN, GITLAB_TOKEN, JIRA_TOKEN)" => {
            "保存 API 令牌的环境变量名（默认：GITHUB_TOKEN/GH_TOKEN、GITLAB_TOKEN、JIRA_TOKEN）"
        }
        "Collect the local system into a DiagHarbor Collection at this path first, then draft from it" => {
            "先采集本地系统到该路径的 DiagHarbor 采集包，再据此起草问题单"
        }
        "Log file to include with --collect (repeatable)" => {
            "随 --collect 一起包含的日志文件（可重复指定）"
        }
        "Also include well-known system logs with --collect" => "随 --collect 同时包含常见系统日志",
        "Maximum bytes kept per log file with --collect (tail)" => {
            "随 --collect 时每个日志文件保留的最大字节数（取末尾）"
        }
        "Allow replacing an existing --collect output or --out file" => {
            "允许替换已有的 --collect 输出或 --out 文件"
        }
        "Write the issue draft JSON to this file" => "将问题单草稿 JSON 写入该文件",
        "issue requires a bundle path or --collect OUT" => "issue 命令需要诊断包路径或 --collect OUT",
        "--collect cannot be combined with a bundle path" => "--collect 不能与诊断包路径同时使用",
        "Creating {target} issue at {endpoint}" => "正在 {endpoint} 创建 {target} 问题单",
        "Issue draft for {target}" => "{target} 问题单草稿",
        "Endpoint: {endpoint}" => "接口：{endpoint}",
        "Title: {title}" => "标题：{title}",
        "Labels: {labels}" => "标签：{labels}",
        "Redaction: applied ({n} replacement(s))" => "脱敏：已应用（{n} 处替换）",
        "Redaction: disabled" => "脱敏：已禁用",
        "Saved: {path}" => "已保存：{path}",
        "Created {target} issue {key}: {url}" => "已创建 {target} 问题单 {key}：{url}",
        "Created {target} issue {key}" => "已创建 {target} 问题单 {key}",
        "Draft only — pass --create to submit it to the tracker" => {
            "仅为草稿——传入 --create 可提交到跟踪平台"
        }
        "unable to write {path}: {e}" => "无法写入 {path}：{e}",
        // Stage 4 (v0.9.0) — self-hosted diagnostic center client.
        "Manage bundles on a self-hosted DiagHarbor diagnostic center" => {
            "在自建 DiagHarbor 诊断中心上管理诊断包"
        }
        "Center base URL, e.g. http://127.0.0.1:8787. Defaults to $DIAGHARBOR_CENTER_URL" => {
            "诊断中心地址，例如 http://127.0.0.1:8787。默认为 $DIAGHARBOR_CENTER_URL"
        }
        "Environment variable holding the bearer token (default: DIAGHARBOR_CENTER_TOKEN)" => {
            "保存 Bearer 令牌的环境变量（默认：DIAGHARBOR_CENTER_TOKEN）"
        }
        "Check that a diagnostic center is reachable" => "检查诊断中心是否可达",
        "Show the authenticated center user and role" => "显示当前认证的成员及其角色",
        "Upload a bundle archive to the center" => "将诊断包归档上传到诊断中心",
        "Bundle archive to upload (ZIP, 7z, TAR, TAR.GZ or TAR.XZ)" => {
            "要上传的诊断包归档（ZIP、7z、TAR、TAR.GZ 或 TAR.XZ）"
        }
        "Name stored with the bundle. Defaults to the file name" => {
            "诊断包的存储名称。默认为文件名"
        }
        "List bundles stored on the center" => "列出诊断中心上存储的诊断包",
        "Show one bundle record" => "显示单个诊断包记录",
        "Bundle id (for example bnd-0123456789abcdef)" => {
            "诊断包 ID（例如 bnd-0123456789abcdef）"
        }
        "Render a stored bundle as an HTML, Markdown or JSON report" => {
            "将已存储的诊断包渲染为 HTML、Markdown 或 JSON 报告"
        }
        "Report format: html, markdown or json" => "报告格式：html、markdown 或 json",
        "Disable the default redaction pass" => "禁用默认的脱敏处理",
        "Write the report to this file instead of stdout. Refuses to overwrite unless --force is given" => {
            "将报告写入此文件而不是标准输出。未指定 --force 时拒绝覆盖"
        }
        "Allow replacing an existing --output file" => "允许替换已存在的 --output 文件",
        "Show the merged timeline of a stored bundle" => "显示已存储诊断包的合并时间线",
        "Maximum number of timeline entries" => "时间线条目的最大数量",
        "Search file contents of a stored bundle" => "搜索已存储诊断包的文件内容",
        "Search query (literal, or regex with --regex)" => {
            "搜索关键词（字面量，或配合 --regex 使用正则表达式）"
        }
        "Treat the query as a regular expression" => "将搜索关键词视为正则表达式",
        "Maximum number of hits" => "匹配结果的最大数量",
        "Merge several stored bundles for cross-host fault analysis" => {
            "合并多个已存储的诊断包以进行跨主机故障分析"
        }
        "Bundle ids to analyze together" => "要一起分析的诊断包 ID",
        "Download a stored bundle archive" => "下载已存储的诊断包归档",
        "Output file. Refuses to overwrite unless --force is given" => {
            "输出文件。未指定 --force 时拒绝覆盖"
        }
        "Delete a stored bundle" => "删除已存储的诊断包",
        "List center users (admin only)" => "列出诊断中心成员（仅管理员）",
        "Create a center user and print its token once (admin only)" => {
            "创建诊断中心成员并仅显示一次令牌（仅管理员）"
        }
        "User name" => "成员名称",
        "User role: admin, member or viewer" => "成员角色：admin、member 或 viewer",
        "Delete a center user (admin only)" => "删除诊断中心成员（仅管理员）",
        "center server URL is required: pass --server URL or set DIAGHARBOR_CENTER_URL" => {
            "需要诊断中心地址：请传入 --server URL 或设置 DIAGHARBOR_CENTER_URL"
        }
        "environment variable {var} is not set or empty (center bearer token)" => {
            "环境变量 {var} 未设置或为空（诊断中心 Bearer 令牌）"
        }
        "Diagnostic center {server} is healthy (API v{version}, {bundles} bundle(s))" => {
            "诊断中心 {server} 运行正常（API v{version}，{bundles} 个诊断包）"
        }
        "Signed in as {name} ({role})" => "已登录为 {name}（{role}）",
        "Bundle {id} already exists on the center ({name}, {findings} finding(s))" => {
            "诊断包 {id} 已存在于诊断中心（{name}，{findings} 条发现）"
        }
        "Uploaded bundle {id} to the center ({name}, {findings} finding(s))" => {
            "已上传诊断包 {id} 到诊断中心（{name}，{findings} 条发现）"
        }
        "No bundles stored on the center" => "诊断中心尚未存储任何诊断包",
        "Bundles on the center:" => "诊断中心上的诊断包：",
        "  {id}  {name}  by {uploaded_by}  {uploaded_at}  findings={findings} critical={critical}" => {
            "  {id}  {name}  上传者 {uploaded_by}  {uploaded_at}  发现={findings} 严重={critical}"
        }
        "Bundle       : {id}" => "诊断包       : {id}",
        "Name         : {name}" => "名称         : {name}",
        "Title        : {title}" => "标题         : {title}",
        "Host         : {host}" => "主机         : {host}",
        "SHA-256      : {sha}" => "SHA-256      : {sha}",
        "Size         : {size} bytes" => "大小         : {size} 字节",
        "Uploaded by  : {by} at {at}" => "上传者       : {by}，时间 {at}",
        "Adapter      : {adapter} ({adapter_name})" => "适配器       : {adapter}（{adapter_name}）",
        "Parse status : {status}" => "解析状态     : {status}",
        "Findings     : {findings} ({critical} critical)" => {
            "发现         : {findings} 条（{critical} 条严重）"
        }
        "Events       : {events} ({errors} errors, {warnings} warnings)" => {
            "事件         : {events} 条（{errors} 条错误，{warnings} 条警告）"
        }
        "Files        : {files}" => "文件         : {files}",
        "Schema       : {schema}" => "Schema       : {schema}",
        "Saved {format} report for {id} to {path} ({size} bytes)" => {
            "已将 {id} 的 {format} 报告保存到 {path}（{size} 字节）"
        }
        "Timeline for {id}: {dated} dated, {undated} undated, truncated={truncated}" => {
            "{id} 的时间线：{dated} 条带时间，{undated} 条无时间，已截断={truncated}"
        }
        "{ts} [{severity}] {message}" => "{ts} [{severity}] {message}",
        "No matches for {query} in {id}" => "在 {id} 中未找到与 {query} 匹配的内容",
        "Search results for {query} in {id}: {n} hit(s)" => {
            "在 {id} 中搜索 {query} 的结果：{n} 条匹配"
        }
        "Results truncated — raise --limit for more hits" => {
            "结果已截断——可提高 --limit 获取更多匹配"
        }
        "{path}:{line}:{column}: {text}" => "{path}:{line}:{column}: {text}",
        "Analyzed {n} bundle(s): {hosts} host(s), {events} event(s), {findings} finding(s), {clusters} cluster(s)" => {
            "已分析 {n} 个诊断包：{hosts} 台主机，{events} 条事件，{findings} 条发现，{clusters} 个关联簇"
        }
        "Analysis was truncated — narrow the inputs for full detail" => {
            "分析结果已截断——请缩小输入范围以查看完整内容"
        }
        "  cluster {start} .. {end}  hosts=[{hosts}]  events={events}  errors={errors}  warnings={warnings}" => {
            "  关联簇 {start} .. {end}  主机=[{hosts}]  事件={events}  错误={errors}  警告={warnings}"
        }
        "Downloaded bundle {id} to {path} ({size} bytes)" => {
            "已下载诊断包 {id} 到 {path}（{size} 字节）"
        }
        "Deleted bundle {id} from the center" => "已从诊断中心删除诊断包 {id}",
        "Users on the center:" => "诊断中心成员：",
        "  {name}  {role}" => "  {name}  {role}",
        "Created user {name} ({role})" => "已创建成员 {name}（{role}）",
        "Token (shown once): {token}" => "令牌（仅显示一次）：{token}",
        "Deleted user {name}" => "已删除成员 {name}",
        _ => return None,
    })
}
