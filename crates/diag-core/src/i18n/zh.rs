//! Simplified Chinese catalog for backend-authored text.
//!
//! Keys are the canonical English source strings. Missing keys fall back to
//! English at the call site, so the catalog can grow incrementally without
//! ever returning an empty or invented message.

pub(super) fn lookup(key: &str) -> Option<&'static str> {
    Some(match key {
        // --- DiagError envelope -------------------------------------------
        "I/O error: {detail}" => "I/O 错误：{detail}",
        "invalid archive: {detail}" => "无效的归档：{detail}",
        "security policy violation: {detail}" => "安全策略违规：{detail}",
        "unsupported format: {detail}" => "不支持的格式：{detail}",
        "entry not found: {detail}" => "未找到条目：{detail}",
        "limit exceeded: {detail}" => "超出限制：{detail}",
        "operation cancelled" => "操作已取消",
        "parse error: {detail}" => "解析错误：{detail}",
        "schema error: {detail}" => "Schema 校验错误：{detail}",
        "adapter error: {detail}" => "适配器错误：{detail}",
        "verification failed: {detail}" => "校验失败：{detail}",
        "export error: {detail}" => "导出错误：{detail}",
        "storage error: {detail}" => "存储错误：{detail}",
        "not found: {detail}" => "未找到：{detail}",

        // --- SecurityViolation --------------------------------------------
        "path traversal is not allowed: {detail}" => "不允许路径穿越：{detail}",
        "absolute paths are not allowed: {detail}" => "不允许绝对路径：{detail}",
        "invalid entry name: {detail}" => "无效的条目名称：{detail}",
        "duplicate entry path after normalization: {detail}" => {
            "规范化后存在重复条目路径：{detail}"
        }
        "too many archive entries: {found} exceeds limit {limit}" => {
            "归档条目过多：{found} 超过上限 {limit}"
        }
        "entry is too large: {path} is {size} bytes, limit is {limit} bytes" => {
            "条目过大：{path} 为 {size} 字节，上限为 {limit} 字节"
        }
        "total uncompressed size {size} bytes exceeds limit {limit} bytes" => {
            "解压后总大小 {size} 字节超过上限 {limit} 字节"
        }
        "compression ratio {ratio}:1 exceeds limit {limit}:1 for {path}" => {
            "压缩比 {ratio}:1 超过上限 {limit}:1（{path}）"
        }
        "nested archive depth {depth} exceeds limit {limit}" => {
            "嵌套归档深度 {depth} 超过上限 {limit}"
        }
        "entry is not a regular file: {detail}" => "条目不是常规文件：{detail}",
        "unable to verify declared size for {path}: {reason}" => {
            "无法验证 {path} 的声明大小：{reason}"
        }

        // --- Built-in findings (diag-core rules) --------------------------
        "{count} critical event(s) indicate possible crash or memory exhaustion" => {
            "{count} 个严重事件，可能表示崩溃或内存耗尽"
        }
        "One or more log lines contain critical severity or kernel panic / OOM indicators. Review the cited lines to confirm impact." => {
            "一条或多条日志包含严重级别或 kernel panic / OOM 指示。请查看引用的日志行以确认影响。"
        }
        "Inspect the cited events and correlate with service restarts and memory metrics." => {
            "检查引用的事件，并与服务重启和内存指标进行关联。"
        }
        "{count} error events in {path}" => "{path} 中有 {count} 个错误事件",
        "The log source `{path}` contains {count} error-level events. This rule reports frequency, not root cause." => {
            "日志来源 `{path}` 包含 {count} 个错误级别事件。此规则报告的是出现频率，而非根本原因。"
        }
        "Open the timeline around the first error and inspect surrounding context." => {
            "打开第一个错误附近的时间线并检查上下文。"
        }
        "{count} security-related event(s) detected" => "检测到 {count} 个安全相关事件",
        "Log lines matched security keywords such as authentication failure, sudo denial, or SELinux/AppArmor denial. Keyword classification can produce false positives." => {
            "日志行匹配了认证失败、sudo 拒绝或 SELinux/AppArmor 拒绝等安全关键词。关键词分类可能产生误报。"
        }
        "Validate each cited line in its original log context before drawing conclusions." => {
            "在得出结论之前，请在原始日志上下文中验证每一行引用。"
        }
        "{count} service(s) reported as failed" => "{count} 个服务被报告为失败",
        "Service status output marks the cited services as failed at collection time." => {
            "服务状态输出在采集时将引用的服务标记为失败。"
        }
        "Check each service's unit logs for the first failure." => {
            "检查每个服务的单元日志以找到首次失败。"
        }
        "{count} container(s) are not running cleanly" => "{count} 个容器未正常运行",
        "Container state output contains exited, dead, restarting, or crash indicators." => {
            "容器状态输出包含 exited、dead、restarting 或 crash 指示。"
        }
        "Inspect the container runtime state and pod logs cited in the bundle." => {
            "检查诊断包中引用的容器运行时状态和 Pod 日志。"
        }
        "{count} timestamped event(s) have no explicit timezone" => {
            "{count} 个带时间戳的事件没有明确的时区"
        }
        "These timestamps were preserved verbatim but are not placed on the UTC timeline, because assuming a timezone would fabricate evidence." => {
            "这些时间戳被原样保留，但未放到 UTC 时间线上，因为假定时区会伪造证据。"
        }
        "Interpret these events within their original log file order or supply the host timezone from a trusted source." => {
            "请按原始日志文件顺序理解这些事件，或从可信来源提供主机时区。"
        }
        "{count} log source(s) could not be fully parsed" => "{count} 个日志来源无法完整解析",
        "The parser could not extract structured events from these sources. The raw files remain available in the Explorer." => {
            "解析器无法从这些来源中提取结构化事件。原始文件仍可在资源管理器中查看。"
        }
        "Inspect the raw files or contribute an adapter/parser improvement for this format." => {
            "检查原始文件，或为该格式贡献适配器/解析器改进。"
        }

        // --- Adapter limitations ------------------------------------------
        "No source-specific adapter matched. Only the archive inventory, well-known system files and log files were interpreted; all other files are preserved as raw evidence." => {
            "没有匹配到专用适配器。仅解释了归档清单、已知系统文件和日志文件；所有其他文件均作为原始证据保留。"
        }
        "No files were recognized as logs, so no timeline events were extracted." => {
            "没有文件被识别为日志，因此未提取时间线事件。"
        }
        "Only recognized command outputs (rpm/dpkg package lists and systemctl list-units) are structured; all other sos_commands outputs remain raw evidence." => {
            "仅结构化已识别的命令输出（rpm/dpkg 软件包列表和 systemctl list-units）；其余 sos_commands 输出保留为原始证据。"
        }
        "Fields inside sos_reports/manifest.json are not mapped into the IR because the upstream schema is not treated as a stable public contract." => {
            "sos_reports/manifest.json 中的字段未映射到 IR，因为上游 schema 不被视为稳定的公共契约。"
        }
        "Only <summary> fields from summary.xml, the rpm.txt NAME/DISTRIBUTION/VERSION table, the systemd.txt list-units table, basic-environment.txt uname output and recognized log files are structured; all other supportconfig files remain raw evidence." => {
            "仅结构化 summary.xml 中的 <summary> 字段、rpm.txt 的 NAME/DISTRIBUTION/VERSION 表、systemd.txt 的 list-units 表、basic-environment.txt 的 uname 输出以及已识别的日志文件；其余 supportconfig 文件保留为原始证据。"
        }
        "summary.xml <customer>, <products> and the supportconfig header/contact information are preserved as raw evidence and not mapped into the IR." => {
            "summary.xml 中的 <customer>、<products> 以及 supportconfig 头部/联系信息作为原始证据保留，不映射到 IR。"
        }
        "Redaction performed by the bundle producer is not independently verified." => {
            "诊断包生产方执行的脱敏未经独立验证。"
        }
        "Only cluster-info/cluster_version.json and pod JSON under cluster-resources/pods/ are structured. Other cluster resources, host collectors and custom collectors remain raw evidence." => {
            "仅结构化 cluster-info/cluster_version.json 和 cluster-resources/pods/ 下的 Pod JSON。其他集群资源、主机采集器和自定义采集器保留为原始证据。"
        }
        "Redaction performed by Troubleshoot is a producer claim and is not independently verified by DiagHarbor." => {
            "Troubleshoot 执行的脱敏属于生产方声明，DiagHarbor 不会独立验证。"
        }
        "DevDiag findings are producer-generated inferences imported from report.json/findings.json; they are marked inferred and cite the producer's evidence labels, which may not be archive paths." => {
            "DevDiag 发现是从 report.json/findings.json 导入的生产方推断；它们被标记为推断，并引用生产方的证据标签，这些标签可能不是归档路径。"
        }
        "Capsule entries were redacted by DevDiag before packaging. The producer-reported redaction_status is not independently verified. Snapshot collector JSON is preserved as raw evidence." => {
            "胶囊条目在打包前已由 DevDiag 脱敏。生产方报告的 redaction_status 未经独立验证。快照采集器 JSON 保留为原始证据。"
        }
        "ReproPack redaction is best-effort and performed by the producer before packaging; it is not independently verified." => {
            "ReproPack 脱敏由生产方在打包前尽力执行，未经独立验证。"
        }
        "run.sh and repo/ contents are preserved as raw evidence and are never executed or applied." => {
            "run.sh 和 repo/ 内容作为原始证据保留，绝不会被执行或应用。"
        }
        "Collection manifest facts (host, hardware, processes, network) are self-reported by diagharbor-collect and imported as observed from the manifest; raw command output and system files are preserved as evidence." => {
            "采集包清单中的事实（主机、硬件、进程、网络）由 diagharbor-collect 自行报告，并按清单中的观察值导入；原始命令输出和系统文件作为证据保留。"
        }
        "Collected files were redacted by diagharbor-collect before packaging when redaction was enabled. The producer-reported redaction claim is not independently verified." => {
            "启用脱敏时，采集到的文件在打包前已由 diagharbor-collect 脱敏。生产方报告的脱敏声明未经独立验证。"
        }
        "producer-reported redaction applied: yes" => "生产方报告的脱敏：已启用",
        "producer-reported redaction applied: no" => "生产方报告的脱敏：未启用",

        // --- Adapter source notes / warnings (exact) ----------------------
        "Troubleshoot analysis.json is preserved as raw evidence; upstream analyzer outcomes are not imported as DiagHarbor findings." => {
            "Troubleshoot analysis.json 作为原始证据保留；上游分析器结果不会作为 DiagHarbor 发现导入。"
        }
        "run.sh is present as raw evidence and is never executed by DiagHarbor" => {
            "run.sh 作为原始证据存在，DiagHarbor 绝不会执行它"
        }
        "findings.json is not a JSON array; findings not imported" => {
            "findings.json 不是 JSON 数组；未导入发现"
        }

        // --- Source check details -----------------------------------------
        "stored before source fingerprinting was available" => {
            "在引入来源指纹功能之前存储"
        }
        "source path no longer exists or is unreadable" => "来源路径已不存在或无法读取",
        "modification time changed" => "修改时间已变化",
        "content hash matches stored SHA-256" => "内容哈希与存储的 SHA-256 一致",
        "no stored content hash to compare" => "没有可比较的已存储内容哈希",
        "size and modification time unchanged; no stored content hash" => {
            "大小和修改时间未变化；没有已存储的内容哈希"
        }
        "content hash unavailable" => "内容哈希不可用",
        "size and modification time unchanged; content hash unavailable" => {
            "大小和修改时间未变化；内容哈希不可用"
        }

        // --- Merge / notebook notes (exact) -------------------------------
        "No bundles were supplied; nothing to merge." => "未提供诊断包；没有可合并的内容。",
        "Cross-host ordering assumes host clocks are roughly synchronized; clock skew cannot be detected from bundle contents." => {
            "跨主机排序假定各主机时钟大致同步；无法从诊断包内容检测时钟偏差。"
        }
        "Correlation clustering is disabled (window 0s)." => "关联聚类已禁用（窗口 0s）。",
        "Undated events were excluded by a time range." => "无日期事件已被时间范围排除。",

        // --- Common error details (exact) ---------------------------------
        "archive passphrase must not be empty" => "归档口令不能为空",
        "--plugin-signature/--plugin-public-key require at least one --plugin" => {
            "--plugin-signature/--plugin-public-key 至少需要一个 --plugin"
        }
        "passphrase must not be empty when encrypting a signing key" => {
            "加密签名密钥时口令不能为空"
        }
        "signing key encryption parameters must be non-zero" => "签名密钥加密参数不能为零",
        "signing key file contains both a private_key and an encryption block" => {
            "签名密钥文件同时包含 private_key 和 encryption 块"
        }
        "signing key file is already encrypted" => "签名密钥文件已加密",
        "--sign-key requires --output so the exact signed manifest bytes are stored" => {
            "--sign-key 需要配合 --output，以便保存精确的已签名清单字节"
        }
        "--signature-out requires --sign-key" => "--signature-out 需要配合 --sign-key",
        "millisecond windows are not supported; use seconds (s), minutes (m) or hours (h)" => {
            "不支持毫秒窗口；请使用秒（s）、分钟（m）或小时（h）"
        }
        "--regex, --case-sensitive, --search-path and --ext require --search" => {
            "--regex、--case-sensitive、--search-path 和 --ext 需要配合 --search"
        }
        "--diff-with must refer to a different bundle" => "--diff-with 必须指向另一个诊断包",
        "--plugin-signature and --plugin-public-key must be supplied together" => {
            "--plugin-signature 和 --plugin-public-key 必须同时提供"
        }
        "--passphrase-env requires --sign-key" => "--passphrase-env 需要配合 --sign-key",
        "--public-key requires --signature" => "--public-key 需要配合 --signature",
        "signing key encryption salt/nonce have unexpected lengths" => {
            "签名密钥加密 salt/nonce 长度异常"
        }
        "search query must not be empty" => "搜索查询不能为空",
        "search query is too long (max 4096 bytes)" => "搜索查询过长（最多 4096 字节）",
        "custom redaction rule id must not be empty" => "自定义脱敏规则 ID 不能为空",
        "bundle is missing string field schema_version" => {
            "诊断包缺少字符串字段 schema_version"
        }
        "notebook description is too long (max 500 characters)" => {
            "笔记本描述过长（最多 500 个字符）"
        }
        "report kind must not be empty" => "报告类型不能为空",
        "notebook name must not be empty" => "笔记本名称不能为空",
        "notebook name is too long (max 120 characters)" => {
            "笔记本名称过长（最多 120 个字符）"
        }
        "signing key file public_key does not match its private_key" => {
            "签名密钥文件的 public_key 与 private_key 不匹配"
        }
        "signing key file key_id does not match its public key" => {
            "签名密钥文件的 key_id 与其公钥不匹配"
        }
        "failed to decrypt signing key: wrong passphrase or corrupted key file" => {
            "解密签名密钥失败：口令错误或密钥文件已损坏"
        }
        "file is not a DiagHarbor Ed25519 signing key" => {
            "文件不是 DiagHarbor Ed25519 签名密钥"
        }
        "notebook search query must not be empty" => "笔记本搜索查询不能为空",
        "notebook search query is too long (max 4096 bytes)" => {
            "笔记本搜索查询过长（最多 4096 字节）"
        }
        "signing key file is encrypted; supply a passphrase to use it" => {
            "签名密钥文件已加密；请提供口令后再使用"
        }
        "notebook query must define at least one of search, timeline or findings" => {
            "笔记本查询必须至少定义 search、timeline 或 findings 之一"
        }
        "WASM plugin supported_versions must contain at most 32 short printable strings" => {
            "WASM 插件的 supported_versions 最多包含 32 个简短可打印字符串"
        }
        "WASM plugin source_reference must be at most 300 printable characters" => {
            "WASM 插件的 source_reference 最多 300 个可打印字符"
        }
        "WASM plugin name must not contain control characters" => {
            "WASM 插件名称不能包含控制字符"
        }
        "WASM plugin version must be 1-32 printable characters" => {
            "WASM 插件版本必须为 1-32 个可打印字符"
        }
        "ReproPack manifest repropack.json not found" => "未找到 ReproPack 清单 repropack.json",
        "SOSReport structure not found in archive" => "归档中未找到 SOSReport 结构",
        "DevDiag capsule manifest not found" => "未找到 DevDiag 胶囊清单",
        "Troubleshoot support bundle structure not found" => "未找到 Troubleshoot 支持包结构",
        "WASM plugin runner stdin unavailable" => "WASM 插件运行器的 stdin 不可用",
        "WASM plugin runner stdout unavailable" => "WASM 插件运行器的 stdout 不可用",
        "WASM plugin is empty" => "WASM 插件为空",
        "an expected public key is required to verify a WASM plugin signature" => {
            "验证 WASM 插件签名需要提供预期公钥"
        }
        "WASM plugin id 'generic' is reserved for the built-in fallback adapter" => {
            "WASM 插件 ID 'generic' 为内置后备适配器保留"
        }
        "WASM plugin name must be 1-100 characters" => "WASM 插件名称必须为 1-100 个字符",
        "WASM plugin runner I/O thread panicked" => "WASM 插件运行器 I/O 线程异常退出",
        "plugin request length does not fit in i32" => "插件请求长度超出 i32 范围",
        "malformed 7z archive" => "7z 归档格式错误",
        "ZIP member not found" => "未找到 ZIP 成员",
        "invalid 7z signature" => "无效的 7z 签名",
        "7z entry not found" => "未找到 7z 条目",
        "--file requires a nested archive entry path" => "--file 需要提供嵌套归档条目路径",
        "empty duration" => "时长为空",
        "ZIP decryption failed: wrong passphrase or corrupted encrypted entry" => {
            "ZIP 解密失败：口令错误或加密条目已损坏"
        }
        "--from must not be later than --to" => "--from 不能晚于 --to",
        "nested archive depth must increase by exactly one" => "嵌套归档深度必须恰好增加 1",
        "7z archive is encrypted; a passphrase is required" => "7z 归档已加密，需要提供口令",
        "SUSE supportconfig structure not found in archive" => {
            "归档中未找到 SUSE supportconfig 结构"
        }
        "unrecognized container (expected ZIP, 7z, TAR, TAR.GZ, TAR.XZ or a directory)" => {
            "无法识别的容器（应为 ZIP、7z、TAR、TAR.GZ、TAR.XZ 或目录）"
        }
        "7z decryption or integrity check failed (wrong passphrase or corrupted header)" => {
            "7z 解密或完整性校验失败（口令错误或头部损坏）"
        }
        "7z headers stored in an external stream are not supported" => {
            "不支持存储在外部流中的 7z 头部"
        }
        "7z decryption failed: wrong passphrase or corrupted encrypted data" => {
            "7z 解密失败：口令错误或加密数据已损坏"
        }
        "7z decryption or integrity check failed (wrong passphrase or corrupted entry)" => {
            "7z 解密或完整性校验失败（口令错误或条目损坏）"
        }
        "integrity verification failed or was incomplete" => "完整性校验失败或不完整",
        "manifest signature verification failed" => "清单签名校验失败",
        "WASM plugin runner returned an invalid response" => "WASM 插件运行器返回了无效响应",
        "invalid WASM plugin module: {e}" => "无效的 WASM 插件模块：{e}",
        "failed to serialize JSON output: {e}" => "序列化 JSON 输出失败：{e}",
        "failed to format document: {e}" => "格式化文档失败：{e}",
        "failed to serialize plugin record: {e}" => "序列化插件记录失败：{e}",
        "failed to start WASM plugin worker thread: {e}" => "启动 WASM 插件工作线程失败：{e}",
        "failed to wait for WASM plugin runner: {e}" => "等待 WASM 插件运行器失败：{e}",
        "failed to start WASM plugin runner {path}: {e}" => {
            "启动 WASM 插件运行器 {path} 失败：{e}"
        }
        "failed to configure plugin fuel budget: {e}" => "配置插件燃料预算失败：{e}",
        "failed to encode plugin request: {e}" => "编码插件请求失败：{e}",
        "failed to encode plugin runner request: {e}" => "编码插件运行器请求失败：{e}",
        "failed to start plugin runner I/O thread: {e}" => "启动插件运行器 I/O 线程失败：{e}",
        "failed to serialize manifest: {e}" => "序列化清单失败：{e}",
        "failed to serialize signature: {e}" => "序列化签名失败：{e}",
        "failed to serialize signing key: {e}" => "序列化签名密钥失败：{e}",
        "failed to encrypt signing key: {e}" => "加密签名密钥失败：{e}",
        "failed to initialize cipher: {e}" => "初始化加密器失败：{e}",
        "key derivation failed: {e}" => "密钥派生失败：{e}",
        "invalid signing key file: {e}" => "无效的签名密钥文件：{e}",
        "manifest is not valid JSON: {e}" => "清单不是有效的 JSON：{e}",
        "invalid key encryption parameters: {e}" => "无效的密钥加密参数：{e}",
        "signing key nonce: {e}" => "签名密钥 nonce：{e}",
        "signing key salt: {e}" => "签名密钥 salt：{e}",
        "signing key ciphertext: {e}" => "签名密钥密文：{e}",
        "unable to serialize bundle: {e}" => "无法序列化诊断包：{e}",
        "unable to serialize event: {e}" => "无法序列化事件：{e}",
        "unable to serialize finding: {e}" => "无法序列化发现：{e}",
        "failed to serialize JSON report: {e}" => "序列化 JSON 报告失败：{e}",
        "built-in redaction rule '{id}' failed to compile: {e}" => {
            "内置脱敏规则“{id}”编译失败：{e}"
        }
        "WASM plugin returned an invalid info document: {e}" => {
            "WASM 插件返回了无效的 info 文档：{e}"
        }
        "WASM plugin returned an invalid detect response: {e}" => {
            "WASM 插件返回了无效的 detect 响应：{e}"
        }
        "WASM plugin returned IR JSON that is not a valid DiagnosticBundle: {e}" => {
            "WASM 插件返回的 IR JSON 不是有效的 DiagnosticBundle：{e}"
        }
        "WASM plugin signature verification failed ({status}): {e}" => {
            "WASM 插件签名校验失败（{status}）：{e}"
        }
        "WASM plugin runner returned invalid output hex: {e}" => {
            "WASM 插件运行器返回了无效的输出十六进制：{e}"
        }
        "WASM plugin runner returned an invalid response (exit status {status}): {e}" => {
            "WASM 插件运行器返回了无效响应（退出状态 {status}）：{e}"
        }

        // --- Desktop API messages -----------------------------------------
        "application store lock was poisoned" => "应用存储锁已失效（持锁线程异常）",
        "plugin registry lock was poisoned" => "插件注册表锁已失效（持锁线程异常）",
        "archive passphrase registry lock was poisoned" => {
            "归档口令注册表锁已失效（持锁线程异常）"
        }
        "cancel registry lock poisoned" => "取消注册表锁已失效（持锁线程异常）",
        "preview text is limited to 2 MiB" => "预览文本上限为 2 MiB",
        "setting value is too large" => "设置值过大",
        "bundle path must not be empty" => "诊断包路径不能为空",
        "jobId must be 1..=128 characters" => "jobId 长度必须为 1..=128 个字符",
        "manifest path must not be empty" => "清单路径不能为空",
        "output path must not be empty" => "输出路径不能为空",
        "plugin path must not be empty" => "插件路径不能为空",
        "plugin signature file is too large" => "插件签名文件过大",
        "signaturePath and publicKey must be supplied together to verify a signed plugin" => {
            "校验已签名插件时 signaturePath 和 publicKey 必须同时提供"
        }
        "nested archive entry path must not be empty" => "嵌套归档条目路径不能为空",
        "'from' must not be later than 'to'" => "'from' 不能晚于 'to'",
        "select two different bundles to compare" => "请选择两个不同的诊断包进行对比",
        "select at least one bundle to merge" => "请至少选择一个诊断包进行合并",
        "a public key can only be checked together with a signature file" => {
            "公钥只能与签名文件一起校验"
        }
        "key output path must not be empty" => "密钥输出路径不能为空",
        "signing key path must not be empty" => "签名密钥路径不能为空",
        "trusted key label is too long (max 120 characters)" => {
            "受信任密钥标签过长（最多 120 个字符）"
        }
        "comparison bundle must be different from the exported bundle" => {
            "用于对比的诊断包必须与导出的诊断包不同"
        }
        "setting key must be 1..=128 characters without control characters" => {
            "设置键长度必须为 1..=128 个字符且不能包含控制字符"
        }
        "notebook id or name must not be empty" => "笔记本 ID 或名称不能为空",

        // --- Static prefix/suffix pattern fragments -----------------------
        "unknown event kind '{k}'" => "未知事件类型“{k}”",
        "unknown severity '{other}'" => "未知严重级别“{other}”",
        "bundle not found: {path}" => "未找到诊断包：{path}",
        "entry not found: {path}" => "未找到条目：{path}",
        "notebook not found: {notebook}" => "未找到笔记本：{notebook}",
        "manifest not found: {path}" => "未找到清单：{path}",
        "WASM plugin not found: {path}" => "未找到 WASM 插件：{path}",
        "adapter '{id}' is not registered" => "适配器“{id}”未注册",
        "unknown redaction category '{name}'" => "未知脱敏类别“{name}”",
        "unknown file category '{c}'" => "未知文件类别“{c}”",
        "unknown report format '{format}'" => "未知报告格式“{format}”",
        "unknown report template '{template}'" => "未知报告模板“{template}”",
        "invalid RFC 3339 timestamp '{s}': {e}" => "无效的 RFC 3339 时间戳“{s}”：{e}",
        "invalid duration '{raw}' (examples: 30s, 5m, 1h, 0s)" => {
            "无效的时长“{raw}”（示例：30s、5m、1h、0s）"
        }
        "duration '{raw}' is too large" => "时长“{raw}”过大",
        "invalid search pattern: {e}" => "无效的搜索模式：{e}",
        "invalid search extension '{ext}'" => "无效的搜索扩展名“{ext}”",
        "public key file is not valid JSON: {e}" => "公钥文件不是有效的 JSON：{e}",
        "{path} does not contain a public_key field" => "{path} 不包含 public_key 字段",
        "environment variable '{var}' is not set; it must hold the signing key passphrase" => {
            "环境变量“{var}”未设置；它必须保存签名密钥口令"
        }
        "environment variable '{var}' is empty; it must hold the signing key passphrase" => {
            "环境变量“{var}”为空；它必须保存签名密钥口令"
        }
        "invalid stored timestamp '{s}': {e}" => "无效的存储时间戳“{s}”：{e}",
        "a notebook named '{name}' already exists" => "已存在名为“{name}”的笔记本",
        "unsupported signing key schema version '{version}'" => {
            "不支持的签名密钥 schema 版本“{version}”"
        }
        "decrypted signing key has unexpected length {len}" => {
            "解密后的签名密钥长度异常：{len}"
        }
        "duplicate custom redaction rule id '{id}'" => "自定义脱敏规则 ID“{id}”重复",
        "custom redaction rule '{id}' has an invalid regex: {e}" => {
            "自定义脱敏规则“{id}”的正则表达式无效：{e}"
        }
        "unsupported 7z compression method: {method}" => "不支持的 7z 压缩方法：{method}",
        "unsupported 7z format version {major}.{minor}" => {
            "不支持的 7z 格式版本 {major}.{minor}"
        }
        "unsupported 7z feature: {message}" => "不支持的 7z 特性：{message}",
        "7z archive declares {actual} entries, limit is {max}" => {
            "7z 归档声明 {actual} 个条目，上限为 {max}"
        }
        "7z archive declares {actual} bytes total, limit is {max}" => {
            "7z 归档声明总大小 {actual} 字节，上限为 {max}"
        }
        "7z decoder requires {actaul_kb} KiB of memory, limit is {max_kb} KiB" => {
            "7z 解码器需要 {actaul_kb} KiB 内存，上限为 {max_kb} KiB"
        }
        "ZIP archive contains AES-encrypted entries; a passphrase is required ({path})" => {
            "ZIP 归档包含 AES 加密条目，需要提供口令（{path}）"
        }
        "7z archive contains AES-encrypted entries; a passphrase is required ({normalized})" => {
            "7z 归档包含 AES 加密条目，需要提供口令（{normalized}）"
        }
        "ZipCrypto-encrypted ZIP entries are rejected ({path}): legacy ZipCrypto is not supported; re-create the archive with AES-256 encryption" => {
            "已拒绝 ZipCrypto 加密的 ZIP 条目（{path}）：不支持旧版 ZipCrypto；请使用 AES-256 加密重新创建归档"
        }
        "{path} is neither a regular file nor a directory" => "{path} 既不是常规文件也不是目录",
        "{path} is not a directory" => "{path} 不是目录",
        "range length {length} exceeds maximum {max}" => "范围长度 {length} 超过最大值 {max}",
        "'{name}' is not a recognized nested archive (expected ZIP, 7z, TAR, TAR.GZ or TAR.XZ)" => {
            "“{name}”不是可识别的嵌套归档（应为 ZIP、7z、TAR、TAR.GZ 或 TAR.XZ）"
        }
        "'{name}' is not a nested archive" => "“{name}”不是嵌套归档",
        "WASM plugin {path} is {size} bytes, limit is {max_bytes} bytes" => {
            "WASM 插件 {path} 为 {size} 字节，上限为 {max_bytes} 字节"
        }
        "WASM plugin is {size} bytes, limit is {limit} bytes" => {
            "WASM 插件为 {size} 字节，上限为 {limit} 字节"
        }
        "manifest file is {size} bytes, limit is {limit} bytes" => {
            "清单文件为 {size} 字节，上限为 {limit} 字节"
        }
        "{count} --label value(s) supplied for {bundles} bundle(s); labels must match bundles in order" => {
            "提供了 {count} 个 --label 值，但诊断包有 {bundles} 个；标签必须按顺序与诊断包对应"
        }
        "{count} label(s) supplied for {bundles} bundle(s); labels must match bundles in order" => {
            "提供了 {count} 个标签，但诊断包有 {bundles} 个；标签必须按顺序与诊断包对应"
        }
        "refusing to overwrite existing file {path} (pass --force to replace it)" => {
            "拒绝覆盖已存在的文件 {path}（传入 --force 以替换）"
        }
        "refusing to overwrite existing file {path} (enable overwrite to replace it)" => {
            "拒绝覆盖已存在的文件 {path}（启用覆盖以替换）"
        }
        "refusing to write output over input file {path}" => {
            "拒绝将输出写入输入文件 {path}"
        }
        "refusing to overwrite existing file {path}" => "拒绝覆盖已存在的文件 {path}",
        "bundle '{id}' was not found" => "未找到诊断包“{id}”",
        "notebook '{key}' was not found" => "未找到笔记本“{key}”",
        "report '{report_id}' was not found" => "未找到报告“{report_id}”",
        "WASM plugin '{name}' ({path}) declares id '{id}', which collides with a built-in adapter; refusing to override it" => {
            "WASM 插件“{name}”（{path}）声明的 ID“{id}”与内置适配器冲突；拒绝覆盖"
        }
        "WASM plugin '{name}' ({path}) declares id '{id}', which collides with an adapter that is already registered; refusing to override it" => {
            "WASM 插件“{name}”（{path}）声明的 ID“{id}”与已注册的适配器冲突；拒绝覆盖"
        }
        "a WASM plugin with id '{id}' is already loaded; remove it first" => {
            "已加载 ID 为“{id}”的 WASM 插件；请先移除"
        }
        "WASM plugin file {path} changed since it was saved (sha256 {actual} != {expected}); load it explicitly again" => {
            "WASM 插件文件 {path} 自保存后已变化（sha256 {actual} != {expected}）；请重新显式加载"
        }
        "plugin signature not found: {path}" => "未找到插件签名：{path}",
        "{path} is not a regular file" => "{path} 不是常规文件",
        "{path} is a {kind} and cannot be read" => "{path} 是 {kind}，无法读取",
        "{path} is a {kind} and cannot be formatted" => "{path} 是 {kind}，无法格式化",
        "file is {size} bytes; formatting is limited to {limit} bytes. Use the raw chunked view instead." => {
            "文件为 {size} 字节；格式化上限为 {limit} 字节。请改用原始分块视图。"
        }
        "bundle '{id}' was selected more than once; select distinct bundles to merge" => {
            "诊断包“{id}”被重复选择；请选择不同的诊断包进行合并"
        }
        "unsupported format '{format}' (expected json, yaml or toml)" => {
            "不支持的格式“{format}”（应为 json、yaml 或 toml）"
        }
        "invalid search extension" => "无效的搜索扩展名",

        // --- Source-check fragments ---------------------------------------
        "metadata changed but {rest}" => "元数据已变化，但 {rest}",
        "size {before} -> {after} bytes" => "大小 {before} -> {after} 字节",
        "content hash changed ({before} -> {after})" => "内容哈希已变化（{before} -> {after}）",

        // --- Merge notes (patterns) ---------------------------------------
        "Host '{label}' has only undated events; they are listed separately and not placed on the UTC axis." => {
            "主机“{label}”只有无日期事件；它们单独列出，不放到 UTC 时间轴上。"
        }
        "Event lists were truncated to {max} entries each ({dated} dated, {undated} undated collected)." => {
            "事件列表各自截断为 {max} 条（已收集 {dated} 条有日期、{undated} 条无日期事件）。"
        }
        "Correlation clusters were capped at {max}; later clusters were omitted." => {
            "关联聚类上限为 {max}；后续聚类已省略。"
        }

        // --- Notebook notes (patterns) ------------------------------------
        "Search hits were truncated at {max} ({files} files scanned)." => {
            "搜索命中已截断为 {max} 条（已扫描 {files} 个文件）。"
        }
        "Timeline was truncated at {max} events ({matched} dated matched)." => {
            "时间线已截断为 {max} 个事件（匹配到 {matched} 条有日期事件）。"
        }

        // --- Adapter notes/warnings (patterns) ----------------------------
        "detected Troubleshoot layout: {markers}" => "检测到 Troubleshoot 布局：{markers}",
        "detected supportconfig layout: {markers}" => "检测到 supportconfig 布局：{markers}",
        "producer-reported redaction_status: {status}" => "生产方报告的 redaction_status：{status}",
        "producer-reported redaction categories: {categories}" => {
            "生产方报告的脱敏类别：{categories}"
        }
        "collector '{id}' status {detail}" => "采集器“{id}”状态：{detail}",
        "manifest host.boot_time is not RFC 3339: {v}" => {
            "清单的 host.boot_time 不是 RFC 3339 格式：{v}"
        }
        "capsule note: {note}" => "胶囊备注：{note}",
        "manifest lists {count} file(s) with producer-supplied SHA-256 values; run `diag-harbor verify` to recompute hashes" => {
            "清单列出了 {count} 个带生产方提供 SHA-256 值的文件；运行 `diag-harbor verify` 重新计算哈希"
        }
        "sos_reports/manifest.json is valid JSON ({size} bytes); its fields are preserved as raw evidence and not mapped into the IR" => {
            "sos_reports/manifest.json 是有效 JSON（{size} 字节）；其字段作为原始证据保留，不映射到 IR"
        }
        "analysis.json present ({size} bytes, {detail})" => "存在 analysis.json（{size} 字节，{detail}）",
        "recorded working directory: {cwd}" => "记录的工作目录：{cwd}",
        "log {path} exceeds {max} bytes; only the first {max} bytes were parsed" => {
            "日志 {path} 超过 {max} 字节；仅解析了前 {max} 字节"
        }
        "log {path} contained invalid byte sequences; replacement characters were used" => {
            "日志 {path} 包含无效字节序列；已使用替换字符"
        }
        "log {path} exceeded the per-log event cap; later lines were not classified" => {
            "日志 {path} 超过单日志事件上限；后续行未被分类"
        }
        "package list {path} truncated to {max} records" => {
            "软件包列表 {path} 已截断为 {max} 条记录"
        }
        "service list {path} truncated to {max} records" => {
            "服务列表 {path} 已截断为 {max} 条记录"
        }
        "{path} is not valid JSON; Kubernetes version not extracted" => {
            "{path} 不是有效 JSON；未提取 Kubernetes 版本"
        }
        "container cap ({max}) reached; remaining pod JSON files were not parsed" => {
            "已达到容器上限（{max}）；其余 Pod JSON 文件未解析"
        }
        "repropack.json created_at_utc is not RFC 3339: {created}" => {
            "repropack.json 的 created_at_utc 不是 RFC 3339 格式：{created}"
        }
        "event cap ({max}) reached; remaining log sources were not parsed" => {
            "已达到事件上限（{max}）；其余日志来源未解析"
        }
        "failed to read log {path}: {error}" => "读取日志 {path} 失败：{error}",
        "unable to hash source: {error}" => "无法计算来源哈希：{error}",

        _ => return None,
    })
}
