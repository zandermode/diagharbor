/** Settings page strings. Keyed by the English source string. */
export const settingsZh: Record<string, string> = {
  // Validation and notices
  "must be true or false": "必须为 true 或 false",
  "must be an integer between 0 and 50": "必须是 0 到 50 之间的整数",
  "must be an integer between 50 and 100000": "必须是 50 到 100000 之间的整数",
  "must be an integer between 16 and 256": "必须是 16 到 256 之间的整数",
  "must be html, markdown or json": "必须为 html、markdown 或 json",
  'Setting "{key}" {problem}.': "设置“{key}”{problem}。",
  "Nothing to save — preferences already match the stored values.": "没有需要保存的内容——偏好设置已与存储值一致。",
  "Saved {count} preference(s).": "已保存 {count} 项偏好设置。",
  "Saved {count} preference(s). Some take effect the next time the relevant view is opened.":
    "已保存 {count} 项偏好设置。部分设置将在下次打开相关视图时生效。",
  "Reset all DiagHarbor preferences to their defaults?": "确定将 DiagHarbor 的所有偏好设置恢复为默认值吗？",
  "Preferences were reset to defaults.": "偏好设置已恢复为默认值。",
  "To verify a signed plugin, provide both a signature file and the expected public key (or neither).":
    "要验证已签名插件，请同时提供签名文件和预期公钥（或两者都不提供）。",
  'Loaded signed WASM plugin "{name}" ({id} v{version}); its detached signature was verified against the supplied public key.':
    "已加载已签名的 WASM 插件“{name}”（{id} v{version}）；其分离签名已使用所提供的公钥验证通过。",
  'Loaded WASM plugin "{name}" ({id} v{version}). No signature was verified — only load plugin files you trust.':
    "已加载 WASM 插件“{name}”（{id} v{version}）。未验证签名——请仅加载你信任的插件文件。",
  'Unload WASM plugin "{name}" ({id})?\n\nBundles already imported are not affected.':
    "要卸载 WASM 插件“{name}”（{id}）吗？\n\n已导入的诊断包不受影响。",
  "Unloaded plugin {id}.": "已卸载插件 {id}。",
  "Loading settings…": "正在加载设置…",
  "Settings error": "设置错误",

  // Preferences
  Preferences: "偏好设置",
  "Stored in the local SQLite database": "存储于本地 SQLite 数据库",
  "Interface language. Takes effect immediately and is stored locally.": "界面语言。立即生效，并保存在本地。",
  "Enable redaction by default in Reports": "在报告中默认启用脱敏",
  "When on, the Reports page starts with all built-in redaction categories enabled.":
    "开启后，报告页面将默认启用全部内置脱敏类别。",
  "Report default format": "报告默认格式",
  "Preselected export format on the Reports page.": "报告页面预选的导出格式。",
  "HTML (offline)": "HTML（离线）",
  "Explorer chunk size (KiB)": "资源管理器分块大小（KiB）",
  "16–256. Larger chunks mean fewer reads per page.": "16–256。分块越大，每页读取次数越少。",
  "Timeline max events": "时间线最大事件数",
  "50–100000. Upper bound applied to timeline queries.": "50–100000。时间线查询所应用的上限。",
  "Search context lines": "搜索上下文行数",
  "0–50. Lines shown before and after each search hit.": "0–50。每个搜索命中项前后显示的行数。",
  "{count} unsaved change(s)": "{count} 项未保存的更改",
  "All preferences saved": "所有偏好设置均已保存",
  "Reset to defaults": "恢复默认值",

  // Local data
  "Local data": "本地数据",
  "Everything stays on this machine": "所有内容都保留在本机",
  "Application data directory": "应用数据目录",
  "Reports directory": "报告目录",
  "SQLite database": "SQLite 数据库",
  "Stores bundle summaries, parsed IR, cached reports and preferences. Removing a bundle from the library deletes only its database record; source files on disk are never modified or deleted.":
    "存储诊断包摘要、解析后的 IR、缓存的报告与偏好设置。从库中移除诊断包只会删除其数据库记录；磁盘上的源文件绝不会被修改或删除。",
  Version: "版本",
  Platform: "平台",
  "Application info is unavailable.": "应用信息不可用。",
  "Offline mode: no network features are enabled.": "离线模式：未启用任何网络功能。",
  "Local-only processing.": "仅本地处理。",
  "No telemetry, no analytics, no automatic uploads.": "无遥测、无分析、不会自动上传。",

  // Adapters
  "Adapter registry": "适配器注册表",
  "Each adapter is independent and may be enabled or extended without modifying the others":
    "每个适配器相互独立，可在不修改其他适配器的情况下启用或扩展",
  "Load .wasm plugin": "加载 .wasm 插件",
  "Plugin signature (optional)": "插件签名（可选）",
  "Detached signature JSON (created with `diagharbor plugin-sign`). Must be paired with the expected public key.":
    "分离签名 JSON（由 `diagharbor plugin-sign` 生成）。必须与预期公钥配对使用。",
  "Browse…": "浏览…",
  "Expected public key (optional)": "预期公钥（可选）",
  "64-hex Ed25519 public key, or a path to a key/signature JSON containing `public_key`.":
    "64 位十六进制 Ed25519 公钥，或包含 `public_key` 的密钥/签名 JSON 文件路径。",
  "hex public key or key file path": "十六进制公钥或密钥文件路径",
  Adapter: "适配器",
  Name: "名称",
  Status: "状态",
  "Supported upstream versions": "支持的 upstream 版本",
  "Source reference": "来源参考",
  Origin: "来源",
  Actions: "操作",
  "wasm plugin": "wasm 插件",
  "built-in": "内置",
  "Unload this plugin": "卸载此插件",
  "Adapters recognise bundles from content (upstream manifests, markers and data layout) — never from filenames alone. An adapter that recognises a bundle but not its declared version rejects it explicitly; otherwise the Generic Archive fallback handles the bundle without inventing system fields.":
    "适配器根据内容（上游清单、标记和数据布局）识别诊断包——绝不只依赖文件名。若适配器识别出诊断包但不支持其声明的版本，会明确拒绝；否则由通用归档（Generic Archive）回退处理，且不会凭空捏造系统字段。",
  "WebAssembly plugins run in a": "WebAssembly 插件运行在",
  "sandbox with zero host imports, a fresh store per call, a memory ceiling, a fuel budget and host-side IR sanitisation (findings are always forced to":
    "沙箱中，零宿主导入、每次调用使用全新存储、设有内存上限、燃料预算以及宿主侧 IR 净化（发现项始终强制标记为",
  ", authenticity to": "，真实性标记为",
  "). Loaded plugins are remembered across restarts: on startup DiagHarbor re-reads the file, requires its SHA-256 to match the recorded value, and re-verifies the detached signature when one was supplied (a changed or unverifiable plugin is skipped, never loaded). Unsigned plugins are still accepted but are marked as unverified — only load":
    "）。已加载的插件会在重启后保留：启动时 DiagHarbor 会重新读取文件，要求其 SHA-256 与记录值一致，并在提供签名时重新验证分离签名（已更改或无法验证的插件会被跳过，绝不加载）。未签名插件仍可接受，但会标记为未验证——请仅加载",
  "files you trust. The call timeout is a soft wall-clock deadline backed by the fuel budget.":
    "你信任的文件。调用超时是由燃料预算支撑的软性墙钟截止时间。",
  "not verified": "未验证",

  // Security posture
  "Security posture": "安全态势",
  "What DiagHarbor enforces": "DiagHarbor 强制执行的措施",
  "Bundles are read-only, streamed and never extracted to disk.": "诊断包以只读方式流式读取，绝不释放到磁盘。",
  "Symlinks, hardlinks, FIFOs and devices inside archives are listed but never followed or opened.":
    "归档中的符号链接、硬链接、FIFO 和设备会被列出，但绝不会被跟随或打开。",
  "Path traversal, absolute paths, Windows ADS and reserved device names are rejected.":
    "路径穿越、绝对路径、Windows ADS 及保留设备名均会被拒绝。",
  "Entry count, entry size, total size, nested depth and compression ratio are bounded to resist archive bombs.":
    "条目数量、单条目大小、总大小、嵌套深度与压缩比均有上限，以抵御归档炸弹。",
  "Imported file content is rendered as inert text — scripts, HTML and JavaScript are never executed.":
    "导入的文件内容以惰性文本渲染——脚本、HTML 与 JavaScript 绝不会被执行。",
  "Exported HTML reports use inline CSS only, escape all bundle-derived data and carry a default-src 'none' CSP.":
    "导出的 HTML 报告仅使用内联 CSS，对所有源自诊断包的数据进行转义，并带有 default-src 'none' 的 CSP。",
  "Original bundles and manifests are protected from being overwritten by report output, even with overwrite enabled.":
    "原始诊断包和清单受到保护，即使启用了覆盖选项，也不会被报告输出覆盖。",
  "No network calls, no telemetry and no automatic upload of diagnostic data.":
    "无网络调用、无遥测、不会自动上传诊断数据。",
  "Integrity verification (SHA-256) proves internal consistency only — it is not proof of authenticity or origin.":
    "完整性校验（SHA-256）仅证明内部一致性——并不能证明真实性或来源。",

  // About
  "About DiagHarbor": "关于 DiagHarbor",
  "A universal, format-agnostic, privacy-first support bundle workbench. Import diagnostic bundles from many sources, normalise them into one epistemic Intermediate Representation, then explore, search, correlate, compare, verify, redact and report — entirely on your machine.":
    "一个通用、与格式无关、隐私优先的支持包工作台。导入来自多种来源的诊断包，将其归一化为统一的认知型中间表示，然后进行浏览、搜索、关联、对比、验证、脱敏和报告——全部在你的机器上完成。",
  "Read directly from evidence with provenance.": "直接读取自证据并附带出处。",
  "Derived by deterministic parsers or rules.": "由确定性解析器或规则推导得出。",
  "Not established; never coerced to a known value.": "尚未确定；绝不会被强行转换为已知值。",
  Loaded: "加载时间",
};
