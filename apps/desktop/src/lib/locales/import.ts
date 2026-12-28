/** Chinese strings for the import page. Keyed by the English source string. */
export const importZh: Record<string, string> = {
  "Select a bundle directory (folder)": "选择诊断包目录（文件夹）",
  "Enter or browse to a bundle path first.": "请先输入或浏览选择诊断包路径。",
  "Opening bundle…": "正在打开诊断包…",
  "Import a support bundle": "导入诊断包",
  "ZIP · 7z · TAR · TAR.GZ · TAR.XZ · directory — never extracted, never executed":
    "ZIP · 7z · TAR · TAR.GZ · TAR.XZ · 目录——绝不提取，绝不执行",
  "Bundle path": "诊断包路径",
  "Archives are read in streaming mode with size, entry-count and compression-ratio limits. Symlinks and special files are never followed.":
    "归档文件以流式方式读取，并限制大小、条目数量和压缩比。符号链接和特殊文件绝不会被跟随。",
  "Browse file": "浏览文件",
  Folder: "文件夹",
  "Archive passphrase (only for AES-encrypted ZIP or 7z bundles)": "归档密码（仅用于 AES 加密的 ZIP 或 7z 诊断包）",
  "Held in memory for this app session so file previews and search can reopen the source. ZipCrypto is not supported. Re-import with the passphrase after restarting the app.":
    "仅在本次应用会话期间保存在内存中，以便文件预览和搜索能够重新打开来源。不支持 ZipCrypto。重启应用后请重新导入并输入密码。",
  "Leave empty for unencrypted bundles": "未加密的诊断包请留空",
  "Importing…": "正在导入…",
  "Import bundle": "导入诊断包",
  "Cancel import": "取消导入",
  "Parsing runs locally. The original file is opened read-only and is never modified.":
    "解析在本地运行。原始文件以只读方式打开，绝不会被修改。",
  "Import failed": "导入失败",
  "Working…": "处理中…",
  "Cancellation requested — the reader stops at the next safe checkpoint.":
    "已请求取消——读取器将在下一个安全检查点停止。",
  "Imported “{title}”": "已导入“{title}”",
  "adapter v{version}": "适配器 v{version}",
  Files: "文件",
  Uncompressed: "解压后大小",
  Events: "事件",
  Findings: "发现",
  "({count} err)": "（{count} 个错误）",
  "({count} crit)": "（{count} 个严重）",
  Host: "主机",
  OS: "操作系统",
  "Unknown (not established by evidence)": "未知（证据未能确立）",
  "{count} parser warning(s)": "{count} 条解析器警告",
  "Some fields could not be fully parsed. See bundle metadata in Explorer for details.":
    "部分字段无法完整解析。详情请查看资源管理器中的诊断包元数据。",
  "Known limitations": "已知限制",
  "Open Explorer": "打开资源管理器",
  Timeline: "时间线",
  "Findings ({count})": "发现（{count}）",
  "How detection works": "检测工作原理",
  "Adapters are tried in order; the first whose evidence matches claims the bundle":
    "适配器按顺序尝试；第一个证据匹配的适配器将接管该诊断包",
  "Content-based detection": "基于内容的检测",
  "Format is decided from magic bytes and archive structure — never from the file extension. Adapters match on upstream manifests, markers and data layout, not filenames alone.":
    "格式由魔数和归档结构决定——绝不依据文件扩展名。适配器根据上游清单、标记和数据布局进行匹配，而不仅仅看文件名。",
  "Explicit version checks": "显式版本检查",
  "An adapter that recognises a bundle but does not support its declared version rejects it with":
    "当适配器识别出诊断包但不支持其声明的版本时，会以",
  "instead of guessing fields.": "拒绝，而不是猜测字段。",
  "Generic fallback": "通用后备",
  "Unrecognised bundles are parsed by the Generic Archive adapter: full file tree, text/JSON/YAML/TOML/ENV parsing and log extraction, with no invented system fields.":
    "无法识别的诊断包由通用归档适配器解析：提供完整文件树、text/JSON/YAML/TOML/ENV 解析和日志提取，不会凭空编造系统字段。",
  "Adapter registry": "适配器注册表",
  "{count} adapters registered in this build": "此构建已注册 {count} 个适配器",
  "Loading adapters…": "正在加载适配器…",
  Versions: "版本",
  "Safety guarantees on import": "导入时的安全保障",
  "Archives are never extracted to disk; entries are read on demand.": "归档绝不会被解压到磁盘；条目按需读取。",
  "Path traversal, absolute paths, symlinks, hardlinks, devices and FIFOs are rejected or listed without ever being followed.":
    "路径遍历、绝对路径、符号链接、硬链接、设备和 FIFO 会被拒绝或仅列出，绝不会被跟随。",
  "Entry count, per-entry size, total size and compression ratio are capped to stop compression bombs.":
    "条目数量、单条目大小、总大小和压缩比均设有上限，以阻止压缩炸弹。",
  "Files inside bundles are treated as untrusted text. Scripts are never executed and HTML/JS is never rendered as active content.":
    "诊断包内的文件一律视为不可信文本。脚本绝不会被执行，HTML/JS 绝不会作为活动内容渲染。",
  "No network calls are made and nothing is uploaded.": "不发起任何网络调用，也不上传任何内容。",
  "Imported at": "导入信息",
  "Source file": "来源文件",
  Imported: "导入时间",
  "Undated events": "无日期事件",
  "({count} kept off the UTC axis)": "（{count} 条，不计入 UTC 时间轴）",
  "{count} warning(s) recorded during parsing": "解析期间记录了 {count} 条警告",
};
