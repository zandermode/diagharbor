/** Chinese strings for the reports page. Keyed by the English source string. */
export const reportsZh: Record<string, string> = {
  // Report preview
  "Report preview": "报告预览",
  "(no content stored)": "（未存储内容）",

  // Validation and confirmation
  "Rule id, name and pattern are all required.": "规则 ID、名称和匹配模式均为必填项。",
  'A custom rule with id "{id}" already exists.': "ID 为“{id}”的自定义规则已存在。",
  "Save report": "保存报告",
  "Delete this stored report from the local database? Files already exported to disk are not touched.":
    "要从本地数据库中删除这份已存储的报告吗？已导出到磁盘的文件不会受到影响。",

  // Empty state
  "No bundle selected": "未选择诊断包",
  "Import a bundle to generate redacted, standalone offline reports.": "导入诊断包以生成脱敏的、可独立离线查看的报告。",
  "Import a bundle": "导入诊断包",

  // Export settings
  "Export settings": "导出设置",
  "Standalone HTML, Markdown summary or JSON": "独立 HTML、Markdown 摘要或 JSON",
  Format: "格式",
  "HTML (offline, inline CSS)": "HTML（离线，内联 CSS）",
  "Markdown summary": "Markdown 摘要",
  JSON: "JSON",
  "Report title": "报告标题",
  "Optional — a default title is generated.": "可选——留空时会自动生成默认标题。",
  "Diagnostic Report — {title}": "诊断报告 — {title}",
  Template: "模板",
  "Executive and minimal omit detailed sections; integrity and limitations always stay.":
    "“管理层摘要”和“精简”模板会省略详细章节；完整性信息与局限性说明始终保留。",
  "Standard (all sections)": "标准（全部章节）",
  "Executive summary": "管理层摘要",
  Minimal: "精简",
  "Accent colour": "强调色",
  "HTML only — #rrggbb. Invalid values are ignored.": "仅用于 HTML——格式为 #rrggbb。无效值将被忽略。",
  "Organization (optional)": "组织（可选）",
  "Shown in the header and footer; redacted and escaped like any other text.": "显示在页眉和页脚中；与其他文本一样会经过脱敏和转义处理。",
  "Acme Support": "示例支持团队",
  "Footer note (optional)": "页脚备注（可选）",
  "Extra line in the report footer.": "在报告页脚中额外显示一行文字。",
  "Internal use only": "仅供内部使用",
  "Compare with (optional)": "对比对象（可选）",
  "The exported bundle is treated as “before”; this bundle is “after”.": "导出的诊断包视为“变更前”，所选诊断包视为“变更后”。",
  "No comparison section": "不包含对比章节",
  "Verification manifest (optional)": "校验清单（可选）",
  "If provided, the bundle is verified against this SHA-256 manifest and the result is included.":
    "若提供，将依据此 SHA-256 清单校验诊断包，并将校验结果包含在报告中。",
  Browse: "浏览",
  "Also save to a file…": "同时保存到文件…",
  "Overwrite existing output": "覆盖已有输出文件",
  "Input bundles and the manifest are never overwritten, even with this enabled.": "即使启用此项，输入诊断包和校验清单也绝不会被覆盖。",
  "Export failed": "导出失败",
  "Export & save report": "导出并保存报告",
  "Generate report preview": "生成报告预览",
  "Preview only": "仅预览",
  "Reports are generated locally and stored in the local SQLite database. Nothing is uploaded. HTML reports contain inline CSS only, no scripts, no external links and a strict Content-Security-Policy.":
    "报告在本地生成并存储在本地 SQLite 数据库中，不会上传任何内容。HTML 报告仅包含内联 CSS，不含脚本和外部链接，并采用严格的 Content-Security-Policy。",

  // Redaction rules
  "Redaction rules": "脱敏规则",
  "Applied before export — originals are never modified": "在导出前应用——原始数据绝不会被修改",
  "Apply redaction before export": "导出前应用脱敏",
  "Matches are replaced with [REDACTED:<category>] placeholders.": "匹配项将替换为 [REDACTED:<category>] 占位符。",
  "Redaction is OFF — exported content will contain raw sensitive values. Only use for trusted destinations.":
    "脱敏已关闭——导出内容将包含原始敏感值。请仅用于可信目的地。",
  "Redaction disabled": "脱敏已禁用",
  "The exported report may contain credentials, tokens, emails and IP addresses exactly as found in the bundle.":
    "导出的报告可能原样包含诊断包中的凭据、令牌、电子邮箱和 IP 地址。",
  "Built-in categories": "内置类别",
  "Custom rules": "自定义规则",
  "No custom rules. Add a regex rule below.": "暂无自定义规则。请在下方添加正则表达式规则。",
  "Remove rule": "移除规则",
  "id (e.g. ticket_id)": "id（例如 ticket_id）",
  Name: "名称",
  "Regex pattern (e.g. TICKET-[0-9]{6})": "正则表达式（例如 TICKET-[0-9]{6}）",
  "Replacement (optional, default [REDACTED:<id>])": "替换文本（可选，默认 [REDACTED:<id>]）",
  "Add custom rule": "添加自定义规则",
  Whitelist: "白名单",
  "One literal string per line. Matching values are left untouched by all rules.": "每行一个字面字符串。匹配的值不会被任何规则修改。",

  // Built-in redaction category labels
  "API keys": "API 密钥",
  "Access tokens": "访问令牌",
  Passwords: "密码",
  JWT: "JWT",
  "Bearer tokens": "Bearer 令牌",
  "Private keys": "私钥",
  "Database URLs": "数据库 URL",
  "Email addresses": "电子邮箱地址",
  "IP addresses": "IP 地址",
  "Phone numbers": "电话号码",
  "Sensitive env vars": "敏感环境变量",

  // Redaction preview
  "Redaction preview": "脱敏预览",
  "Test rules on sample text before exporting": "导出前先在示例文本上测试规则",
  "Sample text (synthetic example — edit freely)": "示例文本（合成示例——可自由编辑）",
  "Preview redaction": "预览脱敏效果",
  "{count} replacement(s)": "共 {count} 处替换",
  "{count} replacement(s) (match list truncated)": "共 {count} 处替换（匹配列表已截断）",
  "Preview failed": "预览失败",
  "no matches": "无匹配",
  "After redaction": "脱敏后",
  "Before → After ({count} shown)": "脱敏前 → 脱敏后（显示 {count} 条）",
  Location: "位置",
  Category: "类别",
  "Before redaction": "脱敏前",
  "input sha256": "输入 sha256",
  "output sha256": "输出 sha256",

  // Report output
  "Report output": "报告输出",
  "Generate a report to preview it here": "生成报告后将在此处预览",
  "redaction applied": "已脱敏",
  "no redaction": "未脱敏",
  "saved to disk": "已保存到磁盘",
  "Saved:": "已保存：",
  "report id": "报告 ID",
  created: "创建时间",
  "{count} characters": "{count} 个字符",
  "No report generated yet": "尚未生成报告",
  "Configure redaction and export settings on the left, then generate a preview. HTML output is shown in a sandboxed frame with scripts disabled.":
    "请在左侧配置脱敏与导出设置，然后生成预览。HTML 输出会显示在已禁用脚本的沙箱框架中。",

  // Report history
  "Report history": "报告历史",
  "Stored locally in SQLite": "存储在本地 SQLite 中",
  Refresh: "刷新",
  "Loading report…": "正在加载报告…",
  redacted: "已脱敏",
  unredacted: "未脱敏",
  "Show in output": "在输出中显示",
  "No reports yet": "暂无报告",
  "Generated reports are kept in the local database for quick re-opening.": "生成的报告会保存在本地数据库中，方便快速重新打开。",
  "Open report": "打开报告",
  "Delete stored report": "删除已存储的报告",
};
