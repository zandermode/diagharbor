/** Chinese strings for the findings page. Keyed by the English source string. */
export const findingsZh: Record<string, string> = {
  "No bundle selected": "未选择诊断包",
  "Import a bundle to see deterministic rule findings derived from its evidence.":
    "导入诊断包以查看基于其证据得出的确定性规则发现。",
  "Import a bundle": "导入诊断包",
  "Filter findings by rule, title, description…": "按规则、标题、描述筛选发现…",
  "Severity filter": "严重程度筛选",
  "All severities": "全部严重程度",
  "Category filter": "类别筛选",
  "All categories": "全部类别",
  "{count} critical": "{count} 个严重",
  "{count} error": "{count} 错误",
  "{count} warning": "{count} 警告",
  "{count} info": "{count} 信息",
  "Could not load findings": "无法加载发现",
  "Loading findings…": "正在加载发现…",
  "Nothing loaded": "尚未加载内容",
  "{shown} of {total} finding(s) · {adapter} v{version}": "{shown} / {total} 条发现 · {adapter} v{version}",
  "No findings triggered": "未触发任何发现",
  "No findings match the filter": "没有符合筛选条件的发现",
  "None of the deterministic rules fired for this bundle. Absence of findings is not proof of health — review the timeline and explorer for context.":
    "该诊断包未触发任何确定性规则。没有发现并不代表系统健康——请查看时间线和资源管理器以了解上下文。",
  "Adjust the severity, category or text filter.": "请调整严重程度、类别或文本筛选条件。",
  "Adapter notes & limitations": "适配器说明与限制",
  "rule: {ruleId}": "规则：{ruleId}",
  "Inferred signal — not proven root cause": "推断信号——并非已证实的根本原因",
  "Findings are produced by deterministic rules over parsed evidence. They are always marked ":
    "发现由确定性规则基于已解析的证据生成，始终标记为“",
  " and must be verified against the raw evidence locations below before acting.":
    "”，须在采取行动前对照下方原始证据位置核实。",
  Inferred: "推断",
  Description: "描述",
  "Recommended next step": "建议的下一步",
  "Evidence ({count})": "证据（{count}）",
  "No evidence references recorded for this finding.": "此发现没有记录任何证据引用。",
  "byte offset {offset}": "字节偏移 {offset}",
  "View evidence": "查看证据",
  "Recommendations are static guidance from the rule definition. DiagHarbor never runs remediation commands or modifies the affected system.":
    "建议是规则定义中的静态指引。DiagHarbor 从不执行修复命令，也不会修改受影响的系统。",
  "Select a finding": "选择一个发现",
  "Choose a finding on the left to read its description, recommendation and evidence locations.":
    "请在左侧选择一个发现，以阅读其描述、建议和证据位置。",
};
