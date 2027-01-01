/**
 * Markdown job summary for the UltraProbe GitHub Action.
 * Untrusted scan fields are sanitized, redacted, and escaped before they are written.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { detectPii, redactText } from '../core/pii.js'
import type { ScanReport, Severity } from '../types.js'
import type { McpConfigAuditReport } from '../supply/mcp-config-audit.js'
import type { SupplyFinding, SupplyReport } from '../supply/types.js'
import { SEVERITY_RANK } from '../supply/types.js'

export const ACTION_SUMMARY_MARKER = '<!-- ultraprobe-action-summary -->'

export type ActionSummaryLang = 'en' | 'zh-TW'

export const MAX_FINDING_ROWS = 20
export const MAX_PACKAGE_CHARS = 80
export const MAX_RULE_CHARS = 64
export const MAX_TITLE_CHARS = 80
export const MAX_NOTE_CHARS = 160
export const MAX_SUMMARY_CHARS = 24_000
export const MAX_MISSING_IDS = 12

const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u2028\u2029]/g
const SECRET_PATTERNS: { pattern: RegExp; replacement: string }[] = [
  { pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, replacement: '[PRIVATE_KEY]' },
  { pattern: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bgithub_pat_[A-Za-z0-9_]{8,}\b/gi, replacement: '[API_KEY]' },
  { pattern: /\bnpm_[A-Za-z0-9_-]{8,}\b/gi, replacement: '[API_KEY]' },
  { pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bAIza[0-9A-Za-z\-_]{20,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bsk-ant-[A-Za-z0-9\-_]{16,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bsk-[A-Za-z0-9]{16,}\b/g, replacement: '[API_KEY]' },
  { pattern: /(?<=(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*)\S+/gi, replacement: '[SECRET]' },
]

/** Redact credential-shaped values. Package specs such as npm:name@1.0.0 stay intact. */
function redactSecretLooking(text: string): string {
  let out = text
  for (const { pattern, replacement } of SECRET_PATTERNS) out = out.replace(pattern, replacement)
  const matches = detectPii(out, { types: ['api_key', 'credit_card'] })
  if (matches.length === 0) return out
  return redactText(out, matches, 'redact').cleaned
}

export interface ActionSummaryInput {
  threshold: number
  exitCode: number
  promptRan: boolean
  promptError: boolean
  prompt: ScanReport | null
  depsRan: boolean
  depsError: boolean
  depsSkipped: string | null
  deps: SupplyReport | null
  rulesRan?: boolean
  rulesError?: boolean
  rules?: SupplyReport | null
  mcpRan?: boolean
  mcpError?: boolean
  mcp?: McpConfigAuditReport | null
  workflowsRan?: boolean
  workflowsError?: boolean
  workflows?: SupplyReport | null
  dockerfilesRan?: boolean
  dockerfilesError?: boolean
  dockerfiles?: SupplyReport | null
  precommitRan?: boolean
  precommitError?: boolean
  precommit?: SupplyReport | null
  pkgconfigRan?: boolean
  pkgconfigError?: boolean
  pkgconfig?: SupplyReport | null
  baselineFromBase?: boolean
  baselineChanged?: boolean
  baselineAdded?: number
}

const COPY = {
  en: {
    heading: 'UltraProbe',
    promptHeading: 'Prompt scan',
    depsHeading: 'Dependency scan',
    rulesHeading: 'Agent instruction scan',
    mcpHeading: 'MCP config audit',
    workflowsHeading: 'Workflow pin scan',
    dockerfilesHeading: 'Dockerfile scan',
    precommitHeading: 'Pre-commit scan',
    pkgconfigHeading: 'Package-manager config scan',
    score: 'Score',
    grade: 'Grade',
    result: 'Result',
    pass: 'PASS',
    fail: 'FAIL',
    coverage: 'Coverage',
    pii: 'PII items',
    missing: 'Missing defenses',
    none: 'none',
    scanned: 'Scanned',
    skipped: 'Skipped',
    failed: 'Failed',
    package: 'Package',
    file: 'File',
    files: 'Instruction files',
    configs: 'Configs',
    servers: 'Servers',
    rule: 'Rule',
    severity: 'Severity',
    title: 'Title',
    noHigh: 'No high or critical findings.',
    more: (n: number) => `${n} more high/critical finding(s) in SARIF.`,
    promptFailed: 'The prompt scan did not produce a report.',
    depsFailed: 'The dependency scan did not produce a report.',
    depsSkipped: 'Dependency scan skipped',
    rulesFailed: 'The agent instruction scan did not produce a report.',
    mcpFailed: 'The MCP config audit did not produce a report.',
    workflowsFailed: 'The workflow pin scan did not produce a report.',
    workflowFiles: 'Workflow files',
    dockerfilesFailed: 'The Dockerfile scan did not produce a report.',
    dockerfileFiles: 'Dockerfiles',
    precommitFailed: 'The pre-commit scan did not produce a report.',
    precommitFiles: 'Pre-commit files',
    pkgconfigFailed: 'The package-manager config scan did not produce a report.',
    pkgconfigFiles: 'Package-manager config files',
    urlScore: 'URL score',
    footer: 'This summary is a scan signal, not a certification. Full results are in the SARIF report.',
    truncated: 'Summary truncated. More detail is in SARIF.',
    threshold: 'threshold',
    baselineChanged: 'Baseline file changed in this PR; the base-branch copy was used',
    baselineAdded: (n: number) => `${n} baseline ${n === 1 ? 'entry' : 'entries'} added in this PR.`,
  },
  'zh-TW': {
    heading: 'UltraProbe',
    promptHeading: '提示詞掃描',
    depsHeading: '依賴套件掃描',
    rulesHeading: '代理指令檔掃描',
    mcpHeading: 'MCP 設定稽核',
    workflowsHeading: '工作流程釘選掃描',
    dockerfilesHeading: 'Dockerfile 掃描',
    precommitHeading: 'pre-commit 掃描',
    pkgconfigHeading: '套件管理設定掃描',
    score: '分數',
    grade: '等級',
    result: '結果',
    pass: '通過',
    fail: '未通過',
    coverage: '涵蓋',
    pii: '個資項目',
    missing: '缺少的防禦',
    none: '無',
    scanned: '已掃描',
    skipped: '略過',
    failed: '失敗',
    package: '套件',
    file: '檔案',
    files: '指令檔',
    configs: '設定檔',
    servers: '伺服器',
    rule: '規則',
    severity: '嚴重度',
    title: '標題',
    noHigh: '沒有高或嚴重發現。',
    more: (n: number) => `另有 ${n} 筆高/嚴重發現，見 SARIF。`,
    promptFailed: '提示詞掃描沒有產出報告。',
    depsFailed: '依賴套件掃描沒有產出報告。',
    depsSkipped: '已略過依賴套件掃描',
    rulesFailed: '代理指令檔掃描沒有產出報告。',
    mcpFailed: 'MCP 設定稽核沒有產出報告。',
    workflowsFailed: '工作流程釘選掃描沒有產出報告。',
    workflowFiles: '工作流程檔',
    dockerfilesFailed: 'Dockerfile 掃描沒有產出報告。',
    dockerfileFiles: 'Dockerfile 檔',
    precommitFailed: 'pre-commit 掃描沒有產出報告。',
    precommitFiles: 'pre-commit 檔',
    pkgconfigFailed: '套件管理設定掃描沒有產出報告。',
    pkgconfigFiles: '套件管理設定檔',
    urlScore: '網址分數',
    footer: '這份摘要是掃描訊號，不是安全認證。完整結果在 SARIF 報告。',
    truncated: '摘要已截斷。其餘細節見 SARIF。',
    threshold: '門檻',
    baselineChanged: '這個 PR 改了基準檔；掃描使用的是目標分支上的版本',
    baselineAdded: (n: number) => `這個 PR 新增了 ${n} 筆基準項目。`,
  },
} as const

export function detectActionSummaryLang(explicit?: string): ActionSummaryLang {
  if (explicit === 'zh-TW' || explicit === 'zh' || explicit === 'zh-Hant') return 'zh-TW'
  return 'en'
}

/** Strip controls, redact secrets, collapse whitespace, and cap length. */
export function sanitizeUntrusted(value: unknown, max: number): string {
  let text = typeof value === 'string' ? value : value == null ? '' : String(value)
  text = text.replace(CONTROL, '').replace(/\r\n|\r|\n/g, ' ').replace(/\s+/g, ' ').trim()
  text = redactSecretLooking(text)
  if (text.length > max) {
    text = text.slice(0, Math.max(0, max - 1))
    if (/[\uD800-\uDBFF]$/.test(text)) text = text.slice(0, -1)
    text += '…'
  }
  return text
}

/** Escape HTML and Markdown so untrusted text cannot break out of a table or comment. */
export function escapeMarkdown(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\*/g, '\\*')
    .replace(/_/g, '\\_')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    .replace(/#/g, '\\#')
    .replace(/\|/g, '\\|')
    .replace(/!/g, '\\!')
}

export function safeCell(value: unknown, max: number): string {
  return escapeMarkdown(sanitizeUntrusted(value, max))
}

function titleOf(finding: SupplyFinding, lang: ActionSummaryLang): string {
  return lang === 'zh-TW' ? finding.title.zhTW : finding.title.en
}

function packageOf(finding: SupplyFinding, report: SupplyReport): string {
  const file = finding.evidence?.file ?? ''
  const itemId = finding.itemId ?? ''
  for (const item of report.deps?.scanned ?? []) {
    if (file.startsWith(`${item.spec}/`) || itemId.startsWith(`${item.spec}:`) || itemId === item.spec) {
      return item.spec
    }
  }
  const slash = file.indexOf('/')
  if (slash > 0) return file.slice(0, slash)
  return itemId || file || 'unknown'
}

function highFindings(report: { findings: SupplyFinding[] }): SupplyFinding[] {
  return report.findings
    .filter(finding => finding.baselined !== true && (finding.severity === 'high' || finding.severity === 'critical'))
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.ruleId.localeCompare(b.ruleId))
}

function asScanReport(value: unknown): ScanReport | null {
  if (!value || typeof value !== 'object') return null
  const report = value as ScanReport
  if (typeof report.score !== 'number' || typeof report.grade !== 'string' || typeof report.pass !== 'boolean') return null
  if (!report.defense || typeof report.defense !== 'object') return null
  return report
}

function asSupplyReport(value: unknown): SupplyReport | null {
  if (!value || typeof value !== 'object') return null
  const report = value as SupplyReport
  if (!Array.isArray(report.findings) || !report.summary || typeof report.summary !== 'object') return null
  return report
}

function asMcpReport(value: unknown): McpConfigAuditReport | null {
  if (!value || typeof value !== 'object') return null
  const report = value as McpConfigAuditReport
  if (report.input?.mode !== 'mcp-config') return null
  if (!Array.isArray(report.findings) || !Array.isArray(report.configs) || !report.summary || typeof report.summary !== 'object') return null
  return report
}

export function parseActionSummaryInput(raw: unknown): ActionSummaryInput {
  const data = raw && typeof raw === 'object' ? raw as Record<string, unknown> : {}
  const threshold = typeof data.threshold === 'number' && data.threshold >= 0 && data.threshold <= 100 ? data.threshold : 60
  const exitCode = data.exitCode === 0 || data.exitCode === 1 || data.exitCode === 2 ? data.exitCode : 2
  return {
    threshold,
    exitCode,
    promptRan: data.promptRan === true,
    promptError: data.promptError === true,
    prompt: asScanReport(data.prompt),
    depsRan: data.depsRan === true,
    depsError: data.depsError === true,
    depsSkipped: typeof data.depsSkipped === 'string' && data.depsSkipped ? data.depsSkipped : null,
    deps: asSupplyReport(data.deps),
    rulesRan: data.rulesRan === true,
    rulesError: data.rulesError === true,
    rules: asSupplyReport(data.rules),
    mcpRan: data.mcpRan === true,
    mcpError: data.mcpError === true,
    mcp: asMcpReport(data.mcp),
    workflowsRan: data.workflowsRan === true,
    workflowsError: data.workflowsError === true,
    workflows: asSupplyReport(data.workflows),
    dockerfilesRan: data.dockerfilesRan === true,
    dockerfilesError: data.dockerfilesError === true,
    dockerfiles: asSupplyReport(data.dockerfiles),
    precommitRan: data.precommitRan === true,
    precommitError: data.precommitError === true,
    precommit: asSupplyReport(data.precommit),
    pkgconfigRan: data.pkgconfigRan === true,
    pkgconfigError: data.pkgconfigError === true,
    pkgconfig: asSupplyReport(data.pkgconfig),
    baselineFromBase: data.baselineFromBase === true,
    baselineChanged: data.baselineChanged === true,
    baselineAdded: typeof data.baselineAdded === 'number' && data.baselineAdded >= 0 ? data.baselineAdded : 0,
  }
}

function promptSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  const t = COPY[lang]
  const lines = [`### ${t.promptHeading}`, '']
  if (!input.promptRan) return []
  if (input.promptError || !input.prompt) {
    lines.push(t.promptFailed, '')
    return lines
  }
  const report = input.prompt
  const result = report.pass ? t.pass : t.fail
  lines.push(`- **${t.score}:** ${Number(report.score)} / 100`)
  lines.push(`- **${t.grade}:** ${safeCell(report.grade, 8)}`)
  lines.push(`- **${t.result}:** ${result} (${t.threshold} ${input.threshold})`)
  lines.push(`- **${t.coverage}:** ${safeCell(report.defense.coverage ?? '', 16)}`)
  const piiFound = typeof report.pii?.found === 'number' ? report.pii.found : 0
  lines.push(`- **${t.pii}:** ${piiFound}`)
  if (report.url?.avs && typeof report.url.avs.score === 'number') {
    lines.push(`- **${t.urlScore}:** ${report.url.avs.score} / 100 (${safeCell(report.url.avs.grade, 8)})`)
  }
  const missing = Array.isArray(report.defense.undefended) ? report.defense.undefended : []
  if (missing.length === 0) {
    lines.push(`- **${t.missing}:** ${t.none}`)
  } else {
    const shown = missing.slice(0, MAX_MISSING_IDS).map(id => `\`${safeCell(id, 40)}\``)
    const extra = missing.length > MAX_MISSING_IDS ? ` (+${missing.length - MAX_MISSING_IDS})` : ''
    lines.push(`- **${t.missing}:** ${shown.join(', ')}${extra}`)
  }
  lines.push('')
  return lines
}

function depsSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  const t = COPY[lang]
  if (!input.depsRan && !input.depsSkipped && !input.depsError) return []
  const lines = [`### ${t.depsHeading}`, '']
  if (input.depsSkipped) {
    lines.push(`${t.depsSkipped}: ${safeCell(input.depsSkipped, MAX_NOTE_CHARS)}`, '')
    return lines
  }
  if (input.depsError || !input.deps) {
    lines.push(t.depsFailed, '')
    return lines
  }
  const deps = input.deps.deps
  const scanned = deps?.scanned.length ?? 0
  const skipped = deps?.skipped.length ?? 0
  const failed = deps?.failed.length ?? 0
  lines.push(`- **${t.scanned}:** ${scanned}`)
  lines.push(`- **${t.skipped}:** ${skipped}`)
  lines.push(`- **${t.failed}:** ${failed}`)
  lines.push('')

  const findings = highFindings(input.deps)
  if (findings.length === 0) {
    lines.push(t.noHigh, '')
    return lines
  }

  const rows = findings.slice(0, MAX_FINDING_ROWS)
  lines.push(`| ${t.package} | ${t.rule} | ${t.severity} | ${t.title} |`)
  lines.push('| --- | --- | --- | --- |')
  for (const finding of rows) {
    const severity: Severity = finding.severity
    lines.push(`| ${safeCell(packageOf(finding, input.deps), MAX_PACKAGE_CHARS)} | ${safeCell(finding.ruleId, MAX_RULE_CHARS)} | ${safeCell(severity, 16)} | ${safeCell(titleOf(finding, lang), MAX_TITLE_CHARS)} |`)
  }
  lines.push('')
  if (findings.length > MAX_FINDING_ROWS) {
    lines.push(`_${t.more(findings.length - MAX_FINDING_ROWS)}_`, '')
  }
  return lines
}

function findingTable(
  findings: SupplyFinding[],
  lang: ActionSummaryLang,
  firstHeader: string,
  firstCell: (finding: SupplyFinding) => string,
): string[] {
  const t = COPY[lang]
  const lines: string[] = []
  const rows = findings.slice(0, MAX_FINDING_ROWS)
  lines.push(`| ${firstHeader} | ${t.rule} | ${t.severity} | ${t.title} |`)
  lines.push('| --- | --- | --- | --- |')
  for (const finding of rows) {
    const severity: Severity = finding.severity
    lines.push(`| ${safeCell(firstCell(finding), MAX_PACKAGE_CHARS)} | ${safeCell(finding.ruleId, MAX_RULE_CHARS)} | ${safeCell(severity, 16)} | ${safeCell(titleOf(finding, lang), MAX_TITLE_CHARS)} |`)
  }
  lines.push('')
  if (findings.length > MAX_FINDING_ROWS) {
    lines.push(`_${t.more(findings.length - MAX_FINDING_ROWS)}_`, '')
  }
  return lines
}

function rulesSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  const t = COPY[lang]
  if (!input.rulesRan && !input.rulesError) return []
  const lines = [`### ${t.rulesHeading}`, '']
  if (input.rulesError || !input.rules) {
    lines.push(t.rulesFailed, '')
    return lines
  }
  const files = typeof input.rules.rules?.files === 'number' ? input.rules.rules.files : input.rules.summary.items
  lines.push(`- **${t.files}:** ${files}`)
  lines.push(`- **${t.scanned}:** ${input.rules.summary.items}`)
  lines.push('')
  const findings = highFindings(input.rules)
  if (findings.length === 0) {
    lines.push(t.noHigh, '')
    return lines
  }
  lines.push(...findingTable(findings, lang, t.file, finding => finding.evidence?.file || finding.itemId || 'unknown'))
  return lines
}

function workflowsSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  const t = COPY[lang]
  if (!input.workflowsRan && !input.workflowsError) return []
  const lines = [`### ${t.workflowsHeading}`, '']
  if (input.workflowsError || !input.workflows) {
    lines.push(t.workflowsFailed, '')
    return lines
  }
  const files = typeof input.workflows.workflows?.files === 'number' ? input.workflows.workflows.files : input.workflows.summary.items
  lines.push(`- **${t.workflowFiles}:** ${files}`)
  lines.push(`- **${t.scanned}:** ${input.workflows.summary.items}`)
  lines.push('')
  const findings = highFindings(input.workflows)
  if (findings.length === 0) {
    lines.push(t.noHigh, '')
    return lines
  }
  lines.push(...findingTable(findings, lang, t.file, finding => finding.evidence?.file || finding.itemId || 'unknown'))
  return lines
}

function dockerfilesSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  const t = COPY[lang]
  if (!input.dockerfilesRan && !input.dockerfilesError) return []
  const lines = [`### ${t.dockerfilesHeading}`, '']
  if (input.dockerfilesError || !input.dockerfiles) {
    lines.push(t.dockerfilesFailed, '')
    return lines
  }
  const files = typeof input.dockerfiles.dockerfiles?.files === 'number' ? input.dockerfiles.dockerfiles.files : input.dockerfiles.summary.items
  lines.push(`- **${t.dockerfileFiles}:** ${files}`)
  lines.push(`- **${t.scanned}:** ${input.dockerfiles.summary.items}`)
  lines.push('')
  const findings = highFindings(input.dockerfiles)
  if (findings.length === 0) {
    lines.push(t.noHigh, '')
    return lines
  }
  lines.push(...findingTable(findings, lang, t.file, finding => finding.evidence?.file || finding.itemId || 'unknown'))
  return lines
}

function precommitSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  const t = COPY[lang]
  if (!input.precommitRan && !input.precommitError) return []
  const lines = [`### ${t.precommitHeading}`, '']
  if (input.precommitError || !input.precommit) {
    lines.push(t.precommitFailed, '')
    return lines
  }
  const files = typeof input.precommit.precommit?.files === 'number' ? input.precommit.precommit.files : input.precommit.summary.items
  lines.push(`- **${t.precommitFiles}:** ${files}`)
  lines.push(`- **${t.scanned}:** ${input.precommit.summary.items}`)
  lines.push('')
  const findings = highFindings(input.precommit)
  if (findings.length === 0) {
    lines.push(t.noHigh, '')
    return lines
  }
  lines.push(...findingTable(findings, lang, t.file, finding => finding.evidence?.file || finding.itemId || 'unknown'))
  return lines
}

function pkgconfigSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  const t = COPY[lang]
  if (!input.pkgconfigRan && !input.pkgconfigError) return []
  const lines = [`### ${t.pkgconfigHeading}`, '']
  if (input.pkgconfigError || !input.pkgconfig) {
    lines.push(t.pkgconfigFailed, '')
    return lines
  }
  const files = typeof input.pkgconfig.pkgconfig?.files === 'number' ? input.pkgconfig.pkgconfig.files : input.pkgconfig.summary.items
  lines.push(`- **${t.pkgconfigFiles}:** ${files}`)
  lines.push(`- **${t.scanned}:** ${input.pkgconfig.summary.items}`)
  lines.push('')
  const findings = highFindings(input.pkgconfig)
  if (findings.length === 0) {
    lines.push(t.noHigh, '')
    return lines
  }
  lines.push(...findingTable(findings, lang, t.file, finding => finding.evidence?.file || finding.itemId || 'unknown'))
  return lines
}

function mcpSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  const t = COPY[lang]
  if (!input.mcpRan && !input.mcpError) return []
  const lines = [`### ${t.mcpHeading}`, '']
  if (input.mcpError || !input.mcp) {
    lines.push(t.mcpFailed, '')
    return lines
  }
  lines.push(`- **${t.configs}:** ${input.mcp.summary.configs}`)
  lines.push(`- **${t.servers}:** ${input.mcp.summary.servers}`)
  lines.push(`- **${t.scanned}:** ${input.mcp.summary.scanned}`)
  lines.push(`- **${t.skipped}:** ${input.mcp.summary.skipped}`)
  lines.push(`- **${t.failed}:** ${input.mcp.summary.failed}`)
  lines.push('')
  const findings = highFindings(input.mcp)
  if (findings.length === 0) {
    lines.push(t.noHigh, '')
    return lines
  }
  lines.push(...findingTable(findings, lang, t.file, finding => finding.evidence?.file || finding.itemId || 'unknown'))
  return lines
}

function baselineSection(input: ActionSummaryInput, lang: ActionSummaryLang): string[] {
  if (!input.baselineFromBase || !input.baselineChanged) return []
  const t = COPY[lang]
  const added = typeof input.baselineAdded === 'number' ? input.baselineAdded : 0
  return [t.baselineChanged, t.baselineAdded(added), '']
}

export function formatActionSummaryMarkdown(input: ActionSummaryInput, lang: ActionSummaryLang = 'en'): string {
  const t = COPY[lang]
  const lines = [
    ACTION_SUMMARY_MARKER,
    '',
    `## ${t.heading}`,
    '',
    ...promptSection(input, lang),
    ...depsSection(input, lang),
    ...rulesSection(input, lang),
    ...mcpSection(input, lang),
    ...workflowsSection(input, lang),
    ...dockerfilesSection(input, lang),
    ...precommitSection(input, lang),
    ...pkgconfigSection(input, lang),
    ...baselineSection(input, lang),
    t.footer,
    '',
  ]
  let text = lines.join('\n')
  if (text.length > MAX_SUMMARY_CHARS) {
    text = `${text.slice(0, MAX_SUMMARY_CHARS - 80).trimEnd()}\n\n_${t.truncated}_\n`
  }
  return text.endsWith('\n') ? text : `${text}\n`
}
