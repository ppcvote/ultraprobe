/**
 * ultraprobe — compliance mapping report (Markdown + JSON)
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { ingestReport } from '../monitor/ingest.js'
import { DISCLAIMER_EN, DISCLAIMER_ZH, FINDING_MAP, mapFindingId, type FrameworkMap } from './mapping.js'

export type ReportLang = 'zh' | 'en'

export interface ComplianceRow {
  id: string
  title: string
  severity: string
  mapped: boolean
  frameworks: FrameworkMap | null
}

export interface ComplianceReport {
  kind: 'ultraprobe-compliance'
  disclaimer: string
  lang: ReportLang
  rows: ComplianceRow[]
  catalog: typeof FINDING_MAP
}

export function detectReportLang(explicit?: string): ReportLang {
  if (explicit === 'en' || explicit === 'en-US') return 'en'
  if (explicit === 'zh' || explicit === 'zh-TW' || explicit === 'zh-Hant') return 'zh'
  const locale = `${process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG || ''}`
  if (explicit) throw new Error(`Invalid --lang "${explicit}": expected zh or en.`)
  return /^en/i.test(locale) ? 'en' : 'zh'
}

export function buildComplianceReport(raw: unknown | undefined, lang: ReportLang): ComplianceReport {
  const findings = raw === undefined ? Object.keys(FINDING_MAP).map(id => ({ id, title: id, severity: 'medium' })) : ingestReport(raw)
  const seen = new Set<string>()
  const rows: ComplianceRow[] = []
  for (const finding of findings) {
    if (seen.has(finding.id)) continue
    seen.add(finding.id)
    const frameworks = mapFindingId(finding.id) ?? null
    rows.push({
      id: finding.id,
      title: finding.title,
      severity: finding.severity,
      mapped: frameworks !== null,
      frameworks,
    })
  }
  return {
    kind: 'ultraprobe-compliance',
    disclaimer: lang === 'zh' ? DISCLAIMER_ZH : DISCLAIMER_EN,
    lang,
    rows,
    catalog: FINDING_MAP,
  }
}

export function formatComplianceJson(report: ComplianceReport): string {
  return JSON.stringify(report, null, 2)
}

export function formatComplianceMarkdown(report: ComplianceReport): string {
  const zh = report.lang === 'zh'
  const lines = [
    zh ? '# UltraProbe 合規對照' : '# UltraProbe compliance mapping',
    '',
    report.disclaimer,
    '',
    zh
      ? '| 發現 | 嚴重度 | OWASP LLM 2025 | ASI | NIST AI RMF | ISO/IEC 42001 | EU AI Act |'
      : '| Finding | Severity | OWASP LLM 2025 | ASI | NIST AI RMF | ISO/IEC 42001 | EU AI Act |',
    '|---|---|---|---|---|---|---|',
  ]
  for (const row of report.rows) {
    const f = row.frameworks
    lines.push(`| \`${row.id}\` | ${row.severity} | ${f?.owaspLlm2025.join(', ') || '—'} | ${f?.owaspAsi.join(', ') || '—'} | ${f?.nistAiRmf.join(', ') || '—'} | ${f?.iso42001.join(', ') || '—'} | ${f?.euAiAct.join(', ') || '—'} |`)
  }
  lines.push('')
  return lines.join('\n')
}
