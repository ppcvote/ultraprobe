/**
 * ultraprobe — monthly monitoring report (Markdown, HTML, JSON)
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { diffFindings } from '../monitor/diff.js'
import { ingestReport } from '../monitor/ingest.js'
import { SEVERITY_RANK, type MonitorSnapshot, type NormalizedFinding } from '../monitor/types.js'
import type { ReportLang } from '../compliance/report.js'

export interface MonthlyPoint {
  timestamp: string
  findings: number
  critical: number
  high: number
}

export interface MonthlyReport {
  kind: 'ultraprobe-monthly'
  lang: ReportLang
  period: string
  summary: {
    snapshots: number
    currentFindings: number
    newFindings: number
    resolvedFindings: number
  }
  added: NormalizedFinding[]
  resolved: NormalizedFinding[]
  topRisks: NormalizedFinding[]
  trend: MonthlyPoint[]
}

export function loadSnapshots(historyDir: string): MonitorSnapshot[] {
  const files = readdirSync(historyDir).filter(name => name.endsWith('.json')).sort()
  const snaps: MonitorSnapshot[] = []
  for (const name of files) {
    const path = join(historyDir, name)
    if (!statSync(path).isFile()) continue
    const raw = JSON.parse(readFileSync(path, 'utf-8')) as unknown
    if ((raw as { kind?: string } | null)?.kind === 'ultraprobe-outage') continue
    if (raw && typeof raw === 'object' && (raw as MonitorSnapshot).kind === 'ultraprobe-monitor') {
      snaps.push(raw as MonitorSnapshot)
    } else {
      snaps.push({
        kind: 'ultraprobe-monitor',
        version: '',
        timestamp: name,
        root: '',
        findings: ingestReport(raw),
        dependencies: [],
        notes: [],
      })
    }
  }
  return snaps.sort((a, b) => a.timestamp.localeCompare(b.timestamp))
}

function monthOf(timestamp: string): string {
  return timestamp.slice(0, 7)
}

export function previousMonth(period: string): string | undefined {
  const match = /^(\d{4})-(\d{2})$/.exec(period)
  if (!match) return undefined
  const date = new Date(Date.UTC(Number(match[1]), Number(match[2]) - 2, 1))
  return date.toISOString().slice(0, 7)
}

function pickCurrentAndPrevious(snaps: MonitorSnapshot[], period?: string): {
  current?: MonitorSnapshot
  previous?: MonitorSnapshot
} {
  if (snaps.length === 0) return {}
  if (!period) {
    return { current: snaps.at(-1), previous: snaps.length > 1 ? snaps.at(-2) : undefined }
  }
  const inPeriod = snaps.filter(snap => monthOf(snap.timestamp) === period)
  const current = inPeriod.at(-1) ?? snaps.at(-1)
  const prevMonth = previousMonth(period)
  const lastPrevMonth = prevMonth ? [...snaps].reverse().find(snap => monthOf(snap.timestamp) === prevMonth) : undefined
  if (lastPrevMonth) return { current, previous: lastPrevMonth }
  const index = current ? snaps.lastIndexOf(current) : -1
  return { current, previous: index > 0 ? snaps[index - 1] : undefined }
}

export function buildMonthlyReport(historyDir: string, lang: ReportLang, period?: string): MonthlyReport {
  const snaps = loadSnapshots(historyDir)
  const { current, previous } = pickCurrentAndPrevious(snaps, period)
  const currentFindings = current?.findings ?? []
  const previousFindings = previous?.findings ?? []
  const diff = diffFindings(previousFindings, currentFindings)
  const topRisks = [...currentFindings].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]).slice(0, 10)
  const trend = snaps.map(snap => ({
    timestamp: snap.timestamp,
    findings: snap.findings.length,
    critical: snap.findings.filter(f => f.severity === 'critical').length,
    high: snap.findings.filter(f => f.severity === 'high').length,
  }))
  return {
    kind: 'ultraprobe-monthly',
    lang,
    period: period ?? new Date().toISOString().slice(0, 7),
    summary: {
      snapshots: snaps.length,
      currentFindings: currentFindings.length,
      newFindings: previous ? diff.added.length : currentFindings.length,
      resolvedFindings: previous ? diff.resolved.length : 0,
    },
    added: previous ? diff.added : currentFindings,
    resolved: previous ? diff.resolved : [],
    topRisks,
    trend,
  }
}

function findingLine(finding: NormalizedFinding): string {
  const loc = finding.path ? ` (${finding.path})` : ''
  return `- **${finding.severity}** \`${finding.id}\` ${finding.title}${loc}`
}

export function formatMonthlyMarkdown(report: MonthlyReport): string {
  const zh = report.lang === 'zh'
  const lines = [
    zh ? `# UltraProbe 月報 ${report.period}` : `# UltraProbe monthly report ${report.period}`,
    '',
    zh ? '## 摘要' : '## Summary',
    '',
    zh
      ? `- 快照數：${report.summary.snapshots}\n- 目前發現：${report.summary.currentFindings}\n- 新增：${report.summary.newFindings}\n- 已解決：${report.summary.resolvedFindings}`
      : `- Snapshots: ${report.summary.snapshots}\n- Current findings: ${report.summary.currentFindings}\n- New: ${report.summary.newFindings}\n- Resolved: ${report.summary.resolvedFindings}`,
    '',
    zh ? '## 新增與已解決' : '## New vs resolved',
    '',
    zh ? '### 新增' : '### New',
    ...(report.added.length ? report.added.map(findingLine) : [zh ? '- 無' : '- none']),
    '',
    zh ? '### 已解決' : '### Resolved',
    ...(report.resolved.length ? report.resolved.map(findingLine) : [zh ? '- 無' : '- none']),
    '',
    zh ? '## 主要風險' : '## Top risks',
    ...(report.topRisks.length ? report.topRisks.map(findingLine) : [zh ? '- 無' : '- none']),
    '',
    zh ? '## 趨勢' : '## Trend',
    '',
    zh ? '| 時間 | 發現 | 嚴重 | 高 |' : '| Time | Findings | Critical | High |',
    '|---|---|---|---|',
    ...report.trend.map(p => `| ${p.timestamp} | ${p.findings} | ${p.critical} | ${p.high} |`),
    '',
  ]
  return lines.join('\n')
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

export function formatMonthlyHtml(report: MonthlyReport): string {
  const md = formatMonthlyMarkdown(report)
  const escaped = escapeHtml(md)
  const bars = report.trend.map(p => {
    const width = Math.min(100, p.findings * 8)
    return `<div class="bar"><span>${escapeHtml(p.timestamp)}</span><i style="width:${width}%"></i><b>${p.findings}</b></div>`
  }).join('')
  const title = escapeHtml(report.lang === 'zh' ? `UltraProbe 月報 ${report.period}` : `UltraProbe monthly report ${report.period}`)
  return `<!DOCTYPE html>
<html lang="${report.lang === 'zh' ? 'zh-Hant' : 'en'}">
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: sans-serif; max-width: 52rem; margin: 2rem auto; line-height: 1.5; }
    pre { white-space: pre-wrap; }
    .bar { display: flex; align-items: center; gap: .5rem; margin: .25rem 0; }
    .bar i { display: inline-block; height: .75rem; background: #345; }
  </style>
</head>
<body>
  <h1>${title}</h1>
  ${bars}
  <pre>${escaped}</pre>
</body>
</html>
`
}

export function formatMonthlyJson(report: MonthlyReport): string {
  return JSON.stringify(report, null, 2)
}
