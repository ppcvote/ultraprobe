/**
 * ultraprobe guard — append-only JSONL audit log.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname } from 'node:path'
import type { AuditRecord, GuardDecision, GuardEvent } from './types.js'
import { clip, redactSecrets } from './redact.js'

export function writeAudit(path: string, event: GuardEvent, decision: GuardDecision): void {
  const record: AuditRecord = {
    ts: new Date().toISOString(),
    action: decision.action,
    mode: decision.mode,
    surface: event.surface,
    tool: event.toolName,
    rules: decision.findings.map(f => f.rule),
    reason: redactSecrets(decision.reason),
    elapsedMs: decision.elapsedMs,
    atr: decision.atr,
    evidence: decision.findings
      .map(f => f.evidence)
      .filter((v): v is string => Boolean(v))
      .map(v => clip(redactSecrets(v))),
  }
  mkdirSync(dirname(path), { recursive: true })
  appendFileSync(path, `${JSON.stringify(record)}\n`, 'utf8')
}

export function readAudit(path: string): AuditRecord[] {
  if (!existsSync(path)) return []
  const text = readFileSync(path, 'utf8')
  const out: AuditRecord[] = []
  for (const line of text.split(/\n/)) {
    if (!line.trim()) continue
    try {
      out.push(JSON.parse(line) as AuditRecord)
    } catch {
      // Skip a corrupt line rather than failing the summary.
    }
  }
  return out
}

export function summarizeAudit(records: AuditRecord[]): {
  total: number
  allow: number
  warn: number
  ask: number
  deny: number
  rules: Record<string, number>
  lastTs?: string
} {
  const summary = { total: records.length, allow: 0, warn: 0, ask: 0, deny: 0, rules: {} as Record<string, number>, lastTs: records.at(-1)?.ts }
  for (const row of records) {
    if (row.action === 'allow') summary.allow++
    else if (row.action === 'warn') summary.warn++
    else if (row.action === 'ask') summary.ask++
    else if (row.action === 'deny') summary.deny++
    for (const rule of row.rules) summary.rules[rule] = (summary.rules[rule] ?? 0) + 1
  }
  return summary
}

export function formatAuditSummary(records: AuditRecord[]): string {
  const s = summarizeAudit(records)
  const top = Object.entries(s.rules).sort((a, b) => b[1] - a[1]).slice(0, 8)
  const lines = [
    'UltraProbe guard audit / 防護稽核摘要',
    `Decisions / 決策: ${s.total}  allow ${s.allow}  warn ${s.warn}  ask ${s.ask}  deny ${s.deny}`,
    s.lastTs ? `Last / 最近一筆: ${s.lastTs}` : 'Last / 最近一筆: (none)',
    'Top rules / 常見規則:',
  ]
  if (top.length === 0) lines.push('  (none)')
  for (const [rule, count] of top) lines.push(`  ${rule}  ${count}`)
  return `${lines.join('\n')}\n`
}
