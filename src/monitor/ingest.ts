/**
 * ultraprobe — ingest scan / supply / SARIF JSON into normalized findings
 * Works with current scan reports and with supply reports once those land.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { Severity } from '../types.js'
import { fingerprintOf, type FindingSource, type NormalizedFinding } from './types.js'

const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'note']

function asSeverity(value: unknown, fallback: Severity = 'medium'): Severity {
  return SEVERITIES.find(s => s === value) ?? fallback
}

function finding(partial: Omit<NormalizedFinding, 'fingerprint'> & { fingerprint?: string }): NormalizedFinding {
  return {
    ...partial,
    fingerprint: partial.fingerprint ?? fingerprintOf([partial.source, partial.id, partial.path, partial.line]),
  }
}

function ingestScan(raw: Record<string, unknown>): NormalizedFinding[] {
  const out: NormalizedFinding[] = []
  const input = raw.input as { path?: string; source?: string } | undefined
  const path = input?.path ?? input?.source
  const defense = raw.defense as { checks?: Array<Record<string, unknown>>; undefended?: string[] } | undefined
  for (const check of defense?.checks ?? []) {
    if (check.defended === true) continue
    const id = String(check.id ?? 'unknown')
    out.push(finding({
      id,
      source: 'scan',
      severity: asSeverity(check.severity, 'medium'),
      title: String(check.nameEn ?? check.name ?? id),
      path,
      detail: typeof check.evidence === 'string' ? check.evidence : undefined,
    }))
  }
  const pii = raw.pii as { matches?: Array<Record<string, unknown>> } | undefined
  for (const match of pii?.matches ?? []) {
    const type = String(match.type ?? 'pii')
    const line = typeof match.line === 'number' ? match.line : undefined
    out.push(finding({
      id: `pii-${type}`,
      source: 'scan',
      severity: 'high',
      title: `PII: ${type}`,
      path,
      line,
    }))
  }
  return out
}

function ingestSupply(raw: Record<string, unknown>): NormalizedFinding[] {
  const out: NormalizedFinding[] = []
  const findings = Array.isArray(raw.findings) ? raw.findings as Array<Record<string, unknown>> : []
  for (const item of findings) {
    const id = String(item.ruleId ?? item.id ?? 'supply')
    const evidence = item.evidence as { file?: string; line?: number; snippet?: string } | undefined
    const title = item.title
    const titleText = typeof title === 'string'
      ? title
      : title && typeof title === 'object' && 'en' in title
        ? String((title as { en: unknown }).en)
        : id
    out.push(finding({
      id,
      source: 'supply',
      severity: asSeverity(item.severity, 'medium'),
      title: titleText,
      path: evidence?.file ?? (typeof item.path === 'string' ? item.path : undefined),
      line: evidence?.line,
      detail: evidence?.snippet,
    }))
  }
  return out
}

function ingestSarif(raw: Record<string, unknown>): NormalizedFinding[] {
  const out: NormalizedFinding[] = []
  const runs = Array.isArray(raw.runs) ? raw.runs as Array<Record<string, unknown>> : []
  for (const run of runs) {
    const results = Array.isArray(run.results) ? run.results as Array<Record<string, unknown>> : []
    for (const result of results) {
      const id = String(result.ruleId ?? 'sarif')
      const message = result.message as { text?: string } | undefined
      const locations = Array.isArray(result.locations) ? result.locations as Array<Record<string, unknown>> : []
      const physical = locations[0]?.physicalLocation as {
        artifactLocation?: { uri?: string }
        region?: { startLine?: number }
      } | undefined
      const level = String(result.level ?? 'warning')
      const severity: Severity = level === 'error' ? 'high' : level === 'note' ? 'low' : 'medium'
      out.push(finding({
        id,
        source: 'sarif',
        severity,
        title: message?.text ?? id,
        path: physical?.artifactLocation?.uri,
        line: physical?.region?.startLine,
        detail: message?.text,
      }))
    }
  }
  return out
}

function ingestGenericList(list: unknown[]): NormalizedFinding[] {
  return list.flatMap((item, index) => {
    if (!item || typeof item !== 'object') return []
    const row = item as Record<string, unknown>
    const id = String(row.id ?? row.ruleId ?? row.fingerprint ?? `item-${index}`)
    const source = (['scan', 'supply', 'sarif', 'kev', 'atr', 'generic'] as FindingSource[])
      .find(s => s === row.source) ?? 'generic'
    return [finding({
      fingerprint: typeof row.fingerprint === 'string' ? row.fingerprint : undefined,
      id,
      source,
      severity: asSeverity(row.severity, 'medium'),
      title: String(row.title ?? row.name ?? id),
      path: typeof row.path === 'string' ? row.path : undefined,
      line: typeof row.line === 'number' ? row.line : undefined,
      detail: typeof row.detail === 'string' ? row.detail : undefined,
      labels: Array.isArray(row.labels) ? row.labels.map(String) : undefined,
    })]
  })
}

/** Turn any UltraProbe JSON (scan, supply, SARIF, monitor snapshot, or a findings list) into findings. */
export function ingestReport(raw: unknown): NormalizedFinding[] {
  if (Array.isArray(raw)) return ingestGenericList(raw)
  if (!raw || typeof raw !== 'object') return []
  const obj = raw as Record<string, unknown>
  if (obj.kind === 'ultraprobe-monitor' && Array.isArray(obj.findings)) {
    return ingestGenericList(obj.findings)
  }
  if (obj.version === '2.1.0' && Array.isArray(obj.runs)) return ingestSarif(obj)
  if (Array.isArray(obj.findings) && (obj.items || obj.verdicts || obj.summary)) return ingestSupply(obj)
  if (obj.defense && typeof obj.defense === 'object') return ingestScan(obj)
  if (Array.isArray(obj.findings)) return ingestGenericList(obj.findings)
  if (Array.isArray(obj.results)) return ingestSarif({ runs: [{ results: obj.results }] })
  return []
}

export function parseJsonFile(text: string): unknown {
  return JSON.parse(text) as unknown
}
