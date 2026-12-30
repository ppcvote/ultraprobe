/**
 * ultraprobe — supply-chain scan
 * Discovers artifacts, runs UltraProbe's own rules, and returns a report.
 * External scanners and the optional LLM pass plug in later.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import { discover } from './discover.js'
import { applyRules, oversizedFinding } from './rules.js'
import { SEVERITY_RANK, type ItemVerdict, type SupplyFinding, type SupplyItem, type SupplyReport, type SupplyVerdict } from './types.js'

function itemForFile(items: SupplyItem[], file: string): string {
  const order: SupplyItem['kind'][] = ['skill', 'mcp', 'npm', 'pypi', 'file', 'directory']
  for (const kind of order) {
    const hit = items.find(item => item.kind === kind && item.files.includes(file))
    if (hit) return hit.id
  }
  return items[0]?.id ?? 'directory:.'
}

function verdictFor(findings: SupplyFinding[]): SupplyVerdict {
  if (findings.some(f => f.severity === 'critical' || f.severity === 'high')) return 'dangerous'
  if (findings.length > 0) return 'suspicious'
  return 'clean'
}

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity
  }
  return best
}

function verdictsFor(items: SupplyItem[], findings: SupplyFinding[]): ItemVerdict[] {
  return items.map(item => {
    const mine = findings.filter(f => f.itemId === item.id)
    const verdict = verdictFor(mine)
    return {
      itemId: item.id,
      verdict,
      sources: [{ source: 'ultraprobe', verdict, findingCount: mine.length }],
      agreed: true,
    }
  })
}

/** Scan a file or directory of agent supply-chain artifacts. Offline and deterministic. */
export function scanSupply(inputPath: string): SupplyReport {
  const discovery = discover(inputPath)
  const findings: SupplyFinding[] = []
  for (const file of discovery.files) {
    const itemId = itemForFile(discovery.items, file.path)
    if (file.oversized || file.unscanned) findings.push(oversizedFinding(itemId, file.path, file.unscanned === true))
    if (!file.unscanned) findings.push(...applyRules(itemId, file.path, file.text))
  }

  const verdicts = verdictsFor(discovery.items, findings)
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
    items: discovery.items,
    findings,
    sources: [{ source: 'ultraprobe', status: 'ran', version: VERSION }],
    verdicts,
    summary: {
      items: discovery.items.length,
      findings: findings.length,
      dangerous: verdicts.filter(v => v.verdict === 'dangerous').length,
      highest: highest(findings),
    },
  }
}

export function findingsAtOrAbove(report: SupplyReport, failOn: Severity): SupplyFinding[] {
  const min = SEVERITY_RANK[failOn]
  return report.findings.filter(f => SEVERITY_RANK[f.severity] >= min)
}
