/**
 * ultraprobe — supply-chain scan
 * Discovers artifacts, runs UltraProbe's own rules, optionally runs local
 * SkillSpector and mcp-scanner, then aggregates verdicts.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import { runAtr } from './adapters/atr.js'
import { runMcpScanner } from './adapters/mcp-scanner.js'
import { runSkillSpector } from './adapters/skillspector.js'
import type { CommandRunner } from './adapters/run.js'
import { aggregateVerdicts } from './aggregate.js'
import { referencedDocFiles } from './docs-context.js'
import { discover } from './discover.js'
import { applyRules, oversizedFinding } from './rules.js'
import { SEVERITY_RANK, type SourceStatus, type SupplyFinding, type SupplyItem, type SupplyReport } from './types.js'

function itemForFile(items: SupplyItem[], file: string): string {
  const order: SupplyItem['kind'][] = ['skill', 'mcp', 'npm', 'pypi', 'file', 'directory']
  for (const kind of order) {
    const hit = items.find(item => item.kind === kind && item.files.includes(file))
    if (hit) return hit.id
  }
  return items[0]?.id ?? 'directory:.'
}

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity
  }
  return best
}

export interface ScanSupplyOptions {
  /** Run optional local scanners. Default false so a scan stays offline. */
  external?: boolean
  runner?: CommandRunner
  pathEnv?: string
}

/** Scan a file or directory of agent supply-chain artifacts. Offline and deterministic for UltraProbe's own rules. */
export function scanSupply(inputPath: string, options: ScanSupplyOptions = {}): SupplyReport {
  const discovery = discover(inputPath)
  const referenced = referencedDocFiles(discovery.files)
  const findings: SupplyFinding[] = []
  for (const file of discovery.files) {
    const itemId = itemForFile(discovery.items, file.path)
    if (file.oversized || file.unscanned) findings.push(oversizedFinding(itemId, file.path, file.unscanned === true))
    if (!file.unscanned) {
      findings.push(...applyRules(itemId, file.path, file.text, { referenced: referenced.has(file.path.replace(/\\/g, '/')) }))
    }
  }

  const sources: SourceStatus[] = [{ source: 'ultraprobe', status: 'ran', version: VERSION }]
  const externalOutcomes: Array<{
    source: 'skillspector' | 'mcp-scanner' | 'atr'
    status: 'ran' | 'skipped' | 'error'
    itemVerdicts: Record<string, 'dangerous' | 'suspicious' | 'clean'>
  }> = []

  if (options.external === true) {
    const skill = runSkillSpector(inputPath, discovery.items, options.runner, options.pathEnv)
    sources.push({ source: 'skillspector', status: skill.status, note: skill.note, version: skill.version })
    findings.push(...skill.findings)
    externalOutcomes.push({ source: 'skillspector', status: skill.status, itemVerdicts: skill.itemVerdicts })

    const mcp = runMcpScanner(discovery.items, discovery.files, options.runner, options.pathEnv)
    sources.push({ source: 'mcp-scanner', status: mcp.status, note: mcp.note, version: mcp.version })
    findings.push(...mcp.findings)
    externalOutcomes.push({ source: 'mcp-scanner', status: mcp.status, itemVerdicts: mcp.itemVerdicts })

    const atr = runAtr(discovery.items, discovery.files, options.runner, options.pathEnv)
    sources.push({ source: 'atr', status: atr.status, note: atr.note, version: atr.version })
    findings.push(...atr.findings)
    externalOutcomes.push({ source: 'atr', status: atr.status, itemVerdicts: atr.itemVerdicts })
  }

  const verdicts = aggregateVerdicts(discovery.items, findings, externalOutcomes)
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
    items: discovery.items,
    findings,
    sources,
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
  return report.findings.filter(f => f.baselined !== true && SEVERITY_RANK[f.severity] >= min)
}

/** Fail the gate on finding severity or on an aggregated dangerous item. Baselined findings are ignored. */
export function supplyGateFailed(report: SupplyReport, failOn: Severity): boolean {
  if (findingsAtOrAbove(report, failOn).length > 0) return true
  if (SEVERITY_RANK[failOn] <= SEVERITY_RANK.high) {
    const dangerous = report.verdicts.some(v => {
      if (v.verdict !== 'dangerous') return false
      const itemFindings = report.findings.filter(f => f.itemId === v.itemId)
      if (itemFindings.length === 0) return true
      return itemFindings.some(f => f.baselined !== true && (f.severity === 'high' || f.severity === 'critical'))
    })
    if (dangerous) return true
  }
  return false
}

export function adapterFailed(report: SupplyReport): boolean {
  return report.sources.some(s => s.status === 'error')
}
