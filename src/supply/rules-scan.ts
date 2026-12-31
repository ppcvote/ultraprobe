/**
 * ultraprobe — scan agent instruction files before a coding agent obeys them
 * Reuses the offline supply rule engine. Never fetches includes.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { statSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import { aggregateVerdicts } from './aggregate.js'
import { applyRules, oversizedFinding } from './rules.js'
import { applyRulesFileChecks } from './rules-extra.js'
import { discoverAgentRules } from './rules-discover.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyItem, type SupplyReport } from './types.js'

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity
  }
  return best
}

/** Scan documented agent instruction files under `inputPath`. Offline and deterministic. */
export function scanAgentRules(inputPath: string): SupplyReport {
  const discovery = discoverAgentRules(inputPath)
  const absInput = resolve(inputPath)
  const scanRoot = statSync(absInput).isDirectory() ? absInput : dirname(absInput)
  const items: SupplyItem[] = discovery.files.map(file => ({
    id: `rules:${file.path}`,
    kind: 'rules',
    path: file.path,
    files: [file.path],
  }))
  const findings: SupplyFinding[] = []
  for (const file of discovery.files) {
    const itemId = `rules:${file.path}`
    if (file.oversized || file.unscanned) findings.push(oversizedFinding(itemId, file.path, file.unscanned === true))
    if (!file.unscanned) {
      findings.push(...applyRules(itemId, file.path, file.text, { agentLoaded: true }))
      findings.push(...applyRulesFileChecks(itemId, file.path, file.abs, scanRoot, file.text))
    }
  }

  const verdicts = aggregateVerdicts(items, findings, [])
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
    rules: { files: discovery.files.length },
    items,
    findings,
    sources: [{ source: 'ultraprobe', status: 'ran', version: VERSION }],
    verdicts,
    summary: {
      items: items.length,
      findings: findings.length,
      dangerous: verdicts.filter(v => v.verdict === 'dangerous').length,
      highest: highest(findings),
    },
  }
}
