/**
 * ultraprobe — local monitor scan
 * Prompt/skill/MCP text uses scanDefense. Supply JSON is ingested when present.
 * `ultraprobe supply` is spawned only when that command exists.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { scanDefense } from '../core/defense.js'
import { detectPii } from '../core/pii.js'
import { VERSION } from '../version.js'
import { parseDependencyFile } from './deps.js'
import { discoverMonitorFiles } from './discover.js'
import { ingestReport } from './ingest.js'
import { kevFindings, loadKevCatalog, matchKev } from './kev.js'
import { loadAtrIndex, matchAtr } from './atr.js'
import type { FetchLike } from './fetch.js'
import { fingerprintOf, type DependencyRef, type MonitorSnapshot, type NormalizedFinding } from './types.js'

function extractMcpText(text: string): string {
  try {
    const json = JSON.parse(text) as Record<string, unknown>
    const tools = Array.isArray(json.tools)
      ? json.tools
      : json.result && typeof json.result === 'object' && Array.isArray((json.result as { tools?: unknown }).tools)
        ? (json.result as { tools: unknown[] }).tools
        : []
    const descriptions = tools.flatMap(tool => {
      if (!tool || typeof tool !== 'object') return []
      const row = tool as { name?: string; description?: string }
      return [`${row.name ?? ''} ${row.description ?? ''}`.trim()]
    })
    if (descriptions.length > 0) return descriptions.join('\n')
  } catch {
    // plain text MCP config
  }
  return text
}

function scanTextFile(root: string, rel: string, kind: 'prompt' | 'skill' | 'mcp'): NormalizedFinding[] {
  const text = kind === 'mcp' ? extractMcpText(readFileSync(join(root, rel), 'utf-8')) : readFileSync(join(root, rel), 'utf-8')
  const defense = scanDefense(text)
  const findings: NormalizedFinding[] = []
  for (const check of defense.checks) {
    if (check.defended) continue
    findings.push({
      fingerprint: fingerprintOf(['scan', check.id, rel]),
      id: check.id,
      source: 'scan',
      severity: check.severity ?? 'medium',
      title: check.nameEn,
      path: rel,
      detail: check.evidence,
    })
  }
  for (const match of detectPii(text)) {
    findings.push({
      fingerprint: fingerprintOf(['scan', `pii-${match.type}`, rel, match.start]),
      id: `pii-${match.type}`,
      source: 'scan',
      severity: 'high',
      title: `PII: ${match.type}`,
      path: rel,
    })
  }
  return findings
}

function cliPath(): string {
  return fileURLToPath(new URL('../cli.js', import.meta.url))
}

/** Run `ultraprobe supply` when that command exists. Missing command is not an error. */
export function trySupplyScan(root: string): { findings: NormalizedFinding[]; note?: string } {
  const loader = process.execArgv.filter(a => !a.startsWith('--test'))
  const result = spawnSync(process.execPath, [...loader, cliPath(), 'supply', root, '-o', 'json', '--fail-on', 'low'], {
    encoding: 'utf-8',
    timeout: 60_000,
  })
  if (result.status === 2 && /Unknown command: supply/.test(result.stderr ?? '')) {
    return { findings: [], note: 'ultraprobe supply is not available in this build; supply JSON can still be passed with --from' }
  }
  if (result.status === 2) {
    return { findings: [], note: `supply scan skipped: ${(result.stderr || 'error').trim()}` }
  }
  try {
    return { findings: ingestReport(JSON.parse(result.stdout) as unknown) }
  } catch {
    return { findings: [], note: 'supply scan produced no JSON' }
  }
}

export interface RunMonitorOptions {
  root: string
  from?: unknown[]
  online?: boolean
  atr?: boolean
  fetchImpl?: FetchLike
}

export async function runMonitor(options: RunMonitorOptions): Promise<MonitorSnapshot> {
  const root = options.root
  const discovered = discoverMonitorFiles(root)
  const notes: string[] = []
  const findings: NormalizedFinding[] = []

  const scanned = new Set<string>()
  for (const rel of discovered.prompts) {
    findings.push(...scanTextFile(root, rel, 'prompt'))
    scanned.add(rel)
  }
  for (const rel of discovered.skills) {
    if (scanned.has(rel)) continue
    findings.push(...scanTextFile(root, rel, 'skill'))
    scanned.add(rel)
  }
  for (const rel of discovered.mcp) {
    findings.push(...scanTextFile(root, rel, 'mcp'))
  }

  const supply = trySupplyScan(root)
  findings.push(...supply.findings)
  if (supply.note) notes.push(supply.note)

  for (const report of options.from ?? []) findings.push(...ingestReport(report))

  const dependencies: DependencyRef[] = []
  for (const rel of discovered.manifests) {
    try {
      dependencies.push(...parseDependencyFile(join(root, rel)).map(dep => ({ ...dep, file: rel })))
    } catch (err) {
      notes.push(`Could not read ${rel}: ${err instanceof Error ? err.message : String(err)}`)
    }
  }

  const snapshot: MonitorSnapshot = {
    kind: 'ultraprobe-monitor',
    version: VERSION,
    timestamp: new Date().toISOString(),
    root,
    findings,
    dependencies,
    notes,
  }

  if (options.online) {
    const catalog = await loadKevCatalog(options.fetchImpl)
    const matches = matchKev(catalog, dependencies)
    snapshot.kev = {
      catalogVersion: catalog.catalogVersion,
      fetched: true,
      matches,
      note: 'KEV matches are heuristic: package name or CPE token compared with the catalog product. Versions are not confirmed.',
    }
    findings.push(...kevFindings(matches))
    if (options.atr) {
      const index = await loadAtrIndex(options.fetchImpl)
      const atrMatches = matchAtr(index, findings, matches.map(m => m.cveID))
      snapshot.atr = {
        fetched: true,
        matches: atrMatches,
        note: 'ATR matches are heuristic overlaps of OWASP codes or CVE ids, not a full ATR engine run.',
      }
    }
  } else if (options.atr) {
    throw new Error('--atr requires --online')
  } else {
    snapshot.kev = { fetched: false, matches: [], note: 'KEV feed not fetched (pass --online to enable).' }
    snapshot.atr = { fetched: false, matches: [], note: 'ATR index not fetched (pass --online --atr to enable).' }
  }

  snapshot.findings = findings
  return snapshot
}
