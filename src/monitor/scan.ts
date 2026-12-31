/**
 * ultraprobe — local monitor scan
 * Prompt/skill/MCP text uses scanDefense. Supply findings come from the in-process scanner.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { lstatSync, readFileSync, realpathSync } from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'
import { scanDefense } from '../core/defense.js'
import { detectPii } from '../core/pii.js'
import { scanSupply } from '../supply/scan.js'
import { VERSION } from '../version.js'
import { parseDependencyFile } from './deps.js'
import { discoverMonitorFiles } from './discover.js'
import { ingestReport } from './ingest.js'
import { kevFindings, loadKevCatalog, matchKev } from './kev.js'
import { loadAtrIndex, matchAtr } from './atr.js'
import type { FetchLike } from './fetch.js'
import { collectExcludes, isExcluded, isMonitorDocumentationPath } from './exclude.js'
import { redactExcerpt } from './redact.js'
import { fingerprintOf, type DependencyRef, type MonitorSnapshot, type NormalizedFinding } from './types.js'

function redactFinding(finding: NormalizedFinding): NormalizedFinding {
  if (!finding.detail) return finding
  return { ...finding, detail: redactExcerpt(finding.detail) }
}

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

function assertInsideRoot(root: string, rel: string): string {
  const full = join(root, rel)
  const stat = lstatSync(full)
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Refusing to read ${rel}: not a regular file inside the scan root`)
  }
  const rootReal = realpathSync(root)
  const real = realpathSync(full)
  const outside = relative(rootReal, real)
  // On Windows, a path on another drive is returned as an absolute path, not `..\`.
  if (outside === '..' || outside.startsWith(`..${sep}`) || isAbsolute(outside)) {
    throw new Error(`Refusing to read ${rel}: path resolves outside the scan root`)
  }
  return full
}

function scanTextFile(root: string, rel: string, kind: 'prompt' | 'skill' | 'mcp'): NormalizedFinding[] {
  const full = assertInsideRoot(root, rel)
  const text = kind === 'mcp' ? extractMcpText(readFileSync(full, 'utf-8')) : readFileSync(full, 'utf-8')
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

/** Run the supply scanner in process. Missing or non-JSON output is a monitor error. */
export function runSupplyScan(root: string, exclude: string[] = []): NormalizedFinding[] {
  let report: unknown
  try {
    report = scanSupply(root)
  } catch (err) {
    throw new Error(`supply scan failed: ${err instanceof Error ? err.message : String(err)}`)
  }
  if (!report || typeof report !== 'object' || !Array.isArray((report as { findings?: unknown }).findings)) {
    throw new Error('supply scan produced no JSON findings')
  }
  return ingestReport(report).filter(finding => {
    if (!finding.path) return true
    if (isExcluded(finding.path, exclude)) return false
    if (isMonitorDocumentationPath(finding.path)) return false
    return true
  })
}

export interface RunMonitorOptions {
  root: string
  from?: unknown[]
  online?: boolean
  atr?: boolean
  fetchImpl?: FetchLike
  exclude?: string[]
}

export async function runMonitor(options: RunMonitorOptions): Promise<MonitorSnapshot> {
  const root = options.root
  const exclude = collectExcludes(root, options.exclude ?? [])
  const discovered = discoverMonitorFiles(root, exclude)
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

  findings.push(...runSupplyScan(root, exclude))

  for (const report of options.from ?? []) findings.push(...ingestReport(report))

  const dependencies: DependencyRef[] = []
  for (const rel of discovered.manifests) {
    try {
      dependencies.push(...parseDependencyFile(assertInsideRoot(root, rel)).map(dep => ({ ...dep, file: rel })))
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

  snapshot.findings = findings.map(redactFinding)
  return snapshot
}
