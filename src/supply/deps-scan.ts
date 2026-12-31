/**
 * ultraprobe — scan only the npm / PyPI packages a change adds or bumps.
 * Reuses the published-package scanner. Never installs or executes packages.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { resolve } from 'node:path'
import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import {
  collectDeclaredDeps, depKey, scanIdentity, type DeclaredDep,
} from './deps-manifest.js'
import { readRefManifests, readWorkingManifests, resolveCompareRefs } from './deps-git.js'
import { scanPublishedPackage, type PackageSupplyReport } from './package-scan.js'
import type { RegistryHttp } from './registry.js'
import { typosquatFinding } from './typosquat.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyItem, type SupplyReport, type ItemVerdict } from './types.js'

export const DEFAULT_MAX_PACKAGES = 25

export interface DepsSkip {
  ecosystem: DeclaredDep['ecosystem']
  name: string
  spec: string
  reason: string
  file: string
}

export interface DepsFailure {
  ecosystem: DeclaredDep['ecosystem']
  name: string
  spec: string
  error: string
}

export interface DepsScanned {
  ecosystem: DeclaredDep['ecosystem']
  name: string
  version: string
  spec: string
  findings: number
  highest: Severity | null
}

export interface DepsScanInfo {
  base: string
  compare: string
  maxPackages: number
  scanned: DepsScanned[]
  skipped: DepsSkip[]
  failed: DepsFailure[]
}

export interface DepsSupplyReport extends SupplyReport {
  deps: DepsScanInfo
}

export interface ScanDepsOptions {
  cwd?: string
  base?: string
  maxPackages?: number
  offline?: boolean
  http?: RegistryHttp
  external?: boolean
}

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const finding of findings) {
    if (!best || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[best]) best = finding.severity
  }
  return best
}

function skipReason(dep: DeclaredDep): string | null {
  if (dep.skipReason) return dep.skipReason
  if (dep.skip === 'git') return 'git dependency'
  if (dep.skip === 'file') return 'file dependency'
  if (dep.skip === 'url') return 'url dependency'
  if (dep.skip === 'workspace') return 'workspace dependency'
  if (dep.skip === 'link') return 'link dependency'
  if (dep.skip === 'patch') return 'patch dependency'
  if (dep.skip === 'catalog') return 'catalog dependency'
  if (dep.skip === 'lockfile') return 'unsupported lockfile'
  if (dep.skip) return `${dep.skip} dependency`
  return null
}

function packageSpec(dep: DeclaredDep): string {
  if (dep.ecosystem === 'npm') {
    return dep.pinned ? `npm:${dep.name}@${dep.pinned}` : `npm:${dep.name}`
  }
  return dep.pinned ? `pypi:${dep.name}==${dep.pinned}` : `pypi:${dep.name}`
}

function versionsOf(deps: DeclaredDep[]): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>()
  for (const dep of deps) {
    const key = depKey(dep)
    const set = map.get(key) ?? new Set<string>()
    set.add(dep.pinned ?? dep.spec)
    map.set(key, set)
  }
  return map
}

export function diffDeclaredDeps(current: DeclaredDep[], base: DeclaredDep[]): {
  scan: DeclaredDep[]
  skipped: DepsSkip[]
} {
  const baseVersions = versionsOf(base.filter(dep => !dep.skip))
  const baseSkipped = new Set(base.filter(dep => dep.skip).map(dep => `${depKey(dep)}:${dep.spec}`))
  const scan: DeclaredDep[] = []
  const skipped: DepsSkip[] = []
  const seenScan = new Set<string>()
  const seenSkip = new Set<string>()

  for (const dep of current) {
    const reason = skipReason(dep)
    if (reason) {
      const id = `${depKey(dep)}:${dep.spec}`
      if (baseSkipped.has(id) || seenSkip.has(id)) continue
      seenSkip.add(id)
      skipped.push({ ecosystem: dep.ecosystem, name: dep.name, spec: dep.spec, reason, file: dep.file })
      continue
    }
    const key = depKey(dep)
    const version = dep.pinned ?? dep.spec
    const previous = baseVersions.get(key)
    const added = !previous
    const changed = previous !== undefined && !previous.has(version)
    if (!added && !changed) continue
    const id = scanIdentity(dep)
    if (seenScan.has(id)) continue
    seenScan.add(id)
    scan.push(dep)
  }
  return { scan, skipped }
}

function remapReport(report: PackageSupplyReport, spec: string): {
  items: SupplyItem[]
  findings: SupplyFinding[]
  verdicts: ItemVerdict[]
} {
  const prefix = `${spec}:`
  const items = report.items.map(item => ({
    ...item,
    id: `${prefix}${item.id}`,
    path: `${spec}/${item.path}`,
    files: item.files.map(file => `${spec}/${file}`),
  }))
  const findings = report.findings.map(finding => ({
    ...finding,
    itemId: `${prefix}${finding.itemId}`,
    evidence: { ...finding.evidence, file: `${spec}/${finding.evidence.file}` },
  }))
  const verdicts = report.verdicts.map(verdict => ({
    ...verdict,
    itemId: `${prefix}${verdict.itemId}`,
  }))
  return { items, findings, verdicts }
}

export async function scanDependencyDiff(options: ScanDepsOptions = {}): Promise<DepsSupplyReport> {
  if (options.offline === true) {
    throw new Error('ultraprobe supply --deps needs the network to download published packages. Re-run without --offline.')
  }
  const cwd = resolve(options.cwd ?? process.cwd())
  const maxPackages = options.maxPackages ?? DEFAULT_MAX_PACKAGES
  if (!Number.isInteger(maxPackages) || maxPackages < 1) {
    throw new Error(`Invalid --max-packages ${String(options.maxPackages)}: expected an integer >= 1.`)
  }

  const refs = resolveCompareRefs(cwd, options.base)
  const current = collectDeclaredDeps(readWorkingManifests(cwd))
  const previous = collectDeclaredDeps(readRefManifests(cwd, refs.baseRef))
  const diff = diffDeclaredDeps(current, previous)

  const skipped = [...diff.skipped]
  const toScan = diff.scan.slice(0, maxPackages)
  for (const extra of diff.scan.slice(maxPackages)) {
    skipped.push({
      ecosystem: extra.ecosystem,
      name: extra.name,
      spec: extra.pinned ?? extra.spec,
      reason: `max packages (${maxPackages})`,
      file: extra.file,
    })
  }

  const scanned: DepsScanned[] = []
  const failed: DepsFailure[] = []
  const items: SupplyItem[] = []
  const findings: SupplyFinding[] = []
  const verdicts: ItemVerdict[] = []

  for (const dep of toScan) {
    const spec = packageSpec(dep)
    try {
      const report = await scanPublishedPackage(spec, { http: options.http, external: options.external === true })
      const remapped = remapReport(report, spec)
      items.push(...remapped.items)
      findings.push(...remapped.findings)
      verdicts.push(...remapped.verdicts)
      scanned.push({
        ecosystem: dep.ecosystem,
        name: report.package.name,
        version: report.package.version,
        spec,
        findings: report.findings.length,
        highest: report.summary.highest,
      })
    } catch (err) {
      failed.push({
        ecosystem: dep.ecosystem,
        name: dep.name,
        spec,
        error: err instanceof Error ? err.message : String(err),
      })
      const item: SupplyItem = {
        id: spec,
        kind: dep.ecosystem,
        path: spec,
        files: [spec],
      }
      const lookalike = typosquatFinding(dep.ecosystem, dep.name, { items: [item], findings: [] })
      if (lookalike) {
        items.push(item)
        findings.push(lookalike)
        verdicts.push({
          itemId: spec,
          verdict: lookalike.severity === 'high' || lookalike.severity === 'critical' ? 'dangerous' : 'suspicious',
          sources: [{ source: 'ultraprobe', verdict: lookalike.severity === 'high' || lookalike.severity === 'critical' ? 'dangerous' : 'suspicious', findingCount: 1 }],
          agreed: true,
        })
      }
    }
  }

  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: cwd },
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
    deps: {
      base: refs.baseRef,
      compare: refs.compareLabel,
      maxPackages,
      scanned,
      skipped,
      failed,
    },
  }
}

export function depsScanFailed(report: DepsSupplyReport): boolean {
  return report.deps.failed.length > 0
}
