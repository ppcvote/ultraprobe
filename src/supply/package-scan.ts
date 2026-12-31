/**
 * ultraprobe — download a published npm or PyPI package, extract it safely,
 * and run the offline supply scan. Never installs or executes the package.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { aggregateVerdicts } from './aggregate.js'
import { extractArchive } from './extract.js'
import { parsePackageSpec } from './package-spec.js'
import {
  defaultRegistryHttp, downloadArchive, resolvePackage, verifyIntegrity,
  type RegistryHttp,
} from './registry.js'
import { scanSupply } from './scan.js'
import { typosquatFinding } from './typosquat.js'
import type { PackageScanInfo, SupplyFinding, SupplyReport } from './types.js'
import { SEVERITY_RANK } from './types.js'
import type { Severity } from '../types.js'

export interface PackageSupplyReport extends SupplyReport {
  package: PackageScanInfo
}

export interface ScanPackageOptions {
  http?: RegistryHttp
  external?: boolean
}

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'] as const

function walkFiles(dir: string, acc: string[]): void {
  let entries
  try {
    entries = readdirSync(dir, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    const abs = join(dir, entry.name)
    if (entry.isSymbolicLink()) continue
    if (entry.isDirectory()) {
      walkFiles(abs, acc)
      continue
    }
    if (entry.isFile()) acc.push(abs)
  }
}

function itemIdFor(report: SupplyReport, file: string): string {
  const hit = report.items.find(item => item.files.includes(file) || item.path === file)
  return hit?.id ?? report.items[0]?.id ?? 'directory:.'
}

function lifecycleFindings(root: string, report: SupplyReport): SupplyFinding[] {
  const findings: SupplyFinding[] = []
  const files: string[] = []
  walkFiles(root, files)
  for (const abs of files) {
    const name = basename(abs)
    const rel = abs.slice(root.length).replace(/^[/\\]/, '').split('\\').join('/')
    if (name === 'package.json') {
      let text = ''
      try {
        text = readFileSync(abs, 'utf8')
      } catch {
        continue
      }
      try {
        const pkg = JSON.parse(text) as { scripts?: Record<string, unknown> }
        const scripts = pkg.scripts ?? {}
        for (const hook of LIFECYCLE) {
          const cmd = scripts[hook]
          if (typeof cmd !== 'string' || cmd.trim() === '') continue
          const line = text.split(/\r?\n/).findIndex(l => l.includes(`"${hook}"`)) + 1
          findings.push({
            ruleId: 'supply-package-lifecycle',
            severity: 'medium',
            source: 'ultraprobe',
            title: { en: 'Package lifecycle script', zhTW: '套件生命週期腳本' },
            description: {
              en: 'package.json declares an install lifecycle script. npm would run it on install. UltraProbe does not run it.',
              zhTW: 'package.json 宣告了安裝生命週期腳本。npm 安裝時會執行它。UltraProbe 不會執行。',
            },
            evidence: { file: rel, line: line || 1, snippet: `${hook}: ${cmd}`.slice(0, 200) },
            itemId: itemIdFor(report, rel),
          })
        }
      } catch {
        // Invalid JSON is left to the existing file rules.
      }
    }
    if (name === 'setup.py') {
      findings.push({
        ruleId: 'supply-package-setup-py',
        severity: 'low',
        source: 'ultraprobe',
        title: { en: 'Package ships setup.py', zhTW: '套件含有 setup.py' },
        description: {
          en: 'setup.py can run code at install time. UltraProbe reads the file and does not execute it.',
          zhTW: 'setup.py 可能在安裝時執行程式。UltraProbe 只讀檔，不會執行。',
        },
        evidence: { file: rel, line: 1, snippet: 'setup.py present' },
        itemId: itemIdFor(report, rel),
      })
    }
  }
  return findings
}

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity
  }
  return best
}

function verdictFromFindings(findings: SupplyFinding[]): 'dangerous' | 'suspicious' | 'clean' {
  if (findings.some(f => f.severity === 'critical' || f.severity === 'high')) return 'dangerous'
  if (findings.length > 0) return 'suspicious'
  return 'clean'
}

function attachFindings(report: SupplyReport, extra: SupplyFinding[]): SupplyReport {
  if (extra.length === 0) return report
  const findings = [...report.findings, ...extra]
  const verdicts = report.sources.some(s => s.source !== 'ultraprobe')
    ? report.verdicts.map(item => {
      const own = findings.filter(f => f.itemId === item.itemId && f.source === 'ultraprobe')
      const sources = item.sources.map(source => source.source === 'ultraprobe'
        ? { ...source, verdict: verdictFromFindings(own), findingCount: own.length }
        : source)
      const active = sources.filter(s => s.verdict !== 'skipped' && s.verdict !== 'error')
      const verdict = active.some(s => s.verdict === 'dangerous')
        ? 'dangerous' as const
        : active.some(s => s.verdict === 'suspicious')
          ? 'suspicious' as const
          : 'clean' as const
      const agreed = active.length <= 1 || active.every(s => s.verdict === active[0].verdict)
      return { ...item, sources, verdict, agreed }
    })
    : aggregateVerdicts(report.items, findings, [])
  return {
    ...report,
    findings,
    verdicts,
    summary: {
      items: report.items.length,
      findings: findings.length,
      dangerous: verdicts.filter(v => v.verdict === 'dangerous').length,
      highest: highest(findings),
    },
  }
}

function scanRoot(extracted: string): string {
  const names = readdirSync(extracted)
  if (names.length === 1) {
    const only = join(extracted, names[0])
    try {
      if (statSync(only).isDirectory()) return only
    } catch {
      return extracted
    }
  }
  return extracted
}

/** Resolve, download, verify, extract, and scan a published package. */
export async function scanPublishedPackage(specText: string, options: ScanPackageOptions = {}): Promise<PackageSupplyReport> {
  const spec = parsePackageSpec(specText)
  const http = options.http ?? defaultRegistryHttp
  const resolved = await resolvePackage(spec, http)
  const archive = await downloadArchive(resolved, http)
  const integrity = verifyIntegrity(archive, resolved)
  if (!integrity.ok) {
    throw new Error(`Integrity check failed for ${resolved.name}@${resolved.version}: ${resolved.algorithm} mismatch.`)
  }

  const temp = mkdtempSync(join(tmpdir(), 'ultraprobe-pkg-'))
  try {
    extractArchive(archive, temp, resolved.filename)
    const root = scanRoot(temp)
    const scanned = scanSupply(root, { external: options.external === true })
    const extra = lifecycleFindings(root, scanned)
    const lookalike = typosquatFinding(resolved.ecosystem, resolved.name, scanned, extra)
    const report = attachFindings(scanned, lookalike ? [...extra, lookalike] : extra)
    return {
      ...report,
      input: { path: spec.raw },
      package: {
        ecosystem: resolved.ecosystem,
        name: resolved.name,
        version: resolved.version,
        filename: resolved.filename,
        integrity,
      },
    }
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}
