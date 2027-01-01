/**
 * ultraprobe — run every applicable offline repo scanner in one pass.
 * Reuses the existing scanner functions. Does not duplicate rule logic.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { statSync } from 'node:fs'
import { basename, relative, resolve } from 'node:path'
import { VERSION } from '../version.js'
import { findingFingerprint } from '../baseline.js'
import type { Severity } from '../types.js'
import { aggregateVerdicts } from './aggregate.js'
import { scanDependencyDiff, DEFAULT_MAX_PACKAGES, type ScanDepsOptions } from './deps-scan.js'
import { scanDockerfiles } from './dockerfiles-scan.js'
import { discoverDockerfiles, isDockerfilePath } from './dockerfiles-discover.js'
import { scanPkgconfig } from './pkgconfig-scan.js'
import { discoverPkgconfigFiles, isPkgconfigFile } from './pkgconfig-discover.js'
import { auditMcpConfig, type McpConfigAuditReport } from './mcp-config-audit.js'
import { discoverProjectMcpConfigFiles } from './mcp-config-paths.js'
import { scanPrecommit } from './precommit-scan.js'
import { discoverPrecommitFiles, isPrecommitFile } from './precommit-discover.js'
import { scanAgentRules } from './rules-scan.js'
import { discoverAgentRules, isAgentInstructionFile } from './rules-discover.js'
import { scanWorkflows } from './workflows-scan.js'
import { discoverWorkflowFiles, isActionManifest, isWorkflowFile } from './workflows-discover.js'
import type { RegistryHttp } from './registry.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyItem, type SupplyReport } from './types.js'

export type AllScannerId = 'deps' | 'workflows' | 'dockerfiles' | 'precommit' | 'pkgconfig' | 'rules' | 'mcp-config'

export interface AllScannerStatus {
  id: AllScannerId
  status: 'ran' | 'skipped'
  reason?: string
  files?: number
  findings?: number
}

export interface ScanAllOptions {
  base?: string
  offline?: boolean
  maxPackages?: number
  http?: RegistryHttp
  /** Fingerprint cwd. Defaults to process.cwd(), matching `--baseline`. */
  cwd?: string
}

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const finding of findings) {
    if (!best || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[best]) best = finding.severity
  }
  return best
}

function pathKind(inputPath: string): 'file' | 'directory' {
  const abs = resolve(inputPath)
  let st
  try {
    st = statSync(abs)
  } catch {
    throw new Error(`Path not found: ${inputPath}`)
  }
  if (st.isDirectory()) return 'directory'
  if (st.isFile()) return 'file'
  throw new Error(`Not a file or directory: ${inputPath}`)
}

function posix(path: string): string {
  return path.replace(/\\/g, '/')
}

function isProjectMcpConfigFile(path: string): boolean {
  const norm = posix(path).toLowerCase()
  const name = basename(norm)
  if (name === '.mcp.json') return true
  if (norm.endsWith('/.cursor/mcp.json') || norm === '.cursor/mcp.json') return true
  if (norm.endsWith('/.vscode/mcp.json') || norm === '.vscode/mcp.json') return true
  return false
}

function countDiscover(
  kind: 'file' | 'directory',
  inputPath: string,
  fileMatch: (path: string) => boolean,
  discover: (path: string) => { files: unknown[] },
  missingReason: string,
): { run: boolean; files: number; reason?: string } {
  if (kind === 'file' && !fileMatch(inputPath) && !fileMatch(resolve(inputPath))) {
    return { run: false, files: 0, reason: missingReason }
  }
  try {
    const files = discover(inputPath).files.length
    if (files === 0) return { run: false, files: 0, reason: missingReason }
    return { run: true, files }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    if (/^Not a /.test(message)) return { run: false, files: 0, reason: missingReason }
    throw err
  }
}

/** Drop later findings that share the baseline fingerprint: rule + path + snippet hash. */
export function dedupeFindings(findings: SupplyFinding[], cwd = process.cwd()): SupplyFinding[] {
  const seen = new Set<string>()
  const kept: SupplyFinding[] = []
  for (const finding of findings) {
    const fingerprint = finding.fingerprint
      ?? findingFingerprint(finding.ruleId, finding.evidence.file, finding.evidence.snippet, cwd)
    if (seen.has(fingerprint)) continue
    seen.add(fingerprint)
    kept.push({ ...finding, fingerprint })
  }
  return kept
}

function reportPath(file: string, root: string): string {
  const rel = relative(root, resolve(root, file)).replace(/\\/g, '/')
  if (rel && rel !== '..' && !rel.startsWith('../')) return rel
  return file.replace(/\\/g, '/')
}

function mcpAuditToSupply(audit: McpConfigAuditReport, inputPath: string): SupplyReport {
  const abs = resolve(inputPath)
  const root = statSync(abs).isDirectory() ? abs : resolve(abs, '..')
  const items: SupplyItem[] = audit.servers.map(server => {
    const file = reportPath(server.file, root)
    return {
      id: `mcp-server:${file}:${server.name}`,
      kind: 'mcp' as const,
      path: file,
      files: [file],
    }
  })
  if (items.length === 0) {
    for (const config of audit.configs) {
      const file = reportPath(config.path, root)
      items.push({
        id: `mcp-config:${file}`,
        kind: 'mcp',
        path: file,
        files: [file],
      })
    }
  }
  const findings = audit.findings.map(finding => {
    const file = reportPath(finding.evidence.file, root)
    const item = items.find(entry => entry.path === file)
    return {
      ...finding,
      itemId: item?.id ?? finding.itemId,
      evidence: { ...finding.evidence, file },
    }
  })
  const verdicts = aggregateVerdicts(items, findings, [])
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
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

function mergeReports(
  inputPath: string,
  parts: SupplyReport[],
  scanners: AllScannerStatus[],
  extras: Pick<SupplyReport, 'deps' | 'rules' | 'workflows' | 'precommit' | 'dockerfiles' | 'pkgconfig'>,
  cwd: string,
): SupplyReport {
  const items: SupplyItem[] = []
  const seenItems = new Set<string>()
  const findings: SupplyFinding[] = []
  for (const part of parts) {
    for (const item of part.items) {
      if (seenItems.has(item.id)) continue
      seenItems.add(item.id)
      items.push(item)
    }
    findings.push(...part.findings)
  }
  const deduped = dedupeFindings(findings, cwd)
  const keptIds = new Set(deduped.map(finding => finding.itemId))
  const keptItems = items.filter(item => keptIds.has(item.id) || !findings.some(f => f.itemId === item.id))
  const verdicts = aggregateVerdicts(keptItems, deduped, [])
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
    ...extras,
    scanners,
    items: keptItems,
    findings: deduped,
    sources: [{ source: 'ultraprobe', status: 'ran', version: VERSION }],
    verdicts,
    summary: {
      items: keptItems.length,
      findings: deduped.length,
      dangerous: verdicts.filter(v => v.verdict === 'dangerous').length,
      highest: highest(deduped),
    },
  }
}

function ran(id: AllScannerId, files: number, findings: number): AllScannerStatus {
  return { id, status: 'ran', files, findings }
}

function skipped(id: AllScannerId, reason: string): AllScannerStatus {
  return { id, status: 'skipped', reason }
}

/**
 * Run every applicable offline repo scanner under `inputPath`.
 * `--deps` runs only when `base` is set and the scan is not offline.
 * MCP audit reads only repo-local `.mcp.json`, `.cursor/mcp.json`, and `.vscode/mcp.json`.
 */
export async function scanAll(inputPath: string, options: ScanAllOptions = {}): Promise<SupplyReport> {
  const kind = pathKind(inputPath)
  const cwd = options.cwd ?? process.cwd()
  const scanners: AllScannerStatus[] = []
  const parts: SupplyReport[] = []
  const extras: Pick<SupplyReport, 'deps' | 'rules' | 'workflows' | 'precommit' | 'dockerfiles' | 'pkgconfig'> = {}

  if (options.base === undefined) {
    scanners.push(skipped('deps', 'no --base git ref'))
  } else if (options.offline === true) {
    scanners.push(skipped('deps', '--offline disables the networked --deps scan'))
  } else if (kind !== 'directory') {
    scanners.push(skipped('deps', 'path is not a directory'))
  } else {
    const depsOptions: ScanDepsOptions = {
      cwd: resolve(inputPath),
      base: options.base,
      maxPackages: options.maxPackages ?? DEFAULT_MAX_PACKAGES,
      http: options.http,
      external: false,
    }
    const report = await scanDependencyDiff(depsOptions)
    parts.push(report)
    extras.deps = report.deps
    scanners.push(ran('deps', report.items.length, report.findings.length))
  }

  const workflows = countDiscover(
    kind,
    inputPath,
    path => isWorkflowFile(path) || isActionManifest(path),
    discoverWorkflowFiles,
    'no GitHub Actions workflow or composite action file',
  )
  if (workflows.run) {
    const report = scanWorkflows(inputPath, { base: options.base })
    parts.push(report)
    extras.workflows = report.workflows
    scanners.push(ran('workflows', workflows.files, report.findings.length))
  } else {
    scanners.push(skipped('workflows', workflows.reason ?? 'no GitHub Actions workflow or composite action file'))
  }

  const dockerfiles = countDiscover(
    kind,
    inputPath,
    isDockerfilePath,
    discoverDockerfiles,
    'no Dockerfile or Containerfile',
  )
  if (dockerfiles.run) {
    const report = scanDockerfiles(inputPath, { base: options.base })
    parts.push(report)
    extras.dockerfiles = report.dockerfiles
    scanners.push(ran('dockerfiles', dockerfiles.files, report.findings.length))
  } else {
    scanners.push(skipped('dockerfiles', dockerfiles.reason ?? 'no Dockerfile or Containerfile'))
  }

  const pkgconfig = countDiscover(
    kind,
    inputPath,
    isPkgconfigFile,
    discoverPkgconfigFiles,
    'no package-manager config file',
  )
  if (pkgconfig.run) {
    const report = scanPkgconfig(inputPath, { base: options.base })
    parts.push(report)
    extras.pkgconfig = report.pkgconfig
    scanners.push(ran('pkgconfig', pkgconfig.files, report.findings.length))
  } else {
    scanners.push(skipped('pkgconfig', pkgconfig.reason ?? 'no package-manager config file'))
  }

  const precommit = countDiscover(
    kind,
    inputPath,
    isPrecommitFile,
    discoverPrecommitFiles,
    'no pre-commit config or hooks file',
  )
  if (precommit.run) {
    const report = scanPrecommit(inputPath, { base: options.base })
    parts.push(report)
    extras.precommit = report.precommit
    scanners.push(ran('precommit', precommit.files, report.findings.length))
  } else {
    scanners.push(skipped('precommit', precommit.reason ?? 'no pre-commit config or hooks file'))
  }

  const rules = countDiscover(
    kind,
    inputPath,
    isAgentInstructionFile,
    discoverAgentRules,
    'no agent instruction file',
  )
  if (rules.run) {
    const report = scanAgentRules(inputPath)
    parts.push(report)
    extras.rules = report.rules
    scanners.push(ran('rules', rules.files, report.findings.length))
  } else {
    scanners.push(skipped('rules', rules.reason ?? 'no agent instruction file'))
  }

  let mcpFiles = 0
  if (kind === 'directory') {
    mcpFiles = discoverProjectMcpConfigFiles(resolve(inputPath)).length
  } else if (isProjectMcpConfigFile(inputPath) || isProjectMcpConfigFile(resolve(inputPath))) {
    mcpFiles = 1
  }
  if (mcpFiles > 0) {
    const audit = await auditMcpConfig({
      path: inputPath,
      offline: true,
      discover: { cwd: resolve(kind === 'directory' ? inputPath : resolve(inputPath, '..')) },
    })
    const report = mcpAuditToSupply(audit, inputPath)
    parts.push(report)
    scanners.push(ran('mcp-config', mcpFiles, report.findings.length))
  } else {
    scanners.push(skipped('mcp-config', 'no repo-local .mcp.json, .cursor/mcp.json, or .vscode/mcp.json'))
  }

  return mergeReports(inputPath, parts, scanners, extras, cwd)
}
