/**
 * ultraprobe — audit MCP client configs by reusing the path and package scanners.
 * Configured commands are never executed. Package downloads stay sequential.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { dirname, resolve } from 'node:path'
import { readFileSync, statSync } from 'node:fs'
import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import { scanPublishedPackage } from './package-scan.js'
import { defaultRegistryHttp, type RegistryHttp } from './registry.js'
import { scanSupply, supplyGateFailed } from './scan.js'
import {
  clientForConfigPath,
  discoverMcpConfigFiles,
  discoverProjectMcpConfigFiles,
  type DiscoverMcpConfigOptions,
  type McpConfigLocation,
} from './mcp-config-paths.js'
import {
  lineOfName,
  McpConfigParseError,
  readMcpConfigFile,
  type McpServerEntry,
} from './mcp-config-parse.js'
import { hygieneFindings, isBroadScanRoot } from './mcp-config-hygiene.js'
import { resolveMcpServer, type McpResolvedServer } from './mcp-config-resolve.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyReport } from './types.js'

function pathKind(path: string): 'file' | 'directory' | 'missing' {
  try {
    const st = statSync(path)
    if (st.isDirectory()) return 'directory'
    if (st.isFile()) return 'file'
    return 'missing'
  } catch {
    return 'missing'
  }
}

export const DEFAULT_MCP_SERVER_CAP = 25

export type McpServerStatus = 'scanned' | 'skipped' | 'failed'

export interface McpAuditedServer {
  name: string
  file: string
  client: string
  scope: string
  status: McpServerStatus
  reason?: string
  spec?: string
  path?: string
  highest?: Severity | null
}

export interface McpConfigAuditReport {
  version: string
  timestamp: string
  input: { path: string; mode: 'mcp-config' }
  configs: Array<{ client: string; label: string; path: string; servers: number; error?: string }>
  servers: McpAuditedServer[]
  findings: SupplyFinding[]
  summary: {
    configs: number
    servers: number
    scanned: number
    skipped: number
    failed: number
    findings: number
    dangerous: number
    highest: Severity | null
    capped: boolean
    baselined?: number
  }
  baseline?: { path: string; matched: number }
}

export interface AuditMcpConfigOptions {
  path?: string
  offline?: boolean
  maxServers?: number
  http?: RegistryHttp
  discover?: DiscoverMcpConfigOptions
  scanPath?: (path: string) => SupplyReport
  scanPackage?: (spec: string) => Promise<SupplyReport>
}

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const finding of findings) {
    if (!best || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[best]) best = finding.severity
  }
  return best
}

/** One in-flight registry request at a time, even if a caller forgets to await. */
export function serialRegistryHttp(inner: RegistryHttp): RegistryHttp {
  let chain: Promise<unknown> = Promise.resolve()
  return {
    get(url, timeoutMs) {
      const run = chain.then(() => inner.get(url, timeoutMs))
      chain = run.then(() => undefined, () => undefined)
      return run
    },
  }
}

function rewriteFindings(findings: SupplyFinding[], itemId: string, fileHint: string): SupplyFinding[] {
  return findings.map(finding => ({
    ...finding,
    itemId,
    evidence: {
      ...finding.evidence,
      file: finding.evidence.file || fileHint,
    },
  }))
}

function itemIdFor(entry: McpServerEntry): string {
  return `mcp-server:${entry.file}:${entry.name}`
}

function readConfigText(path: string): string {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return ''
  }
}

export async function auditMcpConfig(options: AuditMcpConfigOptions = {}): Promise<McpConfigAuditReport> {
  const cap = options.maxServers ?? DEFAULT_MCP_SERVER_CAP
  if (!Number.isInteger(cap) || cap < 1) {
    throw new Error(`Invalid --max-servers ${String(options.maxServers)}: expected an integer >= 1.`)
  }

  const cwd = options.discover?.cwd ?? process.cwd()
  const requested = options.path ? resolve(options.path) : undefined
  const requestedKind = requested ? pathKind(requested) : undefined
  if (requested && requestedKind === 'missing') {
    throw new McpConfigParseError(`MCP config not found: ${options.path}`)
  }
  const directoryRoot = requestedKind === 'directory'
  const locations: McpConfigLocation[] = !requested
    ? discoverMcpConfigFiles({ ...options.discover, cwd })
    : directoryRoot
      ? discoverProjectMcpConfigFiles(requested)
      : [{
        client: clientForConfigPath(requested) === 'unknown' ? 'claude-code' : clientForConfigPath(requested) as McpConfigLocation['client'],
        label: options.path!,
        path: requested,
        docs: '',
      }]

  if (requested && !directoryRoot && locations.length === 1) {
    try {
      readMcpConfigFile(locations[0].path, { cwd })
    } catch (err) {
      if (err instanceof McpConfigParseError && /not found/.test(err.message)) throw err
    }
  }

  const http = serialRegistryHttp(options.http ?? defaultRegistryHttp)
  const scanPath = options.scanPath ?? ((path: string) => scanSupply(path, { external: false }))
  const scanPackage = options.scanPackage ?? ((spec: string) => scanPublishedPackage(spec, { http, external: false }))

  const configs: McpConfigAuditReport['configs'] = []
  const servers: McpAuditedServer[] = []
  const findings: SupplyFinding[] = []
  let remaining = cap
  let capped = false

  for (const location of locations) {
    let parsed
    try {
      parsed = readMcpConfigFile(location.path, {
        cwd,
        client: location.client,
      })
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err)
      configs.push({
        client: location.client,
        label: location.label,
        path: location.path,
        servers: 0,
        error: message,
      })
      if (requested && !directoryRoot) throw err
      continue
    }

    configs.push({
      client: location.client,
      label: location.label,
      path: location.path,
      servers: parsed.servers.length,
    })

    const raw = readConfigText(location.path)
    for (const entry of parsed.servers) {
      if (remaining <= 0) {
        capped = true
        servers.push({
          name: entry.name,
          file: entry.file,
          client: entry.client,
          scope: entry.scope,
          status: 'skipped',
          reason: `server cap of ${cap} reached`,
        })
        continue
      }
      remaining--

      const itemId = itemIdFor(entry)
      const line = lineOfName(raw, entry.name)
      const resolved = resolveMcpServer(entry, { configDir: dirname(location.path), homedir: options.discover?.homedir })
      findings.push(...hygieneFindings(entry, {
        itemId,
        file: entry.file,
        line,
        homedir: options.discover?.homedir,
      }, resolved.kind === 'npm' || resolved.kind === 'pypi' ? resolved : undefined))

      const audited = await auditOne(entry, resolved, {
        offline: options.offline === true,
        scanPath,
        scanPackage,
        homedir: options.discover?.homedir,
      })
      servers.push(audited.server)
      findings.push(...rewriteFindings(audited.findings, itemId, entry.file))
    }
  }

  const scanned = servers.filter(s => s.status === 'scanned').length
  const skipped = servers.filter(s => s.status === 'skipped').length
  const failed = servers.filter(s => s.status === 'failed').length

  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: options.path ? resolve(options.path) : '--mcp-config', mode: 'mcp-config' },
    configs,
    servers,
    findings,
    summary: {
      configs: configs.length,
      servers: servers.length,
      scanned,
      skipped,
      failed,
      findings: findings.length,
      dangerous: new Set(findings.filter(f => f.severity === 'high' || f.severity === 'critical').map(f => f.itemId)).size,
      highest: highest(findings),
      capped,
    },
  }
}

async function auditOne(
  entry: McpServerEntry,
  resolved: McpResolvedServer,
  options: {
    offline: boolean
    scanPath: (path: string) => SupplyReport
    scanPackage: (spec: string) => Promise<SupplyReport>
    homedir?: string
  },
): Promise<{ server: McpAuditedServer; findings: SupplyFinding[] }> {
  const base = {
    name: entry.name,
    file: entry.file,
    client: entry.client,
    scope: entry.scope,
  }

  if (resolved.kind === 'skip') {
    return {
      server: { ...base, status: 'skipped', reason: resolved.reason },
      findings: [],
    }
  }

  if ((resolved.kind === 'npm' || resolved.kind === 'pypi') && options.offline) {
    return {
      server: {
        ...base,
        status: 'skipped',
        spec: resolved.spec,
        reason: 'offline: package entries are not downloaded',
      },
      findings: [],
    }
  }

  try {
    if (resolved.kind === 'local') {
      const path = resolved.path!
      if (isBroadScanRoot(path, options.homedir)) {
        return {
          server: {
            ...base,
            status: 'skipped',
            path,
            reason: 'local path is / or a home directory; not walked',
          },
          findings: [],
        }
      }
      const report = options.scanPath(path)
      return {
        server: {
          ...base,
          status: 'scanned',
          path,
          highest: report.summary.highest,
        },
        findings: report.findings,
      }
    }

    const report = await options.scanPackage(resolved.spec!)
    return {
      server: {
        ...base,
        status: 'scanned',
        spec: resolved.spec,
        highest: report.summary.highest,
      },
      findings: report.findings,
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return {
      server: {
        ...base,
        status: 'failed',
        spec: resolved.spec,
        path: resolved.path,
        reason: message,
      },
      findings: [],
    }
  }
}

export function mcpConfigGateFailed(report: McpConfigAuditReport, failOn: Severity): boolean {
  const fake: SupplyReport = {
    version: report.version,
    timestamp: report.timestamp,
    input: { path: report.input.path },
    items: [],
    findings: report.findings,
    sources: [],
    verdicts: [],
    summary: {
      items: report.summary.servers,
      findings: report.summary.findings,
      dangerous: report.summary.dangerous,
      highest: report.summary.highest,
    },
    baseline: report.baseline,
  }
  return supplyGateFailed(fake, failOn)
}
