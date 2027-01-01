/**
 * ultraprobe mcp — read-only scan tools.
 * Prompt defense, offline supply scan, rules scan, workflow pin scan, pre-commit scan, Dockerfile scan, MCP config audit,
 * published-package scan, dependency-diff scan, and risk score.
 * No --explain, no external adapters, no execution of scanned content.
 * scan_package and scan_deps use the network. audit_mcp_config downloads packages only
 * when the server is not --offline and the caller sets download_packages.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { dirname, isAbsolute, resolve } from 'node:path'
import { scanDefense } from '../core/defense.js'
import { computeScore } from '../score/formula.js'
import { ingestJson } from '../score/ingest.js'
import { sha256Hex } from '../score/hash.js'
import { scanSupply } from '../supply/scan.js'
import { scanPublishedPackage } from '../supply/package-scan.js'
import { scanAgentRules } from '../supply/rules-scan.js'
import { scanWorkflows } from '../supply/workflows-scan.js'
import { scanPrecommit } from '../supply/precommit-scan.js'
import { scanDockerfiles } from '../supply/dockerfiles-scan.js'
import { scanPkgconfig } from '../supply/pkgconfig-scan.js'
import { scanAll } from '../supply/all-scan.js'
import { redactSecrets } from '../supply/rules.js'
import { assertSafeGitRef, runGit } from '../supply/deps-git.js'
import { scanDependencyDiff, type DepsSupplyReport } from '../supply/deps-scan.js'
import {
  auditMcpConfig,
  type McpConfigAuditReport,
} from '../supply/mcp-config-audit.js'
import { isKnownMcpConfigPath } from '../supply/mcp-config-paths.js'
import type { RegistryHttp } from '../supply/registry.js'
import { HARD_FILE_BYTES, MAX_FILE_BYTES } from '../supply/discover.js'
import type { DefenseResult } from '../types.js'
import type { ScoreReport } from '../score/types.js'
import type { SupplyFinding, SupplyReport } from '../supply/types.js'
import {
  McpPathError, assertReadableJsonFile, assertScanLimits, pathIsInsideRoot, resolveInsideRoot,
} from './paths.js'
import {
  applyMcpBaseline,
  applyScanBaseline,
  applySupplyBaseline,
  loadBaselineFile,
  resolveBaselinePath,
} from '../baseline.js'
import type { ScanReport } from '../types.js'
import { VERSION } from '../version.js'

export const MAX_PROMPT_BYTES = MAX_FILE_BYTES
export const MAX_SCORE_JSON_BYTES = HARD_FILE_BYTES

export interface McpToolContext {
  rootReal: string
  cwd: string
  offline?: boolean
  registryHttp?: RegistryHttp
}

export interface McpToolSuccess {
  summary: string
  structured: Record<string, unknown>
}

export class McpToolError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'McpToolError'
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function refuseBaselineWrite(rec: Record<string, unknown> | null): void {
  if (!rec) return
  if (rec.update_baseline !== undefined || rec['update-baseline'] !== undefined) {
    throw new McpToolError('MCP tools never write a baseline file.')
  }
}

function mcpBaselinePath(rec: Record<string, unknown> | null, ctx: McpToolContext): string | undefined {
  refuseBaselineWrite(rec)
  if (rec?.baseline !== undefined) {
    if (typeof rec.baseline !== 'string' || rec.baseline.trim() === '') {
      throw new McpToolError('baseline must be a path string inside the allowed root.')
    }
    try {
      return resolveInsideRoot(rec.baseline, ctx.rootReal, ctx.cwd)
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  return resolveBaselinePath(undefined, ctx.rootReal)
}

function applyMcpSupplyBaseline(report: SupplyReport, rec: Record<string, unknown> | null, ctx: McpToolContext): SupplyReport {
  const path = mcpBaselinePath(rec, ctx)
  if (!path) return report
  applySupplyBaseline(report, loadBaselineFile(path), path, ctx.rootReal)
  return report
}

function byteLength(text: string): number {
  return Buffer.byteLength(text, 'utf8')
}

function promptSummary(result: DefenseResult): string {
  return `Prompt defense ${result.score}/100 (${result.grade}), coverage ${result.coverage}. Missing ${result.undefended.length} of ${result.checks.length} vectors.`
}

function supplySummary(report: SupplyReport): string {
  const highest = report.summary.highest ?? 'none'
  return `Supply scan: ${report.summary.items} item(s), ${report.summary.findings} finding(s), highest ${highest}, dangerous ${report.summary.dangerous}.`
}

function packageSummary(report: SupplyReport): string {
  const pkg = report.package
  const integrity = pkg?.integrity.ok ? 'ok' : 'failed'
  const highest = report.summary.highest ?? 'none'
  const label = pkg ? `${pkg.ecosystem}:${pkg.name}@${pkg.version}` : 'package'
  return `Package scan ${label}: integrity ${integrity}, ${report.summary.findings} finding(s), highest ${highest}, dangerous ${report.summary.dangerous}.`
}

function scoreSummary(report: ScoreReport): string {
  return `Risk score ${report.score}/100 (${report.grade}).`
}

function rulesSummary(report: SupplyReport): string {
  const highest = report.summary.highest ?? 'none'
  const files = report.rules?.files ?? report.summary.items
  return `Rules scan: ${files} instruction file(s), ${report.summary.findings} finding(s), highest ${highest}, dangerous ${report.summary.dangerous}.`
}

function workflowsSummary(report: SupplyReport): string {
  const highest = report.summary.highest ?? 'none'
  const files = report.workflows?.files ?? report.summary.items
  return `Workflow scan: ${files} workflow file(s), ${report.summary.findings} finding(s), highest ${highest}, dangerous ${report.summary.dangerous}.`
}

function precommitSummary(report: SupplyReport): string {
  const highest = report.summary.highest ?? 'none'
  const files = report.precommit?.files ?? report.summary.items
  return `Pre-commit scan: ${files} pre-commit file(s), ${report.summary.findings} finding(s), highest ${highest}, dangerous ${report.summary.dangerous}.`
}

function dockerfilesSummary(report: SupplyReport): string {
  const highest = report.summary.highest ?? 'none'
  const files = report.dockerfiles?.files ?? report.summary.items
  return `Dockerfile scan: ${files} Dockerfile(s), ${report.summary.findings} finding(s), highest ${highest}, dangerous ${report.summary.dangerous}.`
}

function pkgconfigSummary(report: SupplyReport): string {
  const highest = report.summary.highest ?? 'none'
  const files = report.pkgconfig?.files ?? report.summary.items
  return `Package-manager config scan: ${files} config file(s), ${report.summary.findings} finding(s), highest ${highest}, dangerous ${report.summary.dangerous}.`
}

function allSummary(report: SupplyReport): string {
  const highest = report.summary.highest ?? 'none'
  const ran = report.scanners?.filter(scanner => scanner.status === 'ran').length ?? 0
  const skipped = report.scanners?.filter(scanner => scanner.status === 'skipped').length ?? 0
  return `All-scanner scan: ${ran} ran, ${skipped} skipped, ${report.summary.findings} finding(s), highest ${highest}, dangerous ${report.summary.dangerous}.`
}

function auditSummary(report: McpConfigAuditReport): string {
  const highest = report.summary.highest ?? 'none'
  return `MCP config audit: ${report.summary.servers} server(s), scanned ${report.summary.scanned}, skipped ${report.summary.skipped}, ${report.summary.findings} finding(s), highest ${highest}.`
}

function depsSummary(report: DepsSupplyReport): string {
  const highest = report.summary.highest ?? 'none'
  return `Dependency scan: scanned ${report.deps.scanned.length}, skipped ${report.deps.skipped.length}, failed ${report.deps.failed.length}, ${report.summary.findings} finding(s), highest ${highest}.`
}

function redactFinding(finding: SupplyFinding): SupplyFinding {
  return {
    ...finding,
    evidence: {
      ...finding.evidence,
      file: redactSecrets(finding.evidence.file),
      snippet: redactSecrets(finding.evidence.snippet),
    },
  }
}

/** Reuse supply snippet redaction so MCP dependency-scan output never copies a secret value. */
export function redactDepsReport(report: DepsSupplyReport): DepsSupplyReport {
  return {
    ...report,
    findings: report.findings.map(redactFinding),
    deps: {
      ...report.deps,
      skipped: report.deps.skipped.map(item => ({
        ...item,
        spec: redactSecrets(item.spec),
        reason: redactSecrets(item.reason),
        file: redactSecrets(item.file),
      })),
      failed: report.deps.failed.map(item => ({
        ...item,
        spec: redactSecrets(item.spec),
        error: redactSecrets(item.error),
      })),
    },
  }
}

/** Reuse supply snippet redaction so MCP audit output never copies a secret value. */
export function redactMcpAuditReport(report: McpConfigAuditReport): McpConfigAuditReport {
  return {
    ...report,
    configs: report.configs.map(config => ({
      ...config,
      error: config.error ? redactSecrets(config.error) : config.error,
    })),
    servers: report.servers.map(server => ({
      ...server,
      reason: server.reason ? redactSecrets(server.reason) : server.reason,
    })),
    findings: report.findings.map(redactFinding),
  }
}

function resolveAuditConfigPath(inputPath: string, ctx: McpToolContext): string {
  if (typeof inputPath !== 'string' || inputPath.trim() === '') {
    throw new McpPathError('Path is required.')
  }
  if (inputPath.includes('\0')) throw new McpPathError('Path contains a NUL byte.')
  const unresolved = isAbsolute(inputPath) ? resolve(inputPath) : resolve(ctx.cwd, inputPath)
  if (!existsSync(unresolved)) throw new McpPathError(`Path not found: ${inputPath}`)
  let real: string
  try {
    real = realpathSync(unresolved)
  } catch {
    throw new McpPathError(`Cannot resolve path: ${inputPath}`)
  }
  if (pathIsInsideRoot(ctx.rootReal, real)) return real
  if (isKnownMcpConfigPath(real, { cwd: ctx.rootReal, homedir: undefined })) return real
  throw new McpPathError(`Path is outside the allowed root: ${inputPath}`)
}

export function scanPromptTool(args: unknown, ctx?: McpToolContext): McpToolSuccess {
  const rec = asRecord(args)
  if (!rec || typeof rec.text !== 'string') {
    throw new McpToolError('scan_prompt needs a string argument "text".')
  }
  if (byteLength(rec.text) > MAX_PROMPT_BYTES) {
    throw new McpToolError(`Prompt text exceeds the ${MAX_PROMPT_BYTES} byte limit.`)
  }
  refuseBaselineWrite(rec)
  const result = scanDefense(rec.text)
  if (ctx && (rec.baseline !== undefined || resolveBaselinePath(undefined, ctx.rootReal))) {
    const report: ScanReport = {
      version: VERSION,
      timestamp: new Date().toISOString(),
      input: { source: 'prompt', length: rec.text.length },
      defense: result,
      pii: { found: 0, types: {}, matches: [] },
      score: result.score,
      grade: result.grade,
      pass: result.score >= 60,
    }
    const path = mcpBaselinePath(rec, ctx)
    if (path) applyScanBaseline(report, loadBaselineFile(path), path, ctx.rootReal)
    return {
      summary: `${promptSummary(result)}${report.baseline ? ` Baselined ${report.baseline.matched}.` : ''}`,
      structured: { ...result, baseline: report.baseline, pass: report.pass } as unknown as Record<string, unknown>,
    }
  }
  return { summary: promptSummary(result), structured: result as unknown as Record<string, unknown> }
}

function assertGitRootInsideAllowed(cwd: string, ctx: McpToolContext, tool = 'scan_deps'): void {
  const inside = runGit(cwd, ['rev-parse', '--is-inside-work-tree'])
  if (inside.code !== 0 || inside.stdout.trim() !== 'true') {
    throw new McpToolError(`${tool} needs a git repository inside the allowed root.`)
  }
  // --show-cdup stays relative, so Windows short names and slash styles from
  // --show-toplevel cannot make a repo root look like it sits outside --root.
  const cdup = runGit(cwd, ['rev-parse', '--show-cdup'])
  if (cdup.code !== 0) {
    throw new McpToolError(`${tool} needs a git repository inside the allowed root.`)
  }
  const rel = cdup.stdout.trim()
  let gitRoot: string
  try {
    gitRoot = realpathSync(rel === '' ? cwd : resolve(cwd, rel))
  } catch {
    throw new McpToolError('Cannot resolve the git repository root.')
  }
  if (!pathIsInsideRoot(ctx.rootReal, gitRoot)) {
    throw new McpToolError('Git repository is outside the allowed root.')
  }
}

export async function scanDepsTool(args: unknown, ctx: McpToolContext): Promise<McpToolSuccess> {
  if (ctx.offline) {
    throw new McpToolError('scan_deps is disabled because the server was started with --offline.')
  }
  const rec = asRecord(args) ?? {}
  const path = rec.path === undefined ? '.' : rec.path
  if (typeof path !== 'string') {
    throw new McpToolError('scan_deps "path" must be a string when it is set.')
  }
  if (rec.base !== undefined && typeof rec.base !== 'string') {
    throw new McpToolError('scan_deps "base" must be a string when it is set.')
  }
  if (typeof rec.base === 'string') {
    try {
      assertSafeGitRef(rec.base)
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }

  let real: string
  try {
    real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  let st
  try {
    st = statSync(real)
  } catch {
    throw new McpToolError(`Cannot stat path: ${path}`)
  }
  if (!st.isDirectory()) {
    throw new McpToolError('scan_deps "path" must be a directory inside the allowed root.')
  }
  try {
    assertGitRootInsideAllowed(real, ctx)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }

  try {
    const report = await scanDependencyDiff({
      cwd: real,
      base: typeof rec.base === 'string' ? rec.base : undefined,
      http: ctx.registryHttp,
      external: false,
    })
    applyMcpSupplyBaseline(report, rec, ctx)
    const redacted = redactDepsReport(report)
    return { summary: depsSummary(redacted), structured: redacted as unknown as Record<string, unknown> }
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
}

export async function scanPackageTool(args: unknown, ctx: McpToolContext): Promise<McpToolSuccess> {
  if (ctx.offline) {
    throw new McpToolError('scan_package is disabled because the server was started with --offline.')
  }
  const rec = asRecord(args)
  if (!rec || typeof rec.spec !== 'string') {
    throw new McpToolError('scan_package needs a string argument "spec" (npm:<name>[@version] or pypi:<name>[==version]).')
  }
  try {
    const report = await scanPublishedPackage(rec.spec, { http: ctx.registryHttp, external: false })
    applyMcpSupplyBaseline(report, rec, ctx)
    return { summary: packageSummary(report), structured: report as unknown as Record<string, unknown> }
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
}

export function scanSupplyTool(args: unknown, ctx: McpToolContext): McpToolSuccess {
  const rec = asRecord(args)
  if (!rec || typeof rec.path !== 'string') {
    throw new McpToolError('scan_supply needs a string argument "path".')
  }
  let real: string
  try {
    real = resolveInsideRoot(rec.path, ctx.rootReal, ctx.cwd)
    assertScanLimits(real)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  // Offline only: never pass external:true, never call --explain.
  const report = applyMcpSupplyBaseline(scanSupply(real, { external: false }), rec, ctx)
  return { summary: supplySummary(report), structured: report as unknown as Record<string, unknown> }
}

export function scanRulesTool(args: unknown, ctx: McpToolContext): McpToolSuccess {
  const rec = asRecord(args) ?? {}
  const path = rec.path === undefined ? '.' : rec.path
  if (typeof path !== 'string') {
    throw new McpToolError('scan_rules "path" must be a string when it is set.')
  }
  let real: string
  try {
    real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
    assertScanLimits(real)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  const report = applyMcpSupplyBaseline(scanAgentRules(real), rec, ctx)
  return { summary: rulesSummary(report), structured: report as unknown as Record<string, unknown> }
}

export function scanWorkflowsTool(args: unknown, ctx: McpToolContext): McpToolSuccess {
  const rec = asRecord(args) ?? {}
  const path = rec.path === undefined ? '.' : rec.path
  if (typeof path !== 'string') {
    throw new McpToolError('scan_workflows "path" must be a string when it is set.')
  }
  if (rec.base !== undefined && typeof rec.base !== 'string') {
    throw new McpToolError('scan_workflows "base" must be a string when it is set.')
  }
  if (typeof rec.base === 'string') {
    try {
      assertSafeGitRef(rec.base)
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  let real: string
  try {
    real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
    assertScanLimits(real)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  if (typeof rec.base === 'string') {
    try {
      const st = statSync(real)
      assertGitRootInsideAllowed(st.isDirectory() ? real : dirname(real), ctx, 'scan_workflows')
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  try {
    const report = applyMcpSupplyBaseline(scanWorkflows(real, {
      base: typeof rec.base === 'string' ? rec.base : undefined,
    }), rec, ctx)
    return { summary: workflowsSummary(report), structured: report as unknown as Record<string, unknown> }
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
}

export function scanPrecommitTool(args: unknown, ctx: McpToolContext): McpToolSuccess {
  const rec = asRecord(args) ?? {}
  const path = rec.path === undefined ? '.' : rec.path
  if (typeof path !== 'string') {
    throw new McpToolError('scan_precommit "path" must be a string when it is set.')
  }
  if (rec.base !== undefined && typeof rec.base !== 'string') {
    throw new McpToolError('scan_precommit "base" must be a string when it is set.')
  }
  if (typeof rec.base === 'string') {
    try {
      assertSafeGitRef(rec.base)
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  let real: string
  try {
    real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
    assertScanLimits(real)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  if (typeof rec.base === 'string') {
    try {
      const st = statSync(real)
      assertGitRootInsideAllowed(st.isDirectory() ? real : dirname(real), ctx, 'scan_precommit')
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  try {
    const report = applyMcpSupplyBaseline(scanPrecommit(real, {
      base: typeof rec.base === 'string' ? rec.base : undefined,
    }), rec, ctx)
    return { summary: precommitSummary(report), structured: report as unknown as Record<string, unknown> }
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
}

export function scanDockerfilesTool(args: unknown, ctx: McpToolContext): McpToolSuccess {
  const rec = asRecord(args) ?? {}
  const path = rec.path === undefined ? '.' : rec.path
  if (typeof path !== 'string') {
    throw new McpToolError('scan_dockerfiles "path" must be a string when it is set.')
  }
  if (rec.base !== undefined && typeof rec.base !== 'string') {
    throw new McpToolError('scan_dockerfiles "base" must be a string when it is set.')
  }
  if (typeof rec.base === 'string') {
    try {
      assertSafeGitRef(rec.base)
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  let real: string
  try {
    real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
    assertScanLimits(real)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  if (typeof rec.base === 'string') {
    try {
      const st = statSync(real)
      assertGitRootInsideAllowed(st.isDirectory() ? real : dirname(real), ctx, 'scan_dockerfiles')
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  try {
    const report = applyMcpSupplyBaseline(scanDockerfiles(real, {
      base: typeof rec.base === 'string' ? rec.base : undefined,
    }), rec, ctx)
    return { summary: dockerfilesSummary(report), structured: report as unknown as Record<string, unknown> }
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
}

export function scanPkgconfigTool(args: unknown, ctx: McpToolContext): McpToolSuccess {
  const rec = asRecord(args) ?? {}
  const path = rec.path === undefined ? '.' : rec.path
  if (typeof path !== 'string') {
    throw new McpToolError('scan_pkgconfig "path" must be a string when it is set.')
  }
  if (rec.base !== undefined && typeof rec.base !== 'string') {
    throw new McpToolError('scan_pkgconfig "base" must be a string when it is set.')
  }
  if (typeof rec.base === 'string') {
    try {
      assertSafeGitRef(rec.base)
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  let real: string
  try {
    real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
    assertScanLimits(real)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  if (typeof rec.base === 'string') {
    try {
      const st = statSync(real)
      assertGitRootInsideAllowed(st.isDirectory() ? real : dirname(real), ctx, 'scan_pkgconfig')
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  try {
    const report = applyMcpSupplyBaseline(scanPkgconfig(real, {
      base: typeof rec.base === 'string' ? rec.base : undefined,
    }), rec, ctx)
    const redacted: SupplyReport = {
      ...report,
      findings: report.findings.map(redactFinding),
    }
    return { summary: pkgconfigSummary(redacted), structured: redacted as unknown as Record<string, unknown> }
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
}

export async function scanAllTool(args: unknown, ctx: McpToolContext): Promise<McpToolSuccess> {
  const rec = asRecord(args) ?? {}
  const path = rec.path === undefined ? '.' : rec.path
  if (typeof path !== 'string') {
    throw new McpToolError('scan_all "path" must be a string when it is set.')
  }
  if (rec.base !== undefined && typeof rec.base !== 'string') {
    throw new McpToolError('scan_all "base" must be a string when it is set.')
  }
  if (typeof rec.base === 'string') {
    try {
      assertSafeGitRef(rec.base)
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  let real: string
  try {
    real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
    assertScanLimits(real)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  if (typeof rec.base === 'string') {
    try {
      const st = statSync(real)
      assertGitRootInsideAllowed(st.isDirectory() ? real : dirname(real), ctx, 'scan_all')
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }
  try {
    const report = await scanAll(real, {
      base: typeof rec.base === 'string' ? rec.base : undefined,
      offline: ctx.offline === true,
      http: ctx.registryHttp,
      cwd: ctx.rootReal,
    })
    applyMcpSupplyBaseline(report, rec, ctx)
    const redacted: SupplyReport = {
      ...report,
      findings: report.findings.map(redactFinding),
    }
    return { summary: allSummary(redacted), structured: redacted as unknown as Record<string, unknown> }
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
}

export async function auditMcpConfigTool(args: unknown, ctx: McpToolContext): Promise<McpToolSuccess> {
  const rec = asRecord(args) ?? {}
  if (rec.path !== undefined && typeof rec.path !== 'string') {
    throw new McpToolError('audit_mcp_config "path" must be a string when it is set.')
  }
  if (rec.download_packages !== undefined && typeof rec.download_packages !== 'boolean') {
    throw new McpToolError('audit_mcp_config "download_packages" must be a boolean when it is set.')
  }
  if (rec.max_servers !== undefined && (typeof rec.max_servers !== 'number' || !Number.isInteger(rec.max_servers) || rec.max_servers < 1)) {
    throw new McpToolError('audit_mcp_config "max_servers" must be an integer >= 1 when it is set.')
  }

  let configPath: string | undefined
  if (typeof rec.path === 'string') {
    try {
      configPath = resolveAuditConfigPath(rec.path, ctx)
      assertReadableJsonFile(configPath)
    } catch (err) {
      throw new McpToolError(err instanceof Error ? err.message : String(err))
    }
  }

  const download = ctx.offline !== true && rec.download_packages === true
  try {
    const report = await auditMcpConfig({
      path: configPath,
      offline: !download,
      maxServers: typeof rec.max_servers === 'number' ? rec.max_servers : undefined,
      http: ctx.registryHttp,
      discover: { cwd: ctx.rootReal },
      scanPath: (path: string) => {
        const real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
        assertScanLimits(real)
        return scanSupply(real, { external: false })
      },
    })
    const path = mcpBaselinePath(rec, ctx)
    if (path) applyMcpBaseline(report, loadBaselineFile(path), path, ctx.rootReal)
    const redacted = redactMcpAuditReport(report)
    return { summary: auditSummary(redacted), structured: redacted as unknown as Record<string, unknown> }
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
}

function ingestValue(value: unknown, label: string) {
  const raw = JSON.stringify(value)
  if (byteLength(raw) > MAX_SCORE_JSON_BYTES) {
    throw new McpToolError(`Score input exceeds the ${MAX_SCORE_JSON_BYTES} byte limit.`)
  }
  return ingestJson(value, label, sha256Hex(raw))
}

function loadScorePath(path: string, ctx: McpToolContext) {
  let real: string
  try {
    real = resolveInsideRoot(path, ctx.rootReal, ctx.cwd)
    assertReadableJsonFile(real)
  } catch (err) {
    throw new McpToolError(err instanceof Error ? err.message : String(err))
  }
  let text: string
  try {
    text = readFileSync(real, 'utf8')
  } catch {
    throw new McpToolError(`Cannot read ${path}`)
  }
  if (byteLength(text) > MAX_SCORE_JSON_BYTES) {
    throw new McpToolError(`Score input exceeds the ${MAX_SCORE_JSON_BYTES} byte limit.`)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new McpToolError(`Invalid JSON in ${path}`)
  }
  return ingestJson(parsed, path, sha256Hex(text))
}

export function scoreTool(args: unknown, ctx: McpToolContext): McpToolSuccess {
  const rec = asRecord(args) ?? {}
  const inputs = []

  if (rec.results !== undefined) {
    const list = Array.isArray(rec.results) ? rec.results : [rec.results]
    if (list.length === 0) throw new McpToolError('score "results" is empty.')
    for (let i = 0; i < list.length; i++) {
      inputs.push(...ingestValue(list[i], `results[${i}]`))
    }
  }

  const paths: string[] = []
  if (typeof rec.path === 'string') paths.push(rec.path)
  if (Array.isArray(rec.paths)) {
    for (const item of rec.paths) {
      if (typeof item !== 'string') throw new McpToolError('score "paths" must be an array of strings.')
      paths.push(item)
    }
  }
  for (const path of paths) inputs.push(...loadScorePath(path, ctx))

  if (inputs.length === 0) {
    throw new McpToolError('score needs "results" JSON and/or a "path" / "paths" to scan or supply JSON inside the allowed root.')
  }

  const scoreable = inputs.filter(i => i.kind === 'scan' || i.kind === 'supply' || i.kind === 'findings' || i.kind === 'defense')
  if (scoreable.length === 0) {
    throw new McpToolError('No scan, supply, findings, or defense JSON was recognised.')
  }

  const report = computeScore(inputs, { timestamp: new Date().toISOString() })
  return { summary: scoreSummary(report), structured: report as unknown as Record<string, unknown> }
}

export function isToolError(err: unknown): err is McpToolError | McpPathError {
  return err instanceof McpToolError || err instanceof McpPathError
}
