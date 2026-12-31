/**
 * ultraprobe mcp — read-only scan tools.
 * Prompt defense, offline supply scan, published-package scan, and risk score.
 * No --explain, no external adapters, no execution of scanned content.
 * scan_package is the only tool that uses the network.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { readFileSync } from 'node:fs'
import { scanDefense } from '../core/defense.js'
import { computeScore } from '../score/formula.js'
import { ingestJson } from '../score/ingest.js'
import { sha256Hex } from '../score/hash.js'
import { scanSupply } from '../supply/scan.js'
import { scanPublishedPackage } from '../supply/package-scan.js'
import type { RegistryHttp } from '../supply/registry.js'
import { HARD_FILE_BYTES, MAX_FILE_BYTES } from '../supply/discover.js'
import type { DefenseResult } from '../types.js'
import type { ScoreReport } from '../score/types.js'
import type { SupplyReport } from '../supply/types.js'
import {
  McpPathError, assertReadableJsonFile, assertScanLimits, resolveInsideRoot,
} from './paths.js'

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

export function scanPromptTool(args: unknown): McpToolSuccess {
  const rec = asRecord(args)
  if (!rec || typeof rec.text !== 'string') {
    throw new McpToolError('scan_prompt needs a string argument "text".')
  }
  if (byteLength(rec.text) > MAX_PROMPT_BYTES) {
    throw new McpToolError(`Prompt text exceeds the ${MAX_PROMPT_BYTES} byte limit.`)
  }
  const result = scanDefense(rec.text)
  return { summary: promptSummary(result), structured: result as unknown as Record<string, unknown> }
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
  const report = scanSupply(real, { external: false })
  return { summary: supplySummary(report), structured: report as unknown as Record<string, unknown> }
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
