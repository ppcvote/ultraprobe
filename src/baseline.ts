/**
 * ultraprobe — CI baseline for existing findings
 * Fingerprints ignore line numbers so small edits do not break a match.
 * The file stores fingerprints, rule ids, paths, and key names only.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { createHash } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, relative, resolve } from 'node:path'
import type { ScanReport, Severity } from './types.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyReport } from './supply/types.js'
import type { McpConfigAuditReport } from './supply/mcp-config-audit.js'

export const DEFAULT_BASELINE_FILE = '.ultraprobe-baseline.json'
export const BASELINE_KIND = 'ultraprobe-baseline'

export interface BaselineEntry {
  fingerprint: string
  ruleId: string
  path: string
  /** Credential or env key name. Never a secret value. */
  key?: string
  /** Required to baseline a critical finding. */
  reason?: string
}

export interface BaselineFile {
  kind: typeof BASELINE_KIND
  version: 1
  findings: BaselineEntry[]
}

export interface BaselineApplyResult {
  path: string
  matched: number
  warnings: string[]
}

const KEY_NAME = /\b([A-Z][A-Z0-9_]{2,})\b/

export function normalizeBaselinePath(path: string, cwd = process.cwd()): string {
  let normalized = path.replace(/\\/g, '/')
  if (normalized.startsWith('./')) normalized = normalized.slice(2)
  const windowsAbs = /^[A-Za-z]:\//.test(normalized)
  if (normalized.startsWith('/') || windowsAbs || isAbsolute(path)) {
    const rel = relative(cwd, path).replace(/\\/g, '/')
    if (rel && rel !== '..' && !rel.startsWith('../') && !isAbsolute(rel)) {
      normalized = rel
    }
  }
  return normalized
}

export function normalizeSnippet(snippet: string): string {
  return snippet.normalize('NFC').replace(/\s+/g, ' ').trim()
}

export function snippetHash(snippet: string): string {
  return createHash('sha256').update(normalizeSnippet(snippet), 'utf8').digest('hex')
}

/** Stable identity: rule id + relative path + hash of the evidence snippet. No line number. */
export function findingFingerprint(ruleId: string, path: string, snippet: string, cwd = process.cwd()): string {
  return `${ruleId}|${normalizeBaselinePath(path, cwd)}|${snippetHash(snippet)}`
}

export function keyNameFromSnippet(snippet: string): string | undefined {
  const match = KEY_NAME.exec(snippet)
  return match?.[1]
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export function parseBaseline(raw: unknown, source: string): BaselineFile {
  if (!isRecord(raw)) throw new Error(`Baseline ${source} is not a JSON object.`)
  if (raw.kind !== undefined && raw.kind !== BASELINE_KIND) {
    throw new Error(`Baseline ${source} has unexpected kind ${String(raw.kind)}.`)
  }
  if (!Array.isArray(raw.findings)) throw new Error(`Baseline ${source} is missing a findings array.`)
  const findings: BaselineEntry[] = []
  for (const [index, item] of raw.findings.entries()) {
    if (!isRecord(item)) throw new Error(`Baseline ${source} findings[${index}] is not an object.`)
    if (typeof item.fingerprint !== 'string' || item.fingerprint.trim() === '') {
      throw new Error(`Baseline ${source} findings[${index}] needs a fingerprint.`)
    }
    if (typeof item.ruleId !== 'string' || item.ruleId.trim() === '') {
      throw new Error(`Baseline ${source} findings[${index}] needs a ruleId.`)
    }
    if (typeof item.path !== 'string' || item.path.trim() === '') {
      throw new Error(`Baseline ${source} findings[${index}] needs a path.`)
    }
    const entry: BaselineEntry = {
      fingerprint: item.fingerprint,
      ruleId: item.ruleId,
      path: item.path,
    }
    if (typeof item.key === 'string' && item.key.trim() !== '') entry.key = item.key
    if (typeof item.reason === 'string' && item.reason.trim() !== '') entry.reason = item.reason.trim()
    findings.push(entry)
  }
  return { kind: BASELINE_KIND, version: 1, findings }
}

export function loadBaselineFile(path: string): BaselineFile {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch {
    throw new Error(`Cannot read baseline file: ${path}`)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new Error(`Baseline ${path} is not valid JSON.`)
  }
  return parseBaseline(parsed, path)
}

export function resolveBaselinePath(explicit: string | undefined, cwd = process.cwd()): string | undefined {
  if (explicit !== undefined) {
    const path = resolve(cwd, explicit)
    if (!existsSync(path)) throw new Error(`Baseline file not found: ${explicit}`)
    return path
  }
  const fallback = resolve(cwd, DEFAULT_BASELINE_FILE)
  return existsSync(fallback) ? fallback : undefined
}

export function baselineWritePath(explicit: string | undefined, cwd = process.cwd()): string {
  return resolve(cwd, explicit ?? DEFAULT_BASELINE_FILE)
}

function entryKey(entry: Pick<BaselineEntry, 'fingerprint' | 'ruleId' | 'path'>, cwd: string): string {
  return `${entry.ruleId}\0${normalizeBaselinePath(entry.path, cwd)}\0${entry.fingerprint}`
}

function matchEntry(
  entries: Map<string, BaselineEntry>,
  ruleId: string,
  path: string,
  fingerprint: string,
  cwd: string,
): BaselineEntry | undefined {
  const normalized = normalizeBaselinePath(path, cwd)
  const hit = entries.get(`${ruleId}\0${normalized}\0${fingerprint}`)
  if (!hit) return undefined
  // A copied fingerprint must not suppress a different file or rule.
  if (hit.ruleId !== ruleId) return undefined
  if (normalizeBaselinePath(hit.path, cwd) !== normalized) return undefined
  if (hit.fingerprint !== fingerprint) return undefined
  return hit
}

function indexEntries(file: BaselineFile, cwd: string): Map<string, BaselineEntry> {
  const map = new Map<string, BaselineEntry>()
  for (const entry of file.findings) map.set(entryKey(entry, cwd), entry)
  return map
}

function canBaseline(severity: Severity | undefined, entry: BaselineEntry, warnings: string[], label: string): boolean {
  if (severity !== 'critical') return true
  if (entry.reason) return true
  warnings.push(`Critical finding ${label} is in the baseline without a reason; it still fails the gate.`)
  return false
}

function highestOf(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const finding of findings) {
    if (finding.baselined) continue
    if (!best || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[best]) best = finding.severity
  }
  return best
}

export function applySupplyBaseline(
  report: SupplyReport,
  file: BaselineFile,
  baselinePath: string,
  cwd = process.cwd(),
): BaselineApplyResult {
  const entries = indexEntries(file, cwd)
  const warnings: string[] = []
  let matched = 0
  for (const finding of report.findings) {
    const fingerprint = findingFingerprint(finding.ruleId, finding.evidence.file, finding.evidence.snippet, cwd)
    const entry = matchEntry(entries, finding.ruleId, finding.evidence.file, fingerprint, cwd)
    if (!entry) continue
    const label = `${finding.ruleId} ${normalizeBaselinePath(finding.evidence.file, cwd)}`
    if (!canBaseline(finding.severity, entry, warnings, label)) continue
    finding.baselined = true
    finding.fingerprint = fingerprint
    matched++
  }
  const active = report.findings.filter(finding => finding.baselined !== true)
  report.summary.findings = active.length
  report.summary.baselined = matched
  report.summary.highest = highestOf(report.findings)
  report.summary.dangerous = report.verdicts.filter(verdict => {
    const remaining = active.filter(finding => finding.itemId === verdict.itemId)
    if (remaining.some(finding => finding.severity === 'high' || finding.severity === 'critical')) return true
    const hadFindings = report.findings.some(finding => finding.itemId === verdict.itemId)
    return verdict.verdict === 'dangerous' && !hadFindings
  }).length
  report.baseline = { path: baselinePath, matched }
  return { path: baselinePath, matched, warnings }
}

export function applyMcpBaseline(
  report: McpConfigAuditReport,
  file: BaselineFile,
  baselinePath: string,
  cwd = process.cwd(),
): BaselineApplyResult {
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
  }
  const result = applySupplyBaseline(fake, file, baselinePath, cwd)
  report.summary.findings = fake.summary.findings
  report.summary.baselined = fake.summary.baselined
  report.summary.highest = fake.summary.highest
  report.summary.dangerous = new Set(
    report.findings.filter(finding => finding.baselined !== true && (finding.severity === 'high' || finding.severity === 'critical')).map(finding => finding.itemId),
  ).size
  report.baseline = { path: baselinePath, matched: result.matched }
  return result
}

function scanPathOf(report: ScanReport): string {
  if (report.input.path) return report.input.path
  return report.input.source
}

export function applyScanBaseline(
  report: ScanReport,
  file: BaselineFile,
  baselinePath: string,
  cwd = process.cwd(),
): BaselineApplyResult {
  const entries = indexEntries(file, cwd)
  const warnings: string[] = []
  let matched = 0
  const path = scanPathOf(report)

  for (const check of report.defense.checks) {
    if (check.defended) continue
    const snippet = check.evidence || check.id
    const fingerprint = findingFingerprint(check.id, path, snippet, cwd)
    const entry = matchEntry(entries, check.id, path, fingerprint, cwd)
    if (!entry) continue
    if (!canBaseline(check.severity, entry, warnings, `${check.id} ${normalizeBaselinePath(path, cwd)}`)) continue
    check.baselined = true
    matched++
  }

  for (const match of report.pii.matches) {
    const ruleId = `pii-${match.type}`
    const fingerprint = findingFingerprint(ruleId, path, match.value, cwd)
    const entry = matchEntry(entries, ruleId, path, fingerprint, cwd)
    if (!entry) continue
    match.baselined = true
    matched++
  }

  const remainingUndefended = report.defense.undefended.filter(id => {
    const check = report.defense.checks.find(item => item.id === id)
    return check?.baselined !== true
  })
  const remainingPii = report.pii.matches.filter(match => match.baselined !== true)
  if (remainingUndefended.length === 0 && remainingPii.length === 0 && matched > 0) {
    report.pass = true
  }
  report.baseline = { path: baselinePath, matched }
  return { path: baselinePath, matched, warnings }
}

function previousReasons(existing: BaselineFile | undefined, cwd: string): Map<string, string> {
  const map = new Map<string, string>()
  if (!existing) return map
  for (const entry of existing.findings) {
    if (entry.reason) map.set(entryKey(entry, cwd), entry.reason)
  }
  return map
}

function supplyEntries(findings: SupplyFinding[], cwd: string, reasons: Map<string, string>): BaselineEntry[] {
  const out: BaselineEntry[] = []
  const seen = new Set<string>()
  for (const finding of findings) {
    const path = normalizeBaselinePath(finding.evidence.file, cwd)
    const fingerprint = findingFingerprint(finding.ruleId, finding.evidence.file, finding.evidence.snippet, cwd)
    const key = `${finding.ruleId}\0${path}\0${fingerprint}`
    if (seen.has(key)) continue
    seen.add(key)
    const entry: BaselineEntry = { fingerprint, ruleId: finding.ruleId, path }
    const keyName = keyNameFromSnippet(finding.evidence.snippet)
    if (keyName) entry.key = keyName
    const reason = reasons.get(key)
    if (reason) entry.reason = reason
    out.push(entry)
  }
  return out
}

export function baselineFromSupply(report: SupplyReport, cwd = process.cwd(), existing?: BaselineFile): BaselineFile {
  return {
    kind: BASELINE_KIND,
    version: 1,
    findings: supplyEntries(report.findings, cwd, previousReasons(existing, cwd)),
  }
}

export function baselineFromMcp(report: McpConfigAuditReport, cwd = process.cwd(), existing?: BaselineFile): BaselineFile {
  return {
    kind: BASELINE_KIND,
    version: 1,
    findings: supplyEntries(report.findings, cwd, previousReasons(existing, cwd)),
  }
}

export function baselineFromScan(report: ScanReport, cwd = process.cwd(), existing?: BaselineFile): BaselineFile {
  const reasons = previousReasons(existing, cwd)
  const path = normalizeBaselinePath(scanPathOf(report), cwd)
  const findings: BaselineEntry[] = []
  for (const check of report.defense.checks) {
    if (check.defended) continue
    const snippet = check.evidence || check.id
    const fingerprint = findingFingerprint(check.id, scanPathOf(report), snippet, cwd)
    const entry: BaselineEntry = { fingerprint, ruleId: check.id, path }
    const reason = reasons.get(`${check.id}\0${path}\0${fingerprint}`)
    if (reason) entry.reason = reason
    findings.push(entry)
  }
  for (const match of report.pii.matches) {
    const ruleId = `pii-${match.type}`
    const fingerprint = findingFingerprint(ruleId, scanPathOf(report), match.value, cwd)
    const entry: BaselineEntry = { fingerprint, ruleId, path, key: match.type }
    const reason = reasons.get(`${ruleId}\0${path}\0${fingerprint}`)
    if (reason) entry.reason = reason
    findings.push(entry)
  }
  return { kind: BASELINE_KIND, version: 1, findings }
}

const SECRETISH = /(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN )/

export function writeBaselineFile(path: string, file: BaselineFile): void {
  const text = `${JSON.stringify(file, null, 2)}\n`
  if (SECRETISH.test(text)) {
    throw new Error('Refusing to write a baseline that looks like it contains a secret value.')
  }
  writeFileSync(path, text)
}

export function emitBaselineWarnings(warnings: string[]): void {
  for (const warning of warnings) process.stderr.write(`Warning: ${warning}\n`)
}

export function activeSupplyFindings(findings: SupplyFinding[]): SupplyFinding[] {
  return findings.filter(finding => finding.baselined !== true)
}
