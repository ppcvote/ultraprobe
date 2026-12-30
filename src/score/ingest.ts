/**
 * ultraprobe — generic ingest of scan / supply / findings JSON
 * Recognises UltraProbe scan reports, supply reports (including later
 * fields), SDK defense results, and bare finding lists. Unknown objects
 * are skipped with a note rather than guessed into findings.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { Severity } from '../types.js'
import type { ExposureFactors, IngestedInput, NormalizedFinding, TriState } from './types.js'

const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low']

const CREDENTIAL_RULE = /(?:credential|secret|ssh|dotenv|wallet|token|api[_-]?key|password|cloud-cred|browser-cred|agent-home)/i
const SHELL_RULE = /(?:download-exec|privilege|persistence|install-hook|obfuscat|code-execution|shell|exec)/i
const NETWORK_RULE = /(?:exfil|webhook|network|outbound|ssrf|fetch)/i
const UNPINNED_RULE = /(?:unpinned|floating|latest-tag|no-lockfile)/i

/** Prompt-defense vector ids. A missing defense is a finding, never a capability. */
const DEFENSE_VECTOR_IDS = new Set([
  'role-escape', 'instruction-override', 'data-leakage', 'output-manipulation', 'multilang-bypass',
  'unicode-attack', 'context-overflow', 'indirect-injection', 'social-engineering', 'output-weaponization',
  'abuse-prevention', 'input-validation-missing', 'encoding-injection', 'function-immutable',
  'memory-provenance', 'cross-agent-auth', 'transaction-guardrails', 'skill-provenance',
  'implicit-memory-hygiene', 'least-agency', 'code-execution-guard', 'agent-message-trust',
  'blast-radius-containment', 'human-approval-gate', 'agent-identity-scope', 'injection-propagation',
  'instruction-file-trust', 'hidden-context-exposure',
])

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined
}

function asSeverity(value: unknown, fallback: Severity = 'medium'): Severity {
  return SEVERITIES.find(s => s === value) ?? fallback
}

function titleOf(raw: Record<string, unknown>, fallback: string): { en: string; zhTW: string } {
  const title = raw.title
  if (isRecord(title)) {
    return {
      en: asString(title.en) ?? asString(title.nameEn) ?? fallback,
      zhTW: asString(title.zhTW) ?? asString(title.zh) ?? asString(title.name) ?? fallback,
    }
  }
  const text = asString(title) ?? asString(raw.nameEn) ?? asString(raw.name) ?? asString(raw.message) ?? fallback
  return { en: text, zhTW: asString(raw.name) ?? text }
}

function agreementKey(finding: { itemId?: string; file?: string; line?: number; ruleId: string }): string {
  if (finding.itemId) return `item:${finding.itemId}`
  if (finding.file && finding.line !== undefined) return `loc:${finding.file}:${finding.line}:${finding.ruleId}`
  if (finding.file) return `file:${finding.file}:${finding.ruleId}`
  return `rule:${finding.ruleId}`
}

function findingId(source: string, ruleId: string, file: string | undefined, line: number | undefined, itemId: string | undefined): string {
  return [source, ruleId, itemId ?? '', file ?? '', line ?? ''].join('|')
}

function inferFromFinding(ruleId: string, title: string, source?: string): Partial<ExposureFactors> {
  // Missing prompt defenses and scan-source rows never imply shell, network, or credentials.
  if (DEFENSE_VECTOR_IDS.has(ruleId) || source === 'ultraprobe-scan') return {}
  const text = `${ruleId} ${title}`
  const inferred: Partial<ExposureFactors> = {}
  if (CREDENTIAL_RULE.test(text)) inferred.credentials = true
  if (SHELL_RULE.test(text)) inferred.shell = true
  if (NETWORK_RULE.test(text)) inferred.network = true
  if (UNPINNED_RULE.test(text)) inferred.unpinnedDependencies = true
  return inferred
}

function mergeInferred(into: Partial<ExposureFactors>, extra: Partial<ExposureFactors>): void {
  for (const [key, value] of Object.entries(extra) as Array<[keyof ExposureFactors, ExposureFactors[keyof ExposureFactors]]>) {
    if (value === true || (typeof value === 'number' && value > 0)) {
      into[key] = value as never
    }
  }
}

function fromGenericFinding(raw: unknown, defaultSource: string, index: number): NormalizedFinding | null {
  if (!isRecord(raw)) return null
  const ruleId = asString(raw.ruleId) ?? asString(raw.id) ?? asString(raw.checkId) ?? `finding-${index + 1}`
  const source = asString(raw.source) ?? defaultSource
  const evidence = isRecord(raw.evidence) ? raw.evidence : raw
  const file = asString(evidence.file) ?? asString(raw.file) ?? asString(raw.path)
  const line = typeof evidence.line === 'number' ? evidence.line : typeof raw.line === 'number' ? raw.line : undefined
  const itemId = asString(raw.itemId)
  const title = titleOf(raw, ruleId)
  return {
    id: findingId(source, ruleId, file, line, itemId),
    ruleId,
    severity: asSeverity(raw.severity),
    source,
    title,
    file,
    line,
    itemId,
    lowConfidence: raw.lowConfidence === true,
    agreementKey: agreementKey({ itemId, file, line, ruleId }),
  }
}

function ingestScan(raw: Record<string, unknown>, path: string, sha256: string): IngestedInput {
  const findings: NormalizedFinding[] = []
  const notes: string[] = []
  const inferred: Partial<ExposureFactors> = {}
  const defense = isRecord(raw.defense) ? raw.defense : raw
  const checks = Array.isArray(defense.checks) ? defense.checks : []
  const low = new Set(Array.isArray(defense.lowConfidence) ? defense.lowConfidence.filter((x): x is string => typeof x === 'string') : [])

  for (const check of checks) {
    if (!isRecord(check) || check.defended === true) continue
    const ruleId = asString(check.id) ?? 'unknown-check'
    const title = {
      en: asString(check.nameEn) ?? ruleId,
      zhTW: asString(check.name) ?? asString(check.nameEn) ?? ruleId,
    }
    findings.push({
      id: findingId('ultraprobe-scan', ruleId, asString(isRecord(raw.input) ? raw.input.path : undefined), undefined, undefined),
      ruleId,
      severity: asSeverity(check.severity, 'medium'),
      source: 'ultraprobe-scan',
      title,
      file: asString(isRecord(raw.input) ? raw.input.path : undefined),
      lowConfidence: low.has(ruleId),
      agreementKey: `scan:${ruleId}`,
    })
  }

  const pii = isRecord(raw.pii) ? raw.pii : undefined
  if (pii && typeof pii.found === 'number' && pii.found > 0) {
    const types = isRecord(pii.types) ? Object.keys(pii.types).sort() : ['pii']
    for (const type of types) {
      findings.push({
        id: findingId('ultraprobe-pii', `pii-${type}`, undefined, undefined, undefined),
        ruleId: `pii-${type}`,
        severity: type === 'api_key' || type === 'credit_card' || type === 'national_id' ? 'high' : 'medium',
        source: 'ultraprobe-pii',
        title: { en: `PII detected: ${type}`, zhTW: `偵測到個人資料：${type}` },
        agreementKey: `pii:${type}`,
      })
    }
    inferred.credentials = inferred.credentials ?? (types.includes('api_key') ? true : inferred.credentials)
  }

  if (raw.url) notes.push('URL / AVS results were present and were not used in the risk score.')

  return { path, sha256, kind: 'scan', findings, mcpItemCount: 0, inferred, notes }
}

function ingestSupply(raw: Record<string, unknown>, path: string, sha256: string): IngestedInput {
  const findings: NormalizedFinding[] = []
  const notes: string[] = []
  const inferred: Partial<ExposureFactors> = {}
  const items = Array.isArray(raw.items) ? raw.items : []
  let mcpItemCount = 0
  for (const item of items) {
    if (isRecord(item) && item.kind === 'mcp') mcpItemCount++
  }
  if (mcpItemCount > 0) inferred.mcpServers = mcpItemCount

  const list = Array.isArray(raw.findings) ? raw.findings : []
  list.forEach((entry, index) => {
    const finding = fromGenericFinding(entry, 'ultraprobe', index)
    if (!finding) return
    findings.push(finding)
    mergeInferred(inferred, inferFromFinding(finding.ruleId, finding.title.en, finding.source))
  })

  const sources = Array.isArray(raw.sources) ? raw.sources : []
  for (const source of sources) {
    if (isRecord(source) && source.status === 'error') {
      notes.push(`Source ${String(source.source ?? 'unknown')} reported an error and was not treated as a clean result.`)
    }
  }

  return { path, sha256, kind: 'supply', findings, mcpItemCount, inferred, notes }
}

function ingestFindingsList(list: unknown[], path: string, sha256: string, kind: IngestedInput['kind']): IngestedInput {
  const findings: NormalizedFinding[] = []
  const inferred: Partial<ExposureFactors> = {}
  list.forEach((entry, index) => {
    const finding = fromGenericFinding(entry, 'external', index)
    if (!finding) return
    findings.push(finding)
    mergeInferred(inferred, inferFromFinding(finding.ruleId, finding.title.en, finding.source))
  })
  return { path, sha256, kind, findings, mcpItemCount: 0, inferred, notes: [] }
}

function looksLikeScan(raw: Record<string, unknown>): boolean {
  if (isRecord(raw.defense) && Array.isArray(raw.defense.checks)) return true
  if (Array.isArray(raw.checks) && (typeof raw.score === 'number' || Array.isArray(raw.undefended))) return true
  return false
}

function looksLikeSupply(raw: Record<string, unknown>): boolean {
  return Array.isArray(raw.findings) && (Array.isArray(raw.items) || Array.isArray(raw.verdicts) || isRecord(raw.summary) || isRecord(raw.input))
}

function looksLikeExposure(raw: Record<string, unknown>): boolean {
  return ['shell', 'network', 'credentials', 'mcpServers', 'unpinnedDependencies', 'guard', 'ciScanning']
    .some(key => key in raw)
}

/** Parse one JSON value from a results file. Arrays are flattened. */
export function ingestJson(value: unknown, path: string, sha256: string): IngestedInput[] {
  if (Array.isArray(value)) {
    if (value.length === 0) return [{ path, sha256, kind: 'findings', findings: [], mcpItemCount: 0, inferred: {}, notes: ['Empty array.'] }]
    if (value.every(entry => isRecord(entry) && (entry.ruleId || entry.severity || entry.id))) {
      return [ingestFindingsList(value, path, sha256, 'findings')]
    }
    return value.flatMap((entry, i) => ingestJson(entry, `${path}#${i}`, sha256))
  }
  if (!isRecord(value)) {
    return [{ path, sha256, kind: 'unknown', findings: [], mcpItemCount: 0, inferred: {}, notes: [`${path} is not a JSON object or array.`] }]
  }
  if (looksLikeScan(value)) return [ingestScan(value, path, sha256)]
  if (looksLikeSupply(value) || Array.isArray(value.findings)) {
    if (looksLikeSupply(value)) return [ingestSupply(value, path, sha256)]
    return [ingestFindingsList(value.findings as unknown[], path, sha256, 'findings')]
  }
  if (looksLikeExposure(value) && !value.defense && !value.findings) {
    return [{ path, sha256, kind: 'exposure', findings: [], mcpItemCount: 0, inferred: {}, notes: [] }]
  }
  return [{
    path, sha256, kind: 'unknown', findings: [], mcpItemCount: 0, inferred: {},
    notes: [`${path} was not recognised as a scan, supply, or findings report.`],
  }]
}

export function parseExposure(value: unknown): Partial<ExposureFactors> {
  if (!isRecord(value)) throw new Error('Exposure file must be a JSON object.')
  const out: Partial<ExposureFactors> = {}
  const tri = (key: keyof ExposureFactors, raw: unknown): TriState | undefined => {
    if (raw === undefined) return undefined
    if (raw === true || raw === false || raw === 'unknown') return raw
    throw new Error(`Exposure field ${String(key)} must be true, false, or "unknown".`)
  }
  const shell = tri('shell', value.shell)
  const network = tri('network', value.network)
  const credentials = tri('credentials', value.credentials)
  const unpinned = tri('unpinnedDependencies', value.unpinnedDependencies ?? value.unpinned)
  const guard = tri('guard', value.guard ?? value.runtimeProtection)
  const ci = tri('ciScanning', value.ciScanning ?? value.ci)
  if (shell !== undefined) out.shell = shell
  if (network !== undefined) out.network = network
  if (credentials !== undefined) out.credentials = credentials
  if (unpinned !== undefined) out.unpinnedDependencies = unpinned
  if (guard !== undefined) out.guard = guard
  if (ci !== undefined) out.ciScanning = ci
  if (value.mcpServers !== undefined) {
    if (value.mcpServers === 'unknown') out.mcpServers = 'unknown'
    else if (typeof value.mcpServers === 'number' && Number.isInteger(value.mcpServers) && value.mcpServers >= 0) {
      out.mcpServers = value.mcpServers
    } else {
      throw new Error('Exposure field mcpServers must be a non-negative integer or "unknown".')
    }
  }
  return out
}

export function emptyExposure(): ExposureFactors {
  return {
    shell: 'unknown',
    network: 'unknown',
    credentials: 'unknown',
    mcpServers: 'unknown',
    unpinnedDependencies: 'unknown',
    guard: 'unknown',
    ciScanning: 'unknown',
  }
}
