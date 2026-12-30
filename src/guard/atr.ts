/**
 * ultraprobe guard — optional Agent Threat Rules engine.
 * Loaded only when the agent-threat-rules package is already installed.
 * Core stays zero-dependency: a missing package is skipped.
 *
 * ATR runs only for content-bearing events (prompts, tool results, fetched
 * content, MCP descriptions). Compiled/parsed rules are cached on disk keyed
 * by ATR package version so later hook processes skip YAML reload.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { createHash } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { GuardEvent, GuardFinding } from './types.js'
import { clip } from './redact.js'

export type AtrStatus = 'used' | 'skipped' | 'absent' | 'failed'

interface AtrMatch {
  rule?: { id?: string; title?: string; severity?: string; maturity?: string }
  confidence?: number
}

interface AtrRuleLike {
  id?: string
  title?: string
  severity?: string
  maturity?: string
  detection?: unknown
}

interface AtrEngineLike {
  loadRules: () => Promise<unknown>
  addRule: (rule: AtrRuleLike) => void
  getRules: () => readonly AtrRuleLike[]
  evaluate: (event: { type: string; timestamp: string; content: string }) => AtrMatch[]
}

interface AtrModule {
  ATREngine?: new (cfg?: { lane?: string; rules?: AtrRuleLike[]; rulesDir?: string }) => AtrEngineLike
}

let cached: Promise<AtrEngineLike | null> | undefined

const CONTENT_SURFACES = new Set(['prompt', 'tool-result', 'tool-description', 'mcp'])
const FETCH_TOOLS = /^(?:WebFetch|WebSearch|Fetch|mcp__.*)$/i

/** ATR is for untrusted content, not for PreToolUse path/shell checks. */
export function shouldScanAtr(event: GuardEvent): boolean {
  if (CONTENT_SURFACES.has(event.surface)) return Boolean(event.text || event.command)
  if (event.surface === 'tool-result') return true
  if (event.toolName && FETCH_TOOLS.test(event.toolName) && event.text) return true
  return false
}

export async function loadAtrEngine(home = homedir()): Promise<AtrEngineLike | null> {
  if (!cached) {
    cached = tryLoad(home).catch(err => {
      cached = undefined
      throw err
    })
  }
  return cached
}

async function tryLoad(home: string): Promise<AtrEngineLike | null> {
  let mod: AtrModule
  try {
    mod = await import('agent-threat-rules' as string) as AtrModule
  } catch {
    return null
  }
  try {
    if (!mod.ATREngine) throw new Error('ATREngine missing')
    const version = readAtrVersion()
    const cachePath = atrCachePath(home, version)
    const cachedRules = readRuleCache(cachePath, version)
    if (cachedRules) {
      // rulesDir points at a missing path so loadRules() does not re-parse YAML.
      const engine = new mod.ATREngine({
        lane: 'alert',
        rules: cachedRules,
        rulesDir: join(home, '.ultraprobe', 'atr-cache', 'no-yaml'),
      })
      await engine.loadRules()
      return engine
    }
    // Alert lane loads maturity=stable and maturity=test. The enforce lane
    // loads only stable rules, and recent real-world reconstructions matched
    // test-maturity rules, so enforce-only ATR would miss them.
    const engine = new mod.ATREngine({ lane: 'alert' })
    await engine.loadRules()
    writeRuleCache(cachePath, version, engine.getRules())
    return engine
  } catch (err) {
    const failure = new Error(err instanceof Error ? err.message : 'ATR load failed')
    ;(failure as Error & { atrFailed?: boolean }).atrFailed = true
    throw failure
  }
}

export function atrCachePath(home: string, version: string): string {
  const safe = version.replace(/[^A-Za-z0-9._-]/g, '_') || 'unknown'
  return join(home, '.ultraprobe', 'atr-cache', `${safe}-alert.json`)
}

function readAtrVersion(): string {
  try {
    const require = createRequire(import.meta.url)
    const pkg = require('agent-threat-rules/package.json') as { version?: string }
    if (pkg.version) return pkg.version
  } catch {
    // Fall through to a path walk from the resolved module.
  }
  try {
    const resolved = fileURLToPath(import.meta.resolve('agent-threat-rules'))
    let dir = dirname(resolved)
    for (let i = 0; i < 5; i++) {
      const pkgPath = join(dir, 'package.json')
      if (existsSync(pkgPath)) {
        const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as { name?: string; version?: string }
        if (pkg.name === 'agent-threat-rules' && pkg.version) return pkg.version
      }
      dir = dirname(dir)
    }
  } catch {
    // Version is only a cache key.
  }
  return 'unknown'
}

export function hashAtrRules(rules: readonly AtrRuleLike[]): string {
  return createHash('sha256').update(JSON.stringify(rules)).digest('hex')
}

export function validateAtrRules(rules: unknown): rules is AtrRuleLike[] {
  if (!Array.isArray(rules) || rules.length === 0) return false
  return rules.every(rule => {
    if (!rule || typeof rule !== 'object') return false
    const item = rule as AtrRuleLike
    return typeof item.id === 'string' && item.id.length > 0
  })
}

export function readRuleCache(path: string, version: string): AtrRuleLike[] | null {
  if (!existsSync(path)) return null
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as { version?: string; sha256?: string; rules?: unknown }
  if (parsed.version !== version || !validateAtrRules(parsed.rules)) {
    throw new Error('ATR cache failed schema validation')
  }
  if (parsed.sha256 !== hashAtrRules(parsed.rules)) {
    throw new Error('ATR cache failed integrity check')
  }
  return parsed.rules
}

function writeRuleCache(path: string, version: string, rules: readonly AtrRuleLike[]): void {
  if (!validateAtrRules(rules)) throw new Error('ATR rules failed schema validation')
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = `${path}.${process.pid}.tmp`
  const body = JSON.stringify({ version, lane: 'alert', sha256: hashAtrRules(rules), rules })
  writeFileSync(tmp, body, { encoding: 'utf8', mode: 0o600 })
  chmodSync(tmp, 0o600)
  renameSync(tmp, path)
  chmodSync(path, 0o600)
}

export async function inspectWithAtr(
  text: string,
  enabled: boolean,
  home = homedir(),
  mode: 'alert' | 'enforce' = 'alert',
): Promise<{ findings: GuardFinding[]; status: AtrStatus }> {
  if (!enabled || !text) return { findings: [], status: 'skipped' }
  let engine: AtrEngineLike | null
  try {
    engine = await loadAtrEngine(home)
  } catch {
    return { findings: [], status: mode === 'enforce' ? 'failed' : 'skipped' }
  }
  if (!engine) return { findings: [], status: 'absent' }
  try {
    const matches = engine.evaluate({
      type: 'llm_input',
      timestamp: new Date().toISOString(),
      content: text,
    })
    const findings: GuardFinding[] = []
    for (const match of matches) {
      const maturity = (match.rule?.maturity ?? 'test').trim() || 'test'
      if (maturity === 'deprecated') continue
      findings.push({
        rule: `atr:${match.rule?.id ?? 'unknown'}`,
        severity: mapSeverity(match.rule?.severity),
        message: `${match.rule?.title ?? 'Agent Threat Rules match'} (maturity=${maturity})`,
        evidence: clip(text),
        source: 'atr',
        maturity,
      })
    }
    return { findings, status: 'used' }
  } catch {
    return { findings: [], status: mode === 'enforce' ? 'failed' : 'skipped' }
  }
}

function mapSeverity(value: string | undefined): GuardFinding['severity'] {
  if (value === 'critical' || value === 'high' || value === 'medium' || value === 'low') return value
  return 'medium'
}

/** Test helper: drop the cached engine so a later import can be retried. */
export function resetAtrCache(): void {
  cached = undefined
}
