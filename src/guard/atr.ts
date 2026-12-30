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

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { GuardEvent, GuardFinding } from './types.js'
import { clip } from './redact.js'

export type AtrStatus = 'used' | 'skipped' | 'absent'

interface AtrMatch {
  rule?: { id?: string; title?: string; severity?: string; maturity?: string }
  confidence?: number
}

interface AtrRuleLike {
  id?: string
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
  if (!cached) cached = tryLoad(home)
  return cached
}

async function tryLoad(home: string): Promise<AtrEngineLike | null> {
  try {
    const mod = await import('agent-threat-rules' as string) as AtrModule
    if (!mod.ATREngine) return null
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
  } catch {
    return null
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

function readRuleCache(path: string, version: string): AtrRuleLike[] | null {
  try {
    if (!existsSync(path)) return null
    const parsed = JSON.parse(readFileSync(path, 'utf8')) as { version?: string; rules?: AtrRuleLike[] }
    if (parsed.version !== version || !Array.isArray(parsed.rules) || parsed.rules.length === 0) return null
    return parsed.rules
  } catch {
    return null
  }
}

function writeRuleCache(path: string, version: string, rules: readonly AtrRuleLike[]): void {
  try {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, JSON.stringify({ version, lane: 'alert', rules }), 'utf8')
  } catch {
    // Cache is an optimization; a failed write must not break the hook.
  }
}

export async function inspectWithAtr(
  text: string,
  enabled: boolean,
  home = homedir(),
): Promise<{ findings: GuardFinding[]; status: AtrStatus }> {
  if (!enabled || !text) return { findings: [], status: 'skipped' }
  const engine = await loadAtrEngine(home)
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
    return { findings: [], status: 'skipped' }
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
