/**
 * ultraprobe guard — optional Agent Threat Rules engine.
 * Loaded only when the agent-threat-rules package is already installed.
 * Core stays zero-dependency: a missing package is skipped.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { GuardFinding } from './types.js'
import { clip } from './redact.js'

export type AtrStatus = 'used' | 'skipped' | 'absent'

interface AtrMatch {
  rule?: { id?: string; title?: string; severity?: string; maturity?: string }
  confidence?: number
}

interface AtrEngineLike {
  loadRules: () => Promise<unknown>
  evaluate: (event: { type: string; timestamp: string; content: string }) => AtrMatch[]
}

let cached: Promise<AtrEngineLike | null> | undefined

export async function loadAtrEngine(): Promise<AtrEngineLike | null> {
  if (!cached) cached = tryLoad()
  return cached
}

async function tryLoad(): Promise<AtrEngineLike | null> {
  try {
    const mod = await import('agent-threat-rules' as string) as { ATREngine?: new (cfg?: { lane?: string }) => AtrEngineLike }
    if (!mod.ATREngine) return null
    // Alert lane loads maturity=stable and maturity=test. The enforce lane
    // loads only stable rules, and recent real-world reconstructions matched
    // test-maturity rules, so enforce-only ATR would miss them.
    const engine = new mod.ATREngine({ lane: 'alert' })
    await engine.loadRules()
    return engine
  } catch {
    return null
  }
}

export async function inspectWithAtr(text: string, enabled: boolean): Promise<{ findings: GuardFinding[]; status: AtrStatus }> {
  if (!enabled || !text) return { findings: [], status: 'skipped' }
  const engine = await loadAtrEngine()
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
