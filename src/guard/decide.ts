/**
 * ultraprobe guard — map findings to allow / warn / ask / deny.
 *
 * Enforce defaults:
 * - UltraProbe high-confidence rules deny
 * - ATR maturity=stable denies
 * - ATR maturity=test asks, so a hit is never silently allowed
 * Policy `rules` can override any of those per rule id.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { GuardAction, GuardFinding, GuardMode, GuardPolicy, RuleAction } from './types.js'

const RANK: Record<GuardAction, number> = { allow: 0, warn: 1, ask: 2, deny: 3 }

/** Deterministic UltraProbe rules that block in enforce mode. */
export const BLOCK_RULES = new Set([
  'blocked-read',
  'blocked-env',
  'blocked-ssh-key',
  'blocked-wallet',
  'blocked-write',
  'blocked-nul',
  'atr-failure',
  'download-exec',
  'base64-shell',
  'persistence-write',
  'hidden-instruction',
  'html-comment-payload',
  'zero-width',
  'network-egress',
])

export function defaultRuleAction(finding: GuardFinding, mode: GuardMode): RuleAction {
  if (mode === 'alert') return 'warn'
  if (finding.source === 'atr' || finding.rule.startsWith('atr:')) {
    return finding.maturity === 'stable' ? 'deny' : 'ask'
  }
  if (BLOCK_RULES.has(finding.rule) || finding.severity === 'critical' || finding.severity === 'high') return 'deny'
  return 'warn'
}

export function actionForFinding(finding: GuardFinding, policy: GuardPolicy): RuleAction {
  const keys = [
    finding.rule,
    finding.source === 'atr' || finding.rule.startsWith('atr:')
      ? (finding.maturity === 'stable' ? 'atr-stable' : 'atr-test')
      : undefined,
    finding.rule.startsWith('atr:') ? finding.rule.replace(':', '-') : undefined,
  ]
  for (const key of keys) {
    if (key && policy.rules[key]) return policy.rules[key]
  }
  return defaultRuleAction(finding, policy.mode)
}

export function combineActions(actions: RuleAction[], mode: GuardMode): GuardAction {
  if (actions.length === 0) return 'allow'
  let best: GuardAction = 'allow'
  for (const action of actions) {
    const mapped = mode === 'alert' && (action === 'deny' || action === 'ask') ? 'warn' : action
    if (RANK[mapped] > RANK[best]) best = mapped
  }
  return best
}

export function decideFindings(findings: GuardFinding[], policy: GuardPolicy): GuardAction {
  return combineActions(findings.map(f => actionForFinding(f, policy)), policy.mode)
}
