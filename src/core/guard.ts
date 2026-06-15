/**
 * ultraprobe — Guard Orchestrator
 * guard() one-liner + createGuard() factory
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import type {
  ChatMessage, GuardConfig, PiiConfig, DefenseConfig,
  ScanOutput, PiiResult, DefenseResult, Guard, UsageStats, PiiVault,
  ChatRequest, ChatResponse,
} from '../types.js'
import { detectPii } from './pii.js'
import { redactText, createVault, restore as restorePii } from './pii.js'
import { scanDefense } from './defense.js'
import { sanitizeInput } from './sanitize.js'

// ─── guard() — one-liner, sync, no network ──────────────────
export function guard(
  messages: ChatMessage[],
  config?: { pii?: PiiConfig; defense?: DefenseConfig },
): ScanOutput {
  const piiConfig: PiiConfig = { mode: 'redact', locale: 'zh-TW', ...config?.pii }
  const defenseConfig: DefenseConfig = { level: 'standard', action: 'warn', ...config?.defense }

  // Scan all messages for PII
  const allContent = messages.map(m => m.content).join('\n')
  const piiMatches = detectPii(allContent, piiConfig)
  const piiResult = redactText(allContent, piiMatches, piiConfig.mode ?? 'redact')
  const vault = createVault(piiResult.matches)

  // Apply PII cleaning to each message
  const cleanedMessages = applyPiiToMessages(messages, piiConfig)

  // Run defense scan on user/system messages
  const userContent = messages
    .filter(m => m.role === 'user' || m.role === 'system')
    .map(m => m.content)
    .join('\n')
  const defenseResult = scanDefense(userContent, defenseConfig)

  return {
    messages: cleanedMessages,
    pii: piiResult,
    defense: defenseResult,
    vault,
  }
}

function applyPiiToMessages(messages: ChatMessage[], config: PiiConfig): ChatMessage[] {
  return messages.map(msg => {
    const matches = detectPii(msg.content, config)
    if (matches.length === 0) return msg
    const result = redactText(msg.content, matches, config.mode ?? 'redact')
    return { ...msg, content: result.cleaned }
  })
}

// ─── createGuard() — full config with router support ────────
export function createGuard(config: GuardConfig = {}): Guard {
  const piiConfig: PiiConfig | false = config.pii === false
    ? false
    : { mode: 'redact', locale: 'zh-TW', ...config.pii }

  const defenseConfig: DefenseConfig | false = config.defense === false
    ? false
    : { level: 'standard', action: 'warn', ...config.defense }

  const stats: UsageStats = {
    totalTokens: 0,
    totalCost: 0,
    byModel: {},
    byProvider: {},
    dailyCost: 0,
    monthlyCost: 0,
  }

  function scan(messages: ChatMessage[]): ScanOutput {
    // PII layer
    let piiResult: PiiResult = { cleaned: '', matches: [], stats: {} }
    let vault: PiiVault = { id: '', entries: new Map() }
    let cleanedMessages = messages

    if (piiConfig !== false) {
      cleanedMessages = applyPiiToMessages(messages, piiConfig)
      const allContent = messages.map(m => m.content).join('\n')
      const matches = detectPii(allContent, piiConfig)
      piiResult = redactText(allContent, matches, piiConfig.mode ?? 'redact')
      vault = createVault(piiResult.matches)
    }

    // Defense layer
    let defenseResult: DefenseResult = {
      score: 100, grade: 'A', action: 'log', blocked: false, checks: [], undefended: [], coverage: '0/0',
    }
    if (defenseConfig !== false) {
      const userContent = messages
        .filter(m => m.role === 'user' || m.role === 'system')
        .map(m => m.content)
        .join('\n')
      defenseResult = scanDefense(userContent, defenseConfig)
    }

    return { messages: cleanedMessages, pii: piiResult, defense: defenseResult, vault }
  }

  async function chat(_request: ChatRequest): Promise<ChatResponse> {
    throw new Error('Router not configured. Use createGuard({ router: { providers: [...] } }) or call scan() for local-only protection.')
  }

  function usage(): UsageStats {
    return { ...stats }
  }

  function resetUsage(): void {
    stats.totalTokens = 0
    stats.totalCost = 0
    stats.byModel = {}
    stats.byProvider = {}
    stats.dailyCost = 0
    stats.monthlyCost = 0
  }

  function restore(text: string, vault: PiiVault): string {
    return restorePii(text, vault)
  }

  return { scan, chat, usage, resetUsage, restore }
}
