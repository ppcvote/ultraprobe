/**
 * ultraprobe — Guard Orchestrator
 * guard() one-liner + createGuard() factory
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type {
  ChatMessage, GuardConfig, PiiConfig, DefenseConfig,
  ScanOutput, PiiResult, DefenseResult, Guard, UsageStats, PiiVault,
  ChatRequest, ChatResponse, PiiMatch,
} from '../types.js'
import { detectPii } from './pii.js'
import { redactText, createVault, restore as restorePii } from './pii.js'
import { scanDefense } from './defense.js'
import { routeRequest } from '../router/router.js'

// ─── guard() — one-liner, sync, no network ──────────────────
export function guard(
  messages: ChatMessage[],
  config?: { pii?: PiiConfig; defense?: DefenseConfig },
): ScanOutput {
  const piiConfig: PiiConfig = { mode: 'redact', locale: 'zh-TW', ...config?.pii }
  const defenseConfig: DefenseConfig = { level: 'standard', action: 'warn', ...config?.defense }

  // Scan and clean all messages for PII
  const { messages: cleanedMessages, pii: piiResult } = redactMessages(messages, piiConfig)
  const vault = createVault(piiResult.matches)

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

/**
 * Redact a conversation as one text, so placeholders are numbered across all
 * messages. Numbering each message on its own gave two people the same
 * [EMAIL_1], and restoring a reply could then insert the wrong person's data.
 */
function redactMessages(messages: ChatMessage[], config: PiiConfig): { messages: ChatMessage[]; pii: PiiResult } {
  const perMessage: PiiMatch[][] = []
  const starts: number[] = []
  let offset = 0
  for (const msg of messages) {
    starts.push(offset)
    perMessage.push(detectPii(msg.content, config)
      .map(m => ({ ...m, start: m.start + offset, end: m.end + offset })))
    offset += msg.content.length + 1  // + the joining newline
  }

  // redactText() fills in `replacement` on these same match objects.
  const pii = redactText(messages.map(m => m.content).join('\n'), perMessage.flat(), config.mode ?? 'redact')

  const cleaned = messages.map((msg, i) => {
    if (perMessage[i].length === 0) return msg
    let content = ''
    let cursor = 0
    for (const m of perMessage[i]) {  // ascending and non-overlapping
      content += msg.content.slice(cursor, m.start - starts[i]) + m.replacement
      cursor = m.end - starts[i]
    }
    return { ...msg, content: content + msg.content.slice(cursor) }
  })
  return { messages: cleaned, pii }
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
      ({ messages: cleanedMessages, pii: piiResult } = redactMessages(messages, piiConfig))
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

  async function chat(request: ChatRequest): Promise<ChatResponse> {
    if (!config.router || config.router.providers.length === 0) {
      throw new Error('Router not configured. Use createGuard({ router: { providers: [...] } }) or call scan() for local-only protection.')
    }
    if (request.stream) {
      throw new Error('chat() does not support stream: true. Send the request without it.')
    }

    const usePii = piiConfig !== false && !request._skipPii
    const useDefense = defenseConfig !== false && !request._skipDefense
    const input = scan(request.messages)

    if (useDefense && input.defense.blocked) {
      throw new Error(`Request blocked by defense scan: score ${input.defense.score} (${input.defense.grade}) is below the threshold. Nothing was sent.`)
    }

    const response = await routeRequest(
      { ...request, messages: usePii ? input.messages : request.messages },
      config.router,
    )
    recordUsage(response)

    if (usePii) {
      // Placeholders in the answer are left as they are: build a vault from
      // pii.input.matches with createVault() and call restore() to resolve them.
      const answer = response.choices.map(c => c.message?.content ?? '').join('\n')
      response._guard.pii = {
        input: input.pii,
        output: redactText(answer, detectPii(answer, piiConfig), piiConfig.mode ?? 'redact'),
      }
    }
    if (useDefense) response._guard.defense = input.defense
    return response
  }

  // dailyCost and monthlyCost cover the current UTC day and month.
  let period = new Date().toISOString().slice(0, 10)

  function rollPeriod(): void {
    const today = new Date().toISOString().slice(0, 10)
    if (today === period) return
    stats.dailyCost = 0
    if (today.slice(0, 7) !== period.slice(0, 7)) stats.monthlyCost = 0
    period = today
  }

  function recordUsage({ model, usage: { total_tokens: tokens }, _guard }: ChatResponse): void {
    rollPeriod()
    const cost = _guard.cost.totalCost
    stats.totalTokens += tokens
    stats.totalCost += cost
    stats.dailyCost += cost
    stats.monthlyCost += cost
    for (const [group, key] of [[stats.byModel, model], [stats.byProvider, _guard.provider]] as const) {
      const entry = group[key] ??= { tokens: 0, cost: 0, requests: 0 }
      entry.tokens += tokens
      entry.cost += cost
      entry.requests += 1
    }
  }

  function usage(): UsageStats {
    rollPeriod()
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
