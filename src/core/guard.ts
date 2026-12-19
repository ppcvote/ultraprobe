/**
 * ultraprobe — Guard Orchestrator
 * guard() one-liner + createGuard() factory
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type {
  ChatMessage, ChatInputMessage, ChatContentPart, GuardConfig, PiiConfig, DefenseConfig,
  ScanOutput, PiiResult, DefenseResult, Guard, UsageStats, PiiVault,
  ChatRequest, ChatResponse, PiiMatch,
} from '../types.js'
import { detectPii } from './pii.js'
import { redactText, createVault, restore as restorePii } from './pii.js'
import { scanDefense } from './defense.js'
import { routeRequest } from '../router/router.js'

// ─── guard() — one-liner, sync, no network ──────────────────
export function guard(messages: ChatMessage[], config?: { pii?: PiiConfig; defense?: DefenseConfig }): ScanOutput
export function guard(
  messages: ChatInputMessage[],
  config?: { pii?: PiiConfig; defense?: DefenseConfig },
): ScanOutput<ChatInputMessage>
export function guard(
  messages: ChatInputMessage[],
  config?: { pii?: PiiConfig; defense?: DefenseConfig },
): ScanOutput<ChatInputMessage> {
  return createGuard(config).scan(messages)
}

/** Content parts whose payload is not text. It is passed on unscanned; a `text` field is scanned. */
const MEDIA_PARTS = new Set(['image_url', 'image', 'input_audio', 'file'])

/**
 * The texts inside a message: one for string content, one per part for array
 * content. Throws on anything else, because content that cannot be read would
 * reach the model unchecked while the report says "no PII found".
 */
function textsOf({ content }: ChatInputMessage, index: number): string[] {
  const at = `messages[${index}].content`
  if (typeof content === 'string') return [content]
  if (content === null || content === undefined) return ['']
  if (!Array.isArray(content)) {
    throw new TypeError(`${at} must be a string, an array of content parts, or null; got ${typeof content}.`)
  }
  return content.map((part: ChatContentPart | null, i) => {
    const isMedia = part && MEDIA_PARTS.has(part.type)
    if ((part?.type === 'text' || isMedia) && typeof part?.text === 'string') return part.text
    if (isMedia) return ''
    const got = typeof part === 'object' && part ? `type ${JSON.stringify(part.type)}` : typeof part
    throw new TypeError(`${at}[${i}] must be { type: 'text', text: string } or one of ${[...MEDIA_PARTS].join(', ')}; got ${got}.`)
  })
}

/**
 * Redact a conversation as one text, so placeholders are numbered across all
 * messages. Numbering each message on its own gave two people the same
 * [EMAIL_1], and restoring a reply could then insert the wrong person's data.
 */
function redactMessages<M extends ChatInputMessage>(messages: M[], config: PiiConfig): { messages: M[]; pii: PiiResult } {
  const all: PiiMatch[] = []
  let offset = 0
  const scanned = messages.map((msg, i) => textsOf(msg, i).map(text => {
    const matches = detectPii(text, config)
    const start = offset
    for (const m of matches) {
      m.start += start
      m.end += start
    }
    all.push(...matches)
    offset += text.length + 1  // + the joining newline
    return { text, start, matches }
  }))

  // redactText() fills in `replacement` on these same match objects.
  const joined = scanned.flat().map(s => s.text).join('\n')
  const pii = redactText(joined, all, config.mode ?? 'redact')

  const cleaned = messages.map((msg, i) => {
    if (scanned[i].every(s => s.matches.length === 0)) return msg
    const texts = scanned[i].map(({ text, start, matches }) => {
      let result = ''
      let cursor = 0
      for (const m of matches) {  // ascending and non-overlapping
        result += text.slice(cursor, m.start - start) + m.replacement
        cursor = m.end - start
      }
      return result + text.slice(cursor)
    })
    const content = Array.isArray(msg.content)
      ? msg.content.map((part, j) => typeof part.text === 'string' ? { ...part, text: texts[j] } : part)
      : texts[0]
    return { ...msg, content }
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

  function scanLayers<M extends ChatInputMessage>(messages: M[], usePii: boolean, useDefense: boolean): ScanOutput<M> {
    // PII layer
    let piiResult: PiiResult = { cleaned: '', matches: [], stats: {} }
    let vault: PiiVault = { id: '', entries: new Map() }
    let cleanedMessages = messages

    if (usePii && piiConfig !== false) {
      ({ messages: cleanedMessages, pii: piiResult } = redactMessages(messages, piiConfig))
      vault = createVault(piiResult.matches)
    }

    // Defense layer
    let defenseResult: DefenseResult = {
      score: 100, grade: 'A', action: 'log', blocked: false, checks: [], undefended: [], coverage: '0/0',
    }
    if (useDefense && defenseConfig !== false) {
      const userContent = messages
        .flatMap((m, i) => m.role === 'user' || m.role === 'system' ? textsOf(m, i) : [])
        .join('\n')
      defenseResult = scanDefense(userContent, defenseConfig)
    }

    return { messages: cleanedMessages, pii: piiResult, defense: defenseResult, vault }
  }

  function scan<M extends ChatInputMessage>(messages: M[]): ScanOutput<M> {
    return scanLayers(messages, true, true)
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
    const input = scanLayers(request.messages, usePii, useDefense)

    if (useDefense && input.defense.blocked) {
      throw new Error(`Request blocked by defense scan: score ${input.defense.score} (${input.defense.grade}) is below the threshold. Nothing was sent.`)
    }

    const response = await routeRequest({ ...request, messages: input.messages }, config.router)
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
      // Object.hasOwn: a model named "constructor" must not write to Object.prototype's keys.
      const entry = Object.hasOwn(group, key) ? group[key] : (group[key] = { tokens: 0, cost: 0, requests: 0 })
      entry.tokens += tokens
      entry.cost += cost
      entry.requests += 1
    }
  }

  const copyGroup = (group: UsageStats['byModel']) =>
    Object.fromEntries(Object.entries(group).map(([key, entry]) => [key, { ...entry }]))

  /** A snapshot: later calls do not change it, and changing it does not change the counters. */
  function usage(): UsageStats {
    rollPeriod()
    return { ...stats, byModel: copyGroup(stats.byModel), byProvider: copyGroup(stats.byProvider) }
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
