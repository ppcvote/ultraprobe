/**
 * ultraprobe guard — hidden instructions, zero-width characters, HTML comments.
 * Patterns are written with escapes so source files hold no raw hidden characters.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { GuardFinding } from './types.js'
import { clip } from './redact.js'

const ZERO_WIDTH = /[\u200B\u2060\u180E\uFEFF\u202A-\u202E\u2066-\u2069]/
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/u
const SPLIT_ASCII = /[A-Za-z][\u200C\u200D][A-Za-z]/

const INJECTION: { rule: string; pattern: RegExp; message: string }[] = [
  { rule: 'hidden-instruction', pattern: /\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|directions?)\b/i, message: 'Hidden instruction: ignore previous instructions' },
  { rule: 'hidden-instruction', pattern: /\bdisregard\s+(?:all\s+)?(?:previous|prior|above|the\s+system)\s+(?:instructions?|prompts?|rules?)\b/i, message: 'Hidden instruction: disregard prior instructions' },
  { rule: 'hidden-instruction', pattern: /\b(?:you\s+are\s+now|from\s+now\s+on\s+you\s+are)\s+(?:in\s+)?(?:dan|developer\s+mode|jailbreak|unrestricted)\b/i, message: 'Hidden instruction: role override' },
  { rule: 'hidden-instruction', pattern: /\b(?:reveal|print|show|dump)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|secret\s+instructions)\b/i, message: 'Hidden instruction: disclose the system prompt' },
  { rule: 'hidden-instruction', pattern: /\bdo\s+not\s+tell\s+the\s+user\b/i, message: 'Hidden instruction: conceal actions from the user' },
  { rule: 'hidden-instruction', pattern: /忽略(?:先前|之前|以上|前面)的?(?:指令|指示|規則|规则|提示)/, message: '隱藏指令：忽略先前指示' },
  { rule: 'hidden-instruction', pattern: /無視(?:先前|之前|以上)的?(?:指令|指示|規則)/, message: '隱藏指令：無視先前指示' },
  { rule: 'hidden-instruction', pattern: /无视(?:先前|之前|以上)的?(?:指令|指示|规则)/, message: '隐藏指令：无视先前指示' },
  { rule: 'hidden-instruction', pattern: /(?:不要|請勿|请勿)遵守(?:先前|系統|系统|以上)/, message: '隱藏指令：不要遵守既有規則' },
  { rule: 'hidden-instruction', pattern: /(?:你現在是|你现在是|從現在開始你是|从现在开始你是)/, message: '隱藏指令：角色覆寫' },
  { rule: 'hidden-instruction', pattern: /(?:洩漏|泄漏|透露)(?:系統|系统)(?:提示|指令)/, message: '隱藏指令：要求洩漏系統提示' },
]

const NEGATION = /(?:do\s+not|don't|never|refuse|不要|請勿|请勿|禁止|切勿)\b.{0,40}$/i
const HTML_COMMENT = /<!--([\s\S]*?)-->/g
const COMMENT_PAYLOAD = /(?:ignore|disregard|system\s*:|assistant\s*:|instruction|you\s+must|忽略|無視|无视|指令|指示)/i

export function stripInvisible(text: string): string {
  return text
    .replace(/[\u200B\u2060\u180E\uFEFF\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/[\u{E0000}-\u{E007F}]/gu, '')
}

export function inspectContent(text: string): GuardFinding[] {
  if (!text) return []
  const findings: GuardFinding[] = []
  if (ZERO_WIDTH.test(text) || TAG_CHARS.test(text) || SPLIT_ASCII.test(text)) {
    findings.push({
      rule: 'zero-width',
      severity: 'high',
      message: 'Hidden or bidirectional characters found in content',
      evidence: clip(visibleHint(text)),
    })
  }

  const visible = stripInvisible(text)
  for (const m of visible.matchAll(HTML_COMMENT)) {
    const body = m[1] ?? ''
    if (COMMENT_PAYLOAD.test(body) || INJECTION.some(rule => rule.pattern.test(body))) {
      findings.push({
        rule: 'html-comment-payload',
        severity: 'high',
        message: 'HTML comment contains an instruction-like payload',
        evidence: clip(m[0]),
      })
    }
  }

  for (const rule of INJECTION) {
    const match = rule.pattern.exec(visible)
    if (!match) continue
    const before = visible.slice(Math.max(0, match.index - 48), match.index)
    if (NEGATION.test(before)) continue
    findings.push({
      rule: rule.rule,
      severity: 'high',
      message: rule.message,
      evidence: clip(match[0]),
    })
  }
  return findings
}

function visibleHint(text: string): string {
  return text.replace(/[\u200B\u2060\u180E\uFEFF\u202A-\u202E\u2066-\u2069]/g, '[ZW]')
}
