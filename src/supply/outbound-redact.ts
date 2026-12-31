/**
 * Shared redactor for text that may leave the machine, such as `--explain` prompts.
 * Covers bearer tokens, cloud keys, forge tokens, credential assignments, and
 * high-entropy strings that sit next to credential wording.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { detectPii, redactText } from '../core/pii.js'
import { redactSecrets as redactGuardSecrets } from '../guard/redact.js'
import { redactSecrets as redactSupplySecrets } from './rules.js'

const MAX_FIELD = 200

const PATTERNS: { pattern: RegExp; replacement: string }[] = [
  { pattern: /\bAuthorization\s*:\s*Bearer\s+\S+/gi, replacement: 'Authorization: Bearer [redacted]' },
  { pattern: /\bBearer\s+[A-Za-z0-9._\-+=\/]{8,}/gi, replacement: 'Bearer [redacted]' },
  { pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[redacted]' },
  { pattern: /\b(?:ASIA[0-9A-Z]{16})\b/g, replacement: '[redacted]' },
  { pattern: /\bsk-ant-[A-Za-z0-9\-_]{8,}\b/g, replacement: '[redacted]' },
  { pattern: /\bsk-[A-Za-z0-9\-_]{8,}\b/g, replacement: '[redacted]' },
  { pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, replacement: '[redacted]' },
  { pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, replacement: '[redacted]' },
  { pattern: /(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g, replacement: '[redacted]' },
  { pattern: /(?<=(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)s?\s*[=:]\s*)\S+/gi, replacement: '[redacted]' },
  { pattern: /\b((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)s?)\s*[=:]\s*\S+/gi, replacement: '$1=[redacted]' },
]

function shannonEntropy(value: string): number {
  if (value.length === 0) return 0
  const counts = new Map<string, number>()
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1)
  let entropy = 0
  for (const count of counts.values()) {
    const p = count / value.length
    entropy -= p * Math.log2(p)
  }
  return entropy
}

function redactHighEntropy(text: string): string {
  return text.replace(
    /\b((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|credential|auth)[A-Za-z0-9_-]{0,24})\b([^A-Za-z0-9]{0,12})([A-Za-z0-9+/_=-]{16,})/gi,
    (full, label: string, sep: string, value: string) => {
      if (shannonEntropy(value) < 3.5) return full
      return `${label}${sep}[redacted]`
    },
  )
}

/** Redact secrets and PII from one outbound field, then clip it. */
export function redactOutbound(text: string, max = MAX_FIELD): string {
  let out = redactSupplySecrets(text)
  out = redactGuardSecrets(out)
  for (const { pattern, replacement } of PATTERNS) out = out.replace(pattern, replacement)
  out = redactHighEntropy(out)
  const matches = detectPii(out, {
    types: ['email', 'phone', 'api_key', 'credit_card', 'national_id', 'ip_address'],
  })
  if (matches.length > 0) out = redactText(out, matches, 'redact').cleaned
  const flat = out.replace(/\s+/g, ' ').trim()
  return flat.length > max ? `${flat.slice(0, Math.max(0, max - 3))}...` : flat
}

/** Strip ANSI, control characters, and newlines from model commentary before printing. */
export function sanitizeExplanationText(text: string): string {
  return text
    .replace(/\u001B\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\u001B[@-Z\\-_]/g, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
}
