/**
 * ultraprobe guard — redact secrets before they reach the audit log.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { detectPii, redactText } from '../core/pii.js'

const EXTRA: { pattern: RegExp; replacement: string }[] = [
  { pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, replacement: '[PRIVATE_KEY]' },
  { pattern: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bAIza[0-9A-Za-z\-_]{20,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bsk-ant-[A-Za-z0-9\-_]{16,}\b/g, replacement: '[API_KEY]' },
  { pattern: /\bsk-[A-Za-z0-9]{16,}\b/g, replacement: '[API_KEY]' },
  { pattern: /(?<=(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*)\S+/gi, replacement: '[SECRET]' },
]

/** Returns a copy of `text` with credential-like values replaced. */
export function redactSecrets(text: string): string {
  let out = text
  for (const { pattern, replacement } of EXTRA) out = out.replace(pattern, replacement)
  const matches = detectPii(out, { types: ['email', 'api_key', 'credit_card', 'phone'] })
  if (matches.length === 0) return out
  return redactText(out, matches, 'redact').cleaned
}

export function clip(text: string, max = 180): string {
  const flat = text.replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, max - 1)}…`
}
