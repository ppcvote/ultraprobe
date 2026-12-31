/**
 * Default-deny redactor for text that may leave the machine, such as `--explain` prompts.
 * Normalize first, mask credential headers, then mask opaque tokens. PII runs last
 * so a phone matcher cannot split a secret before it is removed.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { detectPii, redactText } from '../core/pii.js'
import { redactSecrets as redactSupplySecrets } from './rules.js'

const MAX_FIELD = 200
const OPAQUE_MIN = 20

const PREFIXES: RegExp[] = [
  /\bnpm_[A-Za-z0-9_-]{8,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{8,}\b/g,
  /\bxox[bpar]-[A-Za-z0-9-]{8,}\b/g,
  /\bAIza[A-Za-z0-9_-]{8,}\b/g,
  /\bsk-ant-[A-Za-z0-9_-]{8,}\b/g,
  /\bsk-[A-Za-z0-9_-]{8,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{8,}\b/g,
  /\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{8,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
]

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex: string) => {
      const code = Number.parseInt(hex, 16)
      return Number.isFinite(code) ? String.fromCharCode(code) : _
    })
    .replace(/&#(\d+);/g, (_, dec: string) => {
      const code = Number.parseInt(dec, 10)
      return Number.isFinite(code) ? String.fromCharCode(code) : _
    })
    .replace(/&nbsp;/gi, ' ')
    .replace(/&colon;/gi, ':')
    .replace(/&equals;/gi, '=')
    .replace(/&sol;/gi, '/')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
}

function decodeUrlSeparators(text: string): string {
  let out = text
  for (let i = 0; i < 3; i++) {
    out = out.replace(/%([0-9A-Fa-f]{2})/g, (full, hex: string) => {
      const code = Number.parseInt(hex, 16)
      if (code <= 32 || code === 0x3a || code === 0x3d || code === 0x2f || code === 0x26 || code === 0x3f) {
        return String.fromCharCode(code)
      }
      return full
    })
  }
  return out
}

/** Decode HTML entities and URL-encoded separators, then collapse whitespace. */
export function normalizeOutbound(text: string): string {
  return decodeUrlSeparators(decodeHtmlEntities(text)).replace(/\s+/g, ' ').trim()
}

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

function classCount(value: string): number {
  return Number(/[a-z]/.test(value))
    + Number(/[A-Z]/.test(value))
    + Number(/[0-9]/.test(value))
    + Number(/[+/=_-]/.test(value))
}

function isPathLike(token: string): boolean {
  if (!token.includes('/')) return false
  const parts = token.split('/').filter(Boolean)
  if (parts.length < 2) return false
  const pathish = parts.every(part =>
    part.length < 40
    && (/^[a-z0-9._-]+$/.test(part) || /^[A-Za-z0-9._-]+\.[A-Za-z0-9]{1,8}$/.test(part)),
  )
  if (!pathish) return false
  return /^(?:[A-Za-z]:)?[\\/]/.test(token)
    || token.startsWith('./')
    || token.startsWith('../')
    || token.startsWith('~/')
    || parts.some(part => part.includes('.'))
    || parts.every(part => /^[a-z0-9._-]+$/.test(part))
}

function isHostname(token: string): boolean {
  if (token.length > 253 || /(?:^|\.)eyJ/i.test(token)) return false
  const labels = token.split('.')
  if (labels.length < 2) return false
  if (!labels.every(label =>
    label.length >= 1
    && label.length <= 63
    && /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label),
  )) return false
  return /^[A-Za-z]{2,24}$/.test(labels[labels.length - 1] ?? '')
}

function isJwt(token: string): boolean {
  return /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/.test(token)
}

function isSecretLike(value: string): boolean {
  if (!value) return false
  if (isJwt(value)) return true
  if (PREFIXES.some(pattern => {
    pattern.lastIndex = 0
    return pattern.test(value)
  })) return true
  return isOpaqueToken(value)
}

function isPlainWord(token: string): boolean {
  return /^[A-Za-z]+$/.test(token) || /^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$/.test(token)
}

function isOpaqueToken(token: string): boolean {
  if (isJwt(token)) return true
  if (token.length < OPAQUE_MIN) return false
  if (!/^[A-Za-z0-9+/=_.-]+$/.test(token)) return false
  if (isPlainWord(token) || isPathLike(token) || isHostname(token)) return false
  return classCount(token) >= 2 || shannonEntropy(token) >= 3.5 || /^\d{20,}$/.test(token)
}

function maskJwts(text: string): string {
  return text.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[redacted]')
}

const BENIGN_QUERY_KEYS = new Set([
  'os', 'arch', 'platform', 'version', 'v', 'lang', 'locale', 'format', 'type', 'channel', 'ref',
])

function isPlainQueryValue(value: string): boolean {
  return value.length > 0 && value.length <= 32 && /^[A-Za-z0-9._-]+$/.test(value) && !isSecretLike(value)
}

function isPlainAnchor(value: string): boolean {
  if (!value || value.length > 32) return false
  if (!/^[A-Za-z0-9-]+$/.test(value)) return false
  if (/\d{4,}/.test(value)) return false
  if (/[a-z]/.test(value) && /[A-Z]/.test(value) && /\d/.test(value)) return false
  return !isSecretLike(value)
}

function redactUrl(raw: string): string {
  try {
    const url = new URL(raw)
    if (url.password) url.password = '[redacted]'
    if (url.username && isSecretLike(url.username)) url.username = '[redacted]'
    url.pathname = url.pathname.split('/').map(segment => {
      if (!segment) return segment
      let decoded = segment
      try { decoded = decodeURIComponent(segment) } catch { /* keep raw segment */ }
      return isSecretLike(decoded) ? '[redacted]' : segment
    }).join('/')
    const pairs = [...url.searchParams.entries()]
    url.search = ''
    for (const [key, value] of pairs) {
      const keep = BENIGN_QUERY_KEYS.has(key.toLowerCase()) && isPlainQueryValue(value)
      url.searchParams.append(key, keep ? value : '[redacted]')
    }
    if (url.hash) {
      const fragment = url.hash.slice(1)
      let decoded = fragment
      try { decoded = decodeURIComponent(fragment) } catch { /* keep raw fragment */ }
      url.hash = isPlainAnchor(decoded) ? fragment : '[redacted]'
    }
    return url.toString().replace(/%5Bredacted%5D/gi, '[redacted]')
  } catch {
    return raw
  }
}

function maskHeaders(text: string): string {
  return text.replace(
    /\b((?:Proxy-)?Authorization|X-API-Key|PRIVATE-TOKEN|Cookie)\s*[:=]\s*\S(?:.*?\S)?(?=(?:\s+\b(?:Proxy-)?Authorization\b|\s+\bX-API-Key\b|\s+\bPRIVATE-TOKEN\b|\s+\bCookie\b)|$)/gi,
    '$1: [redacted]',
  )
}

function maskPrivateKeys(text: string): string {
  return text.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    '[redacted]',
  )
}

function maskPrefixes(text: string): string {
  let out = text
  for (const pattern of PREFIXES) out = out.replace(pattern, '[redacted]')
  return out
}

function maskAssignments(text: string): string {
  return text
    .replace(
      /(?<=(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)s?\s*[=:]\s*)\S+/gi,
      '[redacted]',
    )
    .replace(
      /\b((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)s?)\s*[=:]\s*\S+/gi,
      '$1=[redacted]',
    )
}

function maskOpaque(text: string): string {
  return text.replace(/[A-Za-z0-9+/=_.-]{20,}/g, token => isOpaqueToken(token) ? '[redacted]' : token)
}

function protectUrls(text: string): { text: string; urls: string[] } {
  const urls: string[] = []
  const next = text.replace(/https?:\/\/[^\s]+/gi, raw => {
    urls.push(redactUrl(raw))
    return `@@U${urls.length - 1}@@`
  })
  return { text: next, urls }
}

function restoreUrls(text: string, urls: string[]): string {
  return text.replace(/@@U(\d+)@@/g, (_full, index: string) => urls[Number(index)] ?? '')
}

function redactSecretsFirst(text: string): { text: string; urls: string[] } {
  const held = protectUrls(text)
  let out = maskPrivateKeys(held.text)
  out = maskJwts(out)
  out = maskPrefixes(out)
  out = redactSupplySecrets(out)
  out = maskAssignments(out)
  out = maskOpaque(out)
  out = maskHeaders(out)
  return { text: out, urls: held.urls }
}

/** Redact every outbound field. Secrets are removed before PII substitution. */
export function redactOutbound(text: string, max = MAX_FIELD): string {
  const held = redactSecretsFirst(normalizeOutbound(text))
  let out = held.text
  const matches = detectPii(out, {
    types: ['email', 'phone', 'api_key', 'credit_card', 'national_id', 'ip_address'],
  })
  if (matches.length > 0) out = redactText(out, matches, 'redact').cleaned
  out = restoreUrls(out, held.urls)
  return out.length > max ? `${out.slice(0, Math.max(0, max - 3))}...` : out
}

/** Walk any serialized value and redact every string field. */
export function redactOutboundValue(value: unknown, max = MAX_FIELD): unknown {
  if (typeof value === 'string') return redactOutbound(value, max)
  if (Array.isArray(value)) return value.map(item => redactOutboundValue(item, max))
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [key, entry] of Object.entries(value)) out[key] = redactOutboundValue(entry, max)
    return out
  }
  return value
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
