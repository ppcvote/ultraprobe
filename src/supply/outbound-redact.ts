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
const LETTER_ENTROPY_OPAQUE = 3.5

function letterEntropy(value: string): number {
  return shannonEntropy(value.toLowerCase())
}

const PREFIXES: RegExp[] = [
  /\bnpm_[A-Za-z0-9_-]{8,}\b/gi,
  /\bglpat-[A-Za-z0-9_-]{8,}\b/gi,
  /\bxox[bpar]-[A-Za-z0-9-]{8,}\b/gi,
  /\bAIza[A-Za-z0-9_-]{8,}\b/gi,
  /\bsk-ant-[A-Za-z0-9_-]{8,}\b/gi,
  /\bsk-[A-Za-z0-9_-]{8,}\b/gi,
  /\bgithub_pat_[A-Za-z0-9_]{8,}\b/gi,
  /\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{8,}\b/gi,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/gi,
  /\btok_live_[A-Za-z0-9_-]{8,}\b/gi,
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

function stripZeroWidth(text: string): string {
  return text.replace(/[\u200B-\u200D\u2060\uFEFF]/g, '')
}

/** Strip zero-width chars, decode HTML entities and URL-encoded separators, then collapse whitespace. */
export function normalizeOutbound(text: string): string {
  return decodeUrlSeparators(decodeHtmlEntities(stripZeroWidth(text))).replace(/\s+/g, ' ').trim()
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
  return /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/i.test(token)
}

function isJwtSegment(label: string): boolean {
  return /^eyJ[A-Za-z0-9_-]{8,}$/i.test(label)
}

function hasSecretPrefix(value: string): boolean {
  return PREFIXES.some(pattern => {
    pattern.lastIndex = 0
    return pattern.test(value)
  })
}

function vowelRatio(value: string): number {
  if (value.length === 0) return 0
  return (value.match(/[aeiou]/gi) ?? []).length / value.length
}

function isWordLikePart(part: string): boolean {
  if (!/^(?:[a-z]{2,}|[A-Z][a-z]+|[A-Z]{2,})$/.test(part)) return false
  return vowelRatio(part) >= 0.2
}

function camelCaseParts(token: string): string[] | null {
  if (!/^[A-Za-z]+$/.test(token) || !/[a-z]/.test(token) || !/[A-Z]/.test(token)) return null
  const parts = token.split(/(?=[A-Z])/).filter(Boolean)
  if (parts.length < 2) return null
  const [first, ...rest] = parts
  if (!first || !(/^[a-z]+$/.test(first) || /^[A-Z][a-z]+$/.test(first))) return null
  if (!rest.every(part => /^[A-Z][a-z]+$/.test(part))) return null
  return parts
}

function separatedWordParts(token: string): string[] | null {
  if (!/^[A-Za-z]+(?:[_-][A-Za-z]+)+$/.test(token)) return null
  return token.split(/[_-]/)
}

/** Letter-only or snake/kebab identifiers stay readable only when they are word-like and below the opaque entropy floor. */
function isWordLikeIdentifier(token: string): boolean {
  if (letterEntropy(token) >= LETTER_ENTROPY_OPAQUE) return false
  const camel = camelCaseParts(token)
  if (camel) return camel.every(isWordLikePart)
  const separated = separatedWordParts(token)
  if (separated) return separated.every(isWordLikePart)
  if (!/^[A-Za-z]{20,}$/.test(token)) return false
  if (!(/^[a-z]+$/.test(token) || /^[A-Z]+$/.test(token) || /^[A-Z][a-z]+$/.test(token))) return false
  return vowelRatio(token) >= 0.28
}

function looksRandomLetterRun(token: string): boolean {
  if (token.length < OPAQUE_MIN) return false
  if (!/^[A-Za-z]+(?:[_-][A-Za-z]+)*$/.test(token) && !/^[A-Za-z]+$/.test(token)) return false
  if (isWordLikeIdentifier(token)) return false
  const lettersOnly = /^[A-Za-z]+$/.test(token)
  if (!lettersOnly && !separatedWordParts(token) && !camelCaseParts(token)) return false
  const irregularCase = lettersOnly
    && /[a-z]/.test(token)
    && /[A-Z]/.test(token)
    && camelCaseParts(token) === null
  return irregularCase || vowelRatio(token) < 0.28 || letterEntropy(token) >= LETTER_ENTROPY_OPAQUE
}

function isSecretHostLabel(label: string): boolean {
  if (!label) return false
  if (isJwtSegment(label) || hasSecretPrefix(label)) return true
  if (looksRandomLetterRun(label)) return true
  if (label.length < OPAQUE_MIN) return false
  if (!/^[A-Za-z0-9_-]+$/.test(label)) return false
  if (isWordLikeIdentifier(label)) return false
  if (/^[a-z0-9]+(?:-[a-z0-9]+)+$/.test(label) && !looksRandomLetterRun(label.replace(/-/g, ''))) return false
  return classCount(label) >= 2 || shannonEntropy(label) >= 3.5 || /^\d{20,}$/.test(label)
}

function maskHost(host: string, originalHost = host): string {
  const labels = host.split('.')
  const originalLabels = originalHost.split('.')
  const source = originalLabels.length === labels.length ? originalLabels : labels
  const masked = labels.map((label, index) => {
    const original = source[index] ?? label
    return isSecretHostLabel(original) || isSecretHostLabel(label) ? '[redacted]' : label
  })
  for (let i = 0; i < labels.length; i++) {
    if (!isJwtSegment(labels[i] ?? '')) continue
    const second = labels[i + 1] ?? ''
    const third = labels[i + 2] ?? ''
    if (!/^[A-Za-z0-9_-]+$/.test(second) || !/^[A-Za-z0-9_-]+$/.test(third)) continue
    masked[i] = '[redacted]'
    masked[i + 1] = '[redacted]'
    masked[i + 2] = '[redacted]'
    i += 2
  }
  return masked.join('.')
}

function isSecretLike(value: string): boolean {
  if (!value) return false
  if (isJwt(value)) return true
  if (hasSecretPrefix(value)) return true
  return isOpaqueToken(value)
}

function isPlainWord(token: string): boolean {
  if (isWordLikeIdentifier(token)) return true
  return /^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$/.test(token) && token.length < OPAQUE_MIN
}

function hostnameHasSecretLabel(token: string): boolean {
  return token.split('.').some(label => isSecretHostLabel(label))
}

function isOpaqueToken(token: string): boolean {
  if (isJwt(token)) return true
  if (looksRandomLetterRun(token)) return true
  if (token.length < OPAQUE_MIN) return false
  if (!/^[A-Za-z0-9+/=_.-]+$/.test(token)) return false
  if (isPlainWord(token) || isPathLike(token)) return false
  if (isHostname(token) && !hostnameHasSecretLabel(token)) return false
  return classCount(token) >= 2 || shannonEntropy(token) >= 3.5 || /^\d{20,}$/.test(token)
}

function maskJwts(text: string): string {
  return text.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/gi, '[redacted]')
}

const BENIGN_QUERY_KEYS = new Set([
  'os', 'arch', 'platform', 'version', 'v', 'lang', 'locale', 'format', 'type', 'channel', 'ref',
])

function isVersionShaped(value: string): boolean {
  return /^v?\d+(?:\.\d+){0,3}$/.test(value)
}

function isEnumOrVersion(value: string): boolean {
  if (!/^[a-z0-9._-]{1,24}$/.test(value)) return false
  if (isVersionShaped(value)) return true
  if (/^(?:amd64|arm64|x86_64|win32|linux|darwin)$/.test(value)) return true
  return !(/[a-z]/.test(value) && /\d/.test(value))
}

function isLineAnchor(value: string): boolean {
  return /^L\d+(?:-L\d+)?$/.test(value)
}

function isPlainAnchor(value: string): boolean {
  if (isLineAnchor(value)) return true
  return isEnumOrVersion(value) && !isSecretLike(value)
}

function decodePart(value: string): string {
  try { return decodeURIComponent(value) } catch { return value }
}

const AWS_SECRET = /(?<![A-Za-z0-9+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g

function isAwsSecretShape(value: string): boolean {
  return value.length === 40
    && /^[A-Za-z0-9/+=]+$/.test(value)
    && /[A-Z]/.test(value)
    && /[a-z]/.test(value)
    && /\d/.test(value)
}

function maskAwsSecrets(text: string): string {
  return text.replace(AWS_SECRET, match => isAwsSecretShape(match) ? '[redacted]' : match)
}

function maskKnownSecrets(text: string): string {
  let out = maskPrivateKeys(text)
  out = maskJwts(out)
  out = maskPrefixes(out)
  out = maskAwsSecrets(out)
  return out
}

function maskHostnamesInText(text: string): string {
  return text.replace(/\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b/g, host => maskHost(host, host))
}

function maskSecrets(text: string): string {
  let out = maskKnownSecrets(text)
  out = redactSupplySecrets(out)
  out = maskAssignments(out)
  out = maskHostnamesInText(out)
  out = maskOpaque(out)
  return out
}

function maskJoinedPath(pathname: string): string {
  const parts = pathname.split('/')
  for (let i = 0; i < parts.length; i++) {
    for (let n = 2; n <= 4 && i + n <= parts.length; n++) {
      const joined = parts.slice(i, i + n).join('/')
      if (!joined || joined.includes('[redacted]')) continue
      if (isAwsSecretShape(joined) || maskKnownSecrets(joined) !== joined) {
        for (let k = 0; k < n; k++) parts[i + k] = k === 0 ? '[redacted]' : ''
      }
    }
  }
  return parts.filter((part, index) => part !== '' || index === 0 || index === parts.length - 1).join('/')
    || pathname
}

const CREDENTIAL_WORDS = /^(?:password|passwd|pwd|secret|token|api[_-]?key|credential)$/i
const CREDENTIAL_KEYS = /^(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|sig|signature)$/i

function maskPathSegment(segment: string): string {
  const decoded = decodePart(segment)
  const masked = maskSecrets(decoded)
  if (masked === decoded && !isSecretLike(decoded)) return segment
  return '[redacted]'
}

function originalHostname(raw: string): string | undefined {
  const match = /^https?:\/\/([^/?#]+)/i.exec(raw)
  if (!match?.[1]) return undefined
  let authority = match[1]
  const at = authority.lastIndexOf('@')
  if (at >= 0) authority = authority.slice(at + 1)
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']')
    return end >= 0 ? authority.slice(1, end) : authority
  }
  return authority.replace(/:\d+$/, '')
}

function rewriteParsedUrl(url: URL, raw: string): string {
  const userinfo = url.username || url.password ? '[redacted]@' : ''
  const rawPath = maskKnownSecrets(url.pathname)
  const path = maskJoinedPath(rawPath.split('/').map(segment => segment ? maskPathSegment(segment) : '').join('/'))
  const pairs = [...url.searchParams.entries()].map(([key, value]) => {
    const maskedKey = maskSecrets(key)
    const maskedValue = maskSecrets(value)
    const keep = BENIGN_QUERY_KEYS.has(key.toLowerCase())
      && maskedKey === key
      && isEnumOrVersion(maskedValue)
    return `${maskedKey}=${keep ? maskedValue : '[redacted]'}`
  })
  let hash = ''
  if (url.hash) {
    const fragment = decodePart(url.hash.slice(1))
    const masked = maskSecrets(fragment)
    const credentialWord = /^[A-Za-z]+$/.test(fragment) && CREDENTIAL_WORDS.test(fragment)
    const preceded = [...url.searchParams.keys()].some(key => CREDENTIAL_KEYS.test(key))
    if (credentialWord && preceded) hash = '#[redacted]'
    else if (credentialWord) hash = `#${fragment}`
    else hash = isPlainAnchor(masked) ? `#${masked}` : '#[redacted]'
  }
  const query = pairs.length > 0 ? `?${pairs.join('&')}` : ''
  const port = url.port ? `:${url.port}` : ''
  return `${url.protocol}//${userinfo}${maskHost(url.hostname, originalHostname(raw) ?? url.hostname)}${port}${path}${query}${hash}`
}

function splitTrailingPunctuation(raw: string): { url: string; trail: string } {
  const match = /^(.*?)([)\].,;:!?'"]*)$/.exec(raw)
  return { url: match?.[1] || raw, trail: match?.[2] ?? '' }
}

function rewriteUrls(text: string): string {
  return text.split(/(https?:\/\/[^\s]+)/gi).map(part => {
    if (!/^https?:\/\//i.test(part)) return maskSecrets(part)
    const { url, trail } = splitTrailingPunctuation(part)
    const scrubbed = maskKnownSecrets(url)
    try {
      return rewriteParsedUrl(new URL(scrubbed), scrubbed) + trail
    } catch {
      return maskSecrets(url) + trail
    }
  }).join('')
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
  return text.replace(/[A-Za-z0-9+/=_.-]{20,}/g, token => {
    if (token.includes('.') && isHostname(token.split('/')[0] ?? token)) {
      const host = token.split('/')[0] ?? token
      const maskedHost = maskHost(host, host)
      if (maskedHost !== host) return token.replace(host, maskedHost)
    }
    return isOpaqueToken(token) ? '[redacted]' : token
  })
}

/** Redact every outbound field. Secrets are removed before PII substitution. */
function redactPiiOutsideHosts(text: string): string {
  return text.split(/(https?:\/\/[^\s]+)/gi).map(part => {
    const types = /^https?:\/\//i.test(part)
      ? ['email', 'phone', 'api_key', 'credit_card', 'national_id'] as const
      : ['email', 'phone', 'api_key', 'credit_card', 'national_id', 'ip_address'] as const
    const matches = detectPii(part, { types: [...types] })
    return matches.length === 0 ? part : redactText(part, matches, 'redact').cleaned
  }).join('')
}

/** True when the outbound secret detectors would mask a credential-shaped value. */
export function outboundHasCredential(text: string): boolean {
  const normalized = normalizeOutbound(text)
  const masked = maskSecrets(maskJwts(maskHeaders(maskPrefixes(maskPrivateKeys(normalized)))))
  return masked !== normalized
}

export function redactOutbound(text: string, max = MAX_FIELD): string {
  const out = redactPiiOutsideHosts(rewriteUrls(maskHeaders(normalizeOutbound(text))))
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
