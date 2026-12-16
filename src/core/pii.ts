/**
 * ultraprobe — PII Detection, Redaction, and Vault
 * Merged from detector.ts + redactor.ts + restore.ts
 * <5ms, zero dependencies, locale-aware (TW/US/intl)
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { PiiType, PiiMatch, PiiConfig, PiiAction, PiiResult, PiiVault } from '../types.js'

// ─── Internal types ─────────────────────────────────────────
interface PatternDef {
  type: PiiType
  pattern: RegExp
  confidence: number
  validator?: (match: string) => boolean
}

// ─── TW Surnames (top 100) ──────────────────────────────────
const TW_SURNAMES = '陳林黃張李王吳劉蔡楊許鄭謝郭洪曾邱廖賴周徐蘇葉莊呂江何蕭羅高潘簡朱鍾彭游詹胡施沈余盧梁趙顏柯翁魏孫戴范方宋鄒鄧杜傅侯曹薛丁卓馬阮董温藍蔣石古紀姚連馮佘齊嚴'

// ─── Luhn algorithm for credit card validation ──────────────
function luhn(num: string): boolean {
  const digits = num.replace(/\D/g, '')
  let sum = 0
  let alt = false
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = parseInt(digits[i], 10)
    if (alt) { n *= 2; if (n > 9) n -= 9 }
    sum += n
    alt = !alt
  }
  return sum % 10 === 0
}

// ─── TW National ID checksum ────────────────────────────────
function twIdChecksum(id: string): boolean {
  const letterMap: Record<string, number> = {
    A:10,B:11,C:12,D:13,E:14,F:15,G:16,H:17,I:34,J:18,K:19,L:20,
    M:21,N:22,O:35,P:23,Q:24,R:25,S:26,T:27,U:28,V:29,W:32,X:30,Y:31,Z:33
  }
  const n = letterMap[id[0]]
  if (!n) return false
  const digits = [Math.floor(n / 10), n % 10, ...id.slice(1).split('').map(Number)]
  const weights = [1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1]
  let sum = 0
  for (let i = 0; i < weights.length; i++) sum += digits[i] * weights[i]
  return sum % 10 === 0
}

// ─── Pattern Registry ───────────────────────────────────────
const PATTERNS: PatternDef[] = [
  // Email (high confidence)
  { type: 'email', confidence: 0.95,
    pattern: /[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*/g },

  // TW Mobile: 09XX-XXX-XXX
  { type: 'phone', confidence: 0.9,
    pattern: /(?:\+?886[\s-]?)?0?9\d{2}[\s-]?\d{3}[\s-]?\d{3}/g },

  // TW Landline: 0X-XXXX-XXXX
  { type: 'phone', confidence: 0.85,
    pattern: /(?:\+?886[\s-]?)?0[2-8][\s-]?\d{4}[\s-]?\d{4}/g },

  // US Phone: (XXX) XXX-XXXX
  { type: 'phone', confidence: 0.85,
    pattern: /(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}/g },

  // International phone (generic)
  { type: 'phone', confidence: 0.6,
    pattern: /\+\d{1,3}[\s.-]?\d{4,14}/g },

  // Chinese name: surname + 1-2 given name chars, followed by non-CJK boundary
  { type: 'name', confidence: 0.7,
    pattern: new RegExp(`[${TW_SURNAMES}][\\u4e00-\\u9fff]{1,2}(?=[的是了在有和與或，。、！？\\s]|$)`, 'g') },

  // English name: First Last. The words are joined by whitespace other than a
  // line break: "Name: John Smith\nEmail: ..." must not match "John Smith\nEmail".
  { type: 'name', confidence: 0.5,
    pattern: /(?:(?:Mr|Mrs|Ms|Dr|Prof)\.?[^\S\r\n\u2028\u2029]+)?[A-Z][a-z]{1,20}[^\S\r\n\u2028\u2029]+[A-Z][a-z]{1,20}(?:[^\S\r\n\u2028\u2029]+[A-Z][a-z]{1,20})?/g },

  // TW National ID: A123456789
  { type: 'national_id', confidence: 0.95,
    pattern: /[A-Z][12]\d{8}/g,
    validator: twIdChecksum },

  // TW ARC: AB12345678
  { type: 'national_id', confidence: 0.9,
    pattern: /[A-Z]{2}\d{8}/g },

  // Credit Cards (Visa, MC, Amex, JCB)
  { type: 'credit_card', confidence: 0.9,
    pattern: /(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|35\d{2})[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{3,4}/g,
    validator: (m) => luhn(m) },

  // IPv4
  { type: 'ip_address', confidence: 0.85,
    pattern: /(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)/g },

  // API Keys
  { type: 'api_key', confidence: 0.95,
    pattern: /sk-[a-zA-Z0-9]{20,}/g },
  { type: 'api_key', confidence: 0.95,
    pattern: /sk-ant-[a-zA-Z0-9-]{20,}/g },
  { type: 'api_key', confidence: 0.95,
    pattern: /AKIA[0-9A-Z]{16}/g },
  { type: 'api_key', confidence: 0.9,
    pattern: /gh[psor]_[a-zA-Z0-9]{36,}/g },
  { type: 'api_key', confidence: 0.9,
    pattern: /[sp]k_(?:live|test)_[a-zA-Z0-9]{24,}/g },
  { type: 'api_key', confidence: 0.9,
    pattern: /AIza[0-9A-Za-z\-_]{35}/g },

  // TW Address
  { type: 'address', confidence: 0.8,
    pattern: /[\u4e00-\u9fff]{2,4}(?:市|縣)[\u4e00-\u9fff]{2,4}(?:區|鎮|鄉)[\u4e00-\u9fff]{2,10}(?:路|街|大道|巷|弄)[\d\u4e00-\u9fff]*(?:號|樓)/g },

  // Date of Birth: YYYY-MM-DD
  { type: 'date_of_birth', confidence: 0.7,
    pattern: /(?:19|20)\d{2}[\/-](?:0[1-9]|1[0-2])[\/-](?:0[1-9]|[12]\d|3[01])/g },

  // TW ROC date: 民國YYY年MM月DD日
  { type: 'date_of_birth', confidence: 0.8,
    pattern: /民國?\s?\d{2,3}\s?年\s?(?:0?[1-9]|1[0-2])\s?月\s?(?:0?[1-9]|[12]\d|3[01])\s?日/g },

  // Bank account (TW: 10-16 digits after context)
  { type: 'bank_account', confidence: 0.7,
    pattern: /(?:帳號|account|acct)[\s:：]*\d{10,16}/gi },
]

// ─── Detect PII ─────────────────────────────────────────────
export function detectPii(text: string, config: PiiConfig = {}): PiiMatch[] {
  const activeTypes = new Set<PiiType | string>(
    config.types || ['email', 'phone', 'name', 'address', 'national_id', 'credit_card', 'ip_address', 'api_key', 'date_of_birth', 'bank_account']
  )
  if (config.exclude) {
    for (const t of config.exclude) activeTypes.delete(t)
  }

  const allowSet = new Set(config.allowList || [])
  const matches: PiiMatch[] = []

  // Built-in patterns
  for (const def of PATTERNS) {
    if (!activeTypes.has(def.type)) continue
    def.pattern.lastIndex = 0
    let m: RegExpExecArray | null
    while ((m = def.pattern.exec(text)) !== null) {
      const value = m[0]
      if (allowSet.has(value)) continue
      if (def.validator && !def.validator(value)) continue
      matches.push({
        type: def.type,
        value,
        start: m.index,
        end: m.index + value.length,
        replacement: '',
        confidence: def.confidence,
      })
    }
  }

  // Custom patterns
  if (config.custom) {
    for (const c of config.custom) {
      c.pattern.lastIndex = 0
      let m: RegExpExecArray | null
      while ((m = c.pattern.exec(text)) !== null) {
        const value = m[0]
        if (allowSet.has(value)) continue
        matches.push({
          type: c.type as PiiType,
          value,
          start: m.index,
          end: m.index + value.length,
          replacement: '',
          confidence: 0.8,
        })
      }
    }
  }

  // Deduplicate overlapping matches (prefer higher confidence)
  matches.sort((a, b) => a.start - b.start || b.confidence - a.confidence)
  const deduped: PiiMatch[] = []
  let lastEnd = -1
  for (const match of matches) {
    if (match.start >= lastEnd) {
      deduped.push(match)
      lastEnd = match.end
    }
  }

  return deduped
}

// ─── Mask helpers ───────────────────────────────────────────
function maskValue(type: PiiType, value: string): string {
  switch (type) {
    case 'email': {
      const [local, domain] = value.split('@')
      return `${local[0]}***@${domain?.[0] ?? ''}***.${domain?.split('.').pop() ?? 'com'}`
    }
    case 'phone':
      return value.slice(0, 4) + '-***-' + value.slice(-3)
    case 'name':
      return value[0] + '*'.repeat(Math.max(1, value.length - 1))
    case 'credit_card': {
      const digits = value.replace(/\D/g, '')
      return '****-****-****-' + digits.slice(-4)
    }
    case 'national_id':
      return value[0] + '*'.repeat(value.length - 1)
    case 'ip_address':
      return value.split('.').map((seg, i) => i === 0 ? seg : '***').join('.')
    case 'api_key':
      return value.slice(0, 6) + '...' + value.slice(-4)
    case 'address':
      return value.slice(0, 3) + '***'
    case 'date_of_birth':
      return '****-**-**'
    case 'bank_account':
      return '****' + value.slice(-4)
    default:
      return '***'
  }
}

// Simple sync hash fallback (for environments without crypto.subtle)
function simpleHash(str: string): string {
  let hash = 0
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i)
    hash = ((hash << 5) - hash) + char
    hash |= 0
  }
  return Math.abs(hash).toString(16).slice(0, 8)
}

// ─── Redact Text ────────────────────────────────────────────
export function redactText(
  text: string,
  matches: PiiMatch[],
  mode: PiiAction = 'redact',
): PiiResult {
  if (matches.length === 0) {
    return { cleaned: text, matches: [], stats: {} }
  }

  // Sort by position descending (replace from end to preserve indices)
  const sorted = [...matches].sort((a, b) => b.start - a.start)
  const counters: Record<string, number> = {}
  const stats: Record<string, number> = {}
  let result = text

  for (const match of sorted) {
    const typeKey = match.type.toUpperCase()
    counters[typeKey] = (counters[typeKey] || 0) + 1
    stats[match.type] = (stats[match.type] || 0) + 1

    let replacement: string
    switch (mode) {
      case 'redact':
        replacement = `[${typeKey}_${counters[typeKey]}]`
        break
      case 'mask':
        replacement = maskValue(match.type, match.value)
        break
      case 'hash':
        replacement = `[${typeKey}_${simpleHash(match.value)}]`
        break
      case 'warn':
        replacement = match.value // Don't replace, just warn
        break
      default:
        replacement = `[${typeKey}]`
    }

    match.replacement = replacement
    result = result.slice(0, match.start) + replacement + result.slice(match.end)
  }

  // Re-sort matches by position ascending for output
  const outputMatches = [...sorted].reverse()

  return { cleaned: result, matches: outputMatches, stats }
}

// ─── Vault: round-trip PII protection ───────────────────────
let vaultCounter = 0

export function createVault(matches: PiiMatch[]): PiiVault {
  const id = `vault_${Date.now()}_${++vaultCounter}`
  const entries = new Map<string, string>()

  for (const match of matches) {
    if (match.replacement && match.replacement !== match.value) {
      entries.set(match.replacement, match.value)
    }
  }

  return { id, entries }
}

export function restore(text: string, vault: PiiVault): string {
  // Longest first: in mask mode one placeholder can be the start of another.
  const placeholders = [...vault.entries.keys()].filter(Boolean).sort((a, b) => b.length - a.length)
  if (placeholders.length === 0) return text
  const anyPlaceholder = new RegExp(placeholders.map(p => p.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')).join('|'), 'g')
  // One pass with a replacer function. A replacement *string* would interpret
  // "$&" or "$$" inside the original value, and repeated passes could loop.
  return text.replace(anyPlaceholder, placeholder => vault.entries.get(placeholder) ?? placeholder)
}
