/**
 * ultraprobe — Input Sanitization
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

// Characters that hide or reorder text: bidi embeddings, overrides and isolates,
// zero-width space, word joiner, Mongolian vowel separator and a BOM inside the text.
// ZWJ and ZWNJ (U+200D, U+200C) stay: emoji and several scripts need them.
const HIDDEN = /[\u200B\u2060\u180E\uFEFF\u202A-\u202E\u2066-\u2069]/g
// Unicode Tag characters carry invisible ASCII. Their one legitimate use, a
// subdivision flag (black flag + tag letters + CANCEL TAG), is kept whole.
const TAGS = /\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{3,6}\u{E007F}|[\u{E0000}-\u{E007F}]+/gu

export function sanitizeInput(input: string, maxLength = 10000): string {
  let clean = input.trim().slice(0, maxLength)
  // Remove control characters (keep newline, tab)
  clean = clean.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
  // Remove hidden and bidi characters, and Tag characters outside a flag
  clean = clean.replace(HIDDEN, '')
  clean = clean.replace(TAGS, m => m.codePointAt(0) === 0x1F3F4 ? m : '')
  // Unicode normalization (composes accents; look-alike letters are reported by
  // hasSuspiciousUnicode(), not rewritten here)
  clean = clean.normalize('NFC')
  return clean
}

// Browsers drop tabs and line breaks anywhere in a URL, so "java\tscript:" still runs.
const JAVASCRIPT_URL = new RegExp([...'javascript:'].join('[\\t\\n\\r]*'), 'i')

export function containsMaliciousPatterns(input: string): boolean {
  const patterns = [
    /<script/i,
    JAVASCRIPT_URL,
    /on(?:load|error|click|mouseover|focus)\s*=/i,
    /eval\s*\(/i,
    /import\s*\(/i,
    /__proto__/i,
    /constructor\s*\[/i,
  ]
  return patterns.some(p => p.test(input))
}
