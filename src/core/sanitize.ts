/**
 * ultraprobe — Input Sanitization
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

// Characters that hide or reorder text: bidi embeddings, overrides and isolates,
// zero-width space, word joiner, Mongolian vowel separator and a BOM inside the text.
// ZWJ and ZWNJ (U+200D, U+200C) stay: emoji and several scripts need them.
const HIDDEN = /[\u200B\u2060\u180E\uFEFF\u202A-\u202E\u2066-\u2069]/g
const CONTROL = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g
// Unicode Tag characters carry invisible ASCII. Their one legitimate use is the three
// recommended subdivision flags (England, Scotland, Wales), which are kept whole.
// Any other black flag + tag run could spell a hidden instruction and is removed.
const TAGS = /\u{1F3F4}\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073})\u{E007F}|[\u{E0000}-\u{E007F}]+/gu

/** Removes control, hidden and bidi characters, and Tag characters outside a flag. */
function stripInvisible(text: string): string {
  return text
    .replace(CONTROL, '')
    .replace(HIDDEN, '')
    .replace(TAGS, m => m.codePointAt(0) === 0x1F3F4 ? m : '')
}

export function sanitizeInput(input: string, maxLength = 10000): string {
  let clean = input.trim().slice(0, maxLength)
  // The cut may fall inside a surrogate pair: do not leave half a character.
  if (/[\uD800-\uDBFF]$/.test(clean)) clean = clean.slice(0, -1)
  clean = stripInvisible(clean)
  // Unicode normalization (composes accents; look-alike letters are reported by
  // hasSuspiciousUnicode(), not rewritten here). Trimmed again: hidden characters
  // around the text may have hidden whitespace from the first trim.
  return clean.normalize('NFC').trim()
}

// Browsers drop tabs and line breaks anywhere in a URL, so "java\tscript:" still runs.
const JAVASCRIPT_URL = new RegExp([...'javascript:'].join('[\\t\\n\\r]*'), 'i')

const MALICIOUS = [
  /<script/i,
  JAVASCRIPT_URL,
  // \b: "validationError = x" and "buttonClick = f" are code, not event handlers.
  /\bon(?:load|error|click|mouseover|focus)\s*=/i,
  /eval\s*\(/i,
  /import\s*\(/i,
  /__proto__/i,
  /constructor\s*\[/i,
]

/**
 * Checks the text as given and with invisible characters removed, so that
 * "java<ZWSP>script:" or "<scr<ZWSP>ipt>" is caught before sanitizeInput() joins it back up.
 * The whole text is read, without sanitizeInput()'s length limit.
 */
export function containsMaliciousPatterns(input: string): boolean {
  const visible = stripInvisible(input)
  return MALICIOUS.some(p => p.test(input) || p.test(visible))
}
