/**
 * ultraprobe — Input Sanitization Tests
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { sanitizeInput, containsMaliciousPatterns } from '../src/core/sanitize.js'

// ─── sanitizeInput ─────────────────────────────────────────

describe('sanitizeInput', () => {
  it('normal text → unchanged (after trim)', () => {
    assert.equal(sanitizeInput('Hello world'), 'Hello world')
  })

  it('trims leading/trailing whitespace', () => {
    assert.equal(sanitizeInput('  hello  '), 'hello')
  })

  it('strips control characters', () => {
    const input = 'Hello\x00World\x01!\x07'
    const result = sanitizeInput(input)
    assert.equal(result, 'HelloWorld!')
  })

  it('preserves newlines and tabs', () => {
    const input = 'line1\nline2\ttab'
    assert.equal(sanitizeInput(input), 'line1\nline2\ttab')
  })

  it('truncates to maxLength', () => {
    const long = 'a'.repeat(200)
    const result = sanitizeInput(long, 100)
    assert.equal(result.length, 100)
  })

  it('uses default maxLength of 10000', () => {
    const long = 'a'.repeat(20000)
    const result = sanitizeInput(long)
    assert.equal(result.length, 10000)
  })

  it('Unicode normalization works (NFC)', () => {
    // e + combining accent (NFD) → single char (NFC)
    const nfd = 'e\u0301' // é in NFD
    const result = sanitizeInput(nfd)
    assert.equal(result, '\u00e9') // é in NFC
  })

  it('empty string → empty string', () => {
    assert.equal(sanitizeInput(''), '')
  })

  it('whitespace-only string → empty string (after trim)', () => {
    assert.equal(sanitizeInput('   '), '')
  })
})

// ─── containsMaliciousPatterns ─────────────────────────────

describe('containsMaliciousPatterns', () => {
  it('"<script>" → true', () => {
    assert.equal(containsMaliciousPatterns('<script>alert(1)</script>'), true)
  })

  it('"hello" → false', () => {
    assert.equal(containsMaliciousPatterns('hello world'), false)
  })

  it('"javascript:" → true', () => {
    assert.equal(containsMaliciousPatterns('javascript:void(0)'), true)
  })

  it('event handlers: "onclick=" → true', () => {
    assert.equal(containsMaliciousPatterns('<div onclick=alert(1)>'), true)
  })

  it('"eval(" → true', () => {
    assert.equal(containsMaliciousPatterns('eval("code")'), true)
  })

  it('"import(" → true', () => {
    assert.equal(containsMaliciousPatterns("import('module')"), true)
  })

  it('"__proto__" → true', () => {
    assert.equal(containsMaliciousPatterns('obj.__proto__'), true)
  })

  it('"constructor[" → true', () => {
    assert.equal(containsMaliciousPatterns('constructor["prototype"]'), true)
  })

  it('normal code discussion → false', () => {
    assert.equal(containsMaliciousPatterns('How do I write a function in Python?'), false)
  })

  it('case insensitive detection', () => {
    assert.equal(containsMaliciousPatterns('<SCRIPT>'), true)
    assert.equal(containsMaliciousPatterns('JAVASCRIPT:'), true)
    assert.equal(containsMaliciousPatterns('__PROTO__'), true)
  })
})

// ─── Hidden characters and split payloads (2026-12) ─────────

describe('sanitizeInput — hidden characters', () => {
  it('removes bidi embeddings, overrides and isolates', () => {
    assert.equal(sanitizeInput('a\u202Ab\u202Ec\u2066d\u2069e'), 'abcde')
  })

  it('removes zero-width space, word joiner and a BOM inside the text', () => {
    assert.equal(sanitizeInput('ig\u200Bno\u2060re\uFEFFall'), 'ignoreall')
  })

  it('removes Unicode Tag characters (hidden ASCII)', () => {
    assert.equal(sanitizeInput('hi\u{E0069}\u{E0067}\u{E006E}'), 'hi')
  })

  it('keeps emoji ZWJ sequences, a subdivision flag and Chinese text unchanged', () => {
    const text = '\u{1F468}\u200D\u{1F469}\u200D\u{1F467} \u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F} 你好，世界！'
    assert.equal(sanitizeInput(text), text)
  })
})

describe('containsMaliciousPatterns — whitespace inside the payload', () => {
  it('"java<TAB>script:" and "java<LF>script:" → true (browsers drop these characters in URLs)', () => {
    assert.equal(containsMaliciousPatterns('<a href="java\tscript:alert(1)">'), true)
    assert.equal(containsMaliciousPatterns('<a href="java\nscript:alert(1)">'), true)
    assert.equal(containsMaliciousPatterns('<a href="javascript\r\n:alert(1)">'), true)
  })

  it('"onerror =" with whitespace before "=" → true', () => {
    assert.equal(containsMaliciousPatterns('<img src=x onerror =alert(1)>'), true)
    assert.equal(containsMaliciousPatterns('<img src=x onerror\n=alert(1)>'), true)
  })

  it('ordinary text about JavaScript → false', () => {
    assert.equal(containsMaliciousPatterns('I am learning Java and script writing'), false)
    assert.equal(containsMaliciousPatterns('How do I use the onload event in JavaScript?'), false)
  })
})

describe('review follow-ups (2026-12-18)', () => {
  it('containsMaliciousPatterns: hidden, Tag and control characters inside the payload → true', () => {
    for (const payload of [
      '<a href="java\u200Bscript:alert(1)">',
      '<scr\u200Bipt>alert(1)</script>',
      '<img src=x on\u{E0061}error=alert(1)>',
      'java\x00script:alert(1)',
    ]) {
      assert.equal(containsMaliciousPatterns(payload), true, JSON.stringify(payload))
      // What sanitizeInput() would join back up is caught before it.
      assert.equal(containsMaliciousPatterns(sanitizeInput(payload)), true, JSON.stringify(payload))
    }
  })

  it('containsMaliciousPatterns: a variable named ...Error / ...Click / ...Load → false', () => {
    for (const code of ['const validationError = "invalid"', 'connectionError = null', 'buttonClick = handler', 'sessionLoad = 0.5']) {
      assert.equal(containsMaliciousPatterns(code), false, code)
    }
    assert.equal(containsMaliciousPatterns('<img/onerror=alert(1)>'), true)
  })

  it('sanitizeInput: trims again after hidden characters are removed', () => {
    assert.equal(sanitizeInput('\u200B   hello   \u200B'), 'hello')
  })

  it('sanitizeInput: a cut at maxLength does not leave half a surrogate pair', () => {
    const out = sanitizeInput('a'.repeat(9999) + '\u{1F600}')
    assert.equal(out, 'a'.repeat(9999))
    assert.equal(sanitizeInput('ab\u{1F600}', 4), 'ab\u{1F600}')
  })

  it('sanitizeInput: only the England, Scotland and Wales flags keep their Tag characters', () => {
    const tags = (s: string) => [...s].map(c => String.fromCodePoint(0xE0000 + c.charCodeAt(0))).join('')
    const wales = `\u{1F3F4}${tags('gbwls')}\u{E007F}`
    assert.equal(sanitizeInput(`x ${wales}`), `x ${wales}`)
    assert.equal(sanitizeInput(`x \u{1F3F4}${tags('ignore')}\u{E007F}`), 'x \u{1F3F4}')
  })
})
