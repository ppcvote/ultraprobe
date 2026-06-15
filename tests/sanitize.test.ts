/**
 * ultraprobe — Input Sanitization Tests
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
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
