/**
 * ultraprobe — invisible-character guard
 *
 * The sanitizer removes invisible and bidi-control characters. Its character list must be
 * written with escapes: raw characters in a source file can be dropped by an editor or
 * formatter (which silently weakens the sanitizer) and are flagged by code hosts.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { sanitizeInput } from '../src/core/sanitize.js'

// The exact set sanitizeInput() removes as "hidden": written as numbers, not as characters.
const REMOVED = new Set<number>([
  0x200B, 0x2060, 0x180E, 0xFEFF,
  0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
  0x2066, 0x2067, 0x2068, 0x2069,
])

describe('sanitizeInput — exact set of hidden characters', () => {
  it('removes every listed code point and keeps every other BMP code point that is not a control', () => {
    const wrong: string[] = []
    for (let cp = 0; cp <= 0xFFFF; cp++) {
      if (cp >= 0xD800 && cp <= 0xDFFF) continue // lone surrogates
      const ch = String.fromCharCode(cp)
      // A letter on both sides so trimming and whitespace rules cannot hide the result.
      const out = sanitizeInput('a' + ch + 'b')
      const removed = out === 'ab'
      if (REMOVED.has(cp) && !removed) wrong.push(`U+${cp.toString(16)} should be removed`)
      // Other characters may be removed for other reasons (controls); only the neighbours that
      // must stay are asserted below, so a listed range cannot quietly grow.
      if (!REMOVED.has(cp) && removed && cp > 0x7F) wrong.push(`U+${cp.toString(16)} should be kept`)
    }
    assert.deepEqual(wrong, [])
  })

  it('keeps ZWJ, ZWNJ and the code points next to each listed range', () => {
    for (const cp of [0x200C, 0x200D, 0x200A, 0x2029, 0x202F, 0x2065, 0x206A, 0x2061, 0x180D, 0xFEFE, 0xFF00]) {
      const ch = String.fromCharCode(cp)
      assert.equal(sanitizeInput('a' + ch + 'b'), 'a' + ch + 'b', `U+${cp.toString(16)}`)
    }
  })
})

// UTF-8 byte sequences of the characters above, built from numbers so this file holds none of them.
function utf8(cp: number): Buffer {
  return Buffer.from(String.fromCharCode(cp), 'utf8')
}

describe('source files hold no raw hidden or bidi characters', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..')
  const needles = [...REMOVED].map(cp => ({ cp, bytes: utf8(cp) }))
  const SKIP = new Set(['node_modules', '.git', 'dist'])

  function walk(dir: string, out: string[]): void {
    for (const name of readdirSync(dir)) {
      if (SKIP.has(name)) continue
      const full = join(dir, name)
      if (statSync(full).isDirectory()) walk(full, out)
      else out.push(full)
    }
  }

  it('covers the source, bin, scripts, tests, examples and top-level text files', () => {
    const files: string[] = []
    for (const d of ['src', 'bin', 'scripts', 'tests', 'examples']) {
      try { walk(join(root, d), files) } catch { /* directory may not exist */ }
    }
    for (const name of readdirSync(root)) {
      if (/\.(md|json|mjs|js|ts)$/.test(name)) files.push(join(root, name))
    }
    assert.ok(files.some(f => f.endsWith('sanitize.ts')), 'sanitize.ts must be in the scan')
    const hits: string[] = []
    for (const f of files) {
      const buf = readFileSync(f)
      for (const n of needles) {
        if (buf.includes(n.bytes)) hits.push(`${f.slice(root.length + 1)} has raw U+${n.cp.toString(16)}`)
      }
    }
    assert.deepEqual(hits, [])
  })

  it('the scan itself would catch a raw character (self-check on a sample buffer)', () => {
    const sample = Buffer.concat([Buffer.from('const X = /['), utf8(0x2060), Buffer.from(']/')])
    assert.ok(needles.some(n => sample.includes(n.bytes)))
  })
})
