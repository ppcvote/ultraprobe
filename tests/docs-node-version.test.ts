/**
 * ultraprobe — documented Node.js minimum
 *
 * The README and CONTRIBUTING must not promise an older Node than `engines` in package.json.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

describe('documented Node.js minimum', () => {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  const min = /(\d+\.\d+)/.exec(pkg.engines.node)![1]

  for (const file of ['README.md', 'CONTRIBUTING.md']) {
    it(`${file} names the same minimum as engines (${min})`, () => {
      const text = readFileSync(join(root, file), 'utf8')
      const mentions = [...text.matchAll(/Node(?:\.js)?\s+(\d+(?:\.\d+)?)\+/g)].map((m) => m[1])
      assert.ok(mentions.length > 0, `${file} no longer states a Node.js minimum`)
      for (const v of mentions) assert.equal(v, min, `${file} says Node.js ${v}+ but engines requires ${min}`)
    })
  }
})
