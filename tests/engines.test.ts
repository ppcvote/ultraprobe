/**
 * ultraprobe — declared Node.js minimum
 *
 * The CLI gives util.parseArgs() a `default` for some options. Node added that option in
 * 18.11.0 (nodejs.org/docs/latest-v18.x/api/util.html, util.parseArgs history), so
 * `engines` must not promise an older Node.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

describe('package.json engines', () => {
  it('requires Node 18.11.0 or newer', () => {
    const pkg = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8'))
    const m = /^>=\s*(\d+)\.(\d+)\.(\d+)$/.exec(pkg.engines.node)
    assert.ok(m, `unexpected engines.node: ${pkg.engines.node}`)
    const [major, minor] = [Number(m[1]), Number(m[2])]
    assert.ok(major > 18 || (major === 18 && minor >= 11), `engines.node ${pkg.engines.node} is older than 18.11.0`)
  })
})
