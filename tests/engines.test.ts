/**
 * ultraprobe — declared Node.js minimum
 *
 * CI runs the suite on Node 22, 24, and 26. `engines` must not promise an older Node
 * than that matrix, and must stay at or above 18.11.0 because the CLI uses
 * util.parseArgs() `default`.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

describe('package.json engines', () => {
  it('requires Node 22.0.0 or newer, matching the CI matrix', () => {
    const pkg = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8'))
    const m = /^>=\s*(\d+)\.(\d+)\.(\d+)$/.exec(pkg.engines.node)
    assert.ok(m, `unexpected engines.node: ${pkg.engines.node}`)
    const major = Number(m[1])
    assert.ok(major >= 22, `engines.node ${pkg.engines.node} is older than the CI minimum 22.0.0`)
  })
})
