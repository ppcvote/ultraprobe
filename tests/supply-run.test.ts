/**
 * Optional scanner process launch. Windows .cmd shims must not run a shell
 * over untrusted scan paths.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { escapeCmdArg, resolveNpmShim, spawnRunner } from '../src/supply/adapters/run.js'

describe('scanner spawn escaping', () => {
  it('doubles percent signs and caret-escapes cmd metacharacters', () => {
    const escaped = escapeCmdArg('a&echo pwned>x.txt')
    assert.match(escaped, /\^&/)
    assert.match(escaped, /\^>/)
    assert.match(escapeCmdArg('100%PATH%'), /%%PATH%%/)
  })
})

describe('Windows shim launch', () => {
  it('runs a normal path through a .cmd shim and does not execute injected commands', () => {
    if (process.platform !== 'win32') return
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-shim-'))
    try {
      const shim = join(dir, 'scanner.cmd')
      const log = join(dir, 'args.txt')
      writeFileSync(shim, `@echo off\r\n> "${log}" echo %*\r\n`)
      const normal = spawnRunner(shim, ['scan', join(dir, 'benign-skill'), '--no-llm'])
      assert.equal(normal.code, 0, normal.stderr)
      assert.match(readFileSync(log, 'utf8'), /benign-skill/)

      const marker = join(dir, 'x.txt')
      const injected = spawnRunner(shim, ['scan', 'a&echo pwned>x.txt', '--no-llm'])
      assert.equal(existsSync(marker), false, 'cmd metacharacters in a scan path must not run')
      assert.equal(injected.code, 0, injected.stderr)
      assert.match(readFileSync(log, 'utf8'), /a&echo pwned>x\.txt/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('resolves an npm-style .cmd shim to node and keeps metacharacter paths literal', () => {
    if (process.platform !== 'win32') return
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-npm-shim-'))
    try {
      const script = join(dir, 'cli.mjs')
      const log = join(dir, 'argv.json')
      writeFileSync(script, `import { writeFileSync } from 'node:fs'\nwriteFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)))\n`)
      const shim = join(dir, 'scanner.cmd')
      writeFileSync(shim, `@echo off\r\nnode "%~dp0cli.mjs" %*\r\n`)
      assert.equal(resolveNpmShim(shim), script)

      const marker = join(dir, 'x.txt')
      const result = spawnRunner(shim, ['scan', 'a&echo pwned>x.txt'])
      assert.equal(result.code, 0, result.stderr)
      assert.equal(existsSync(marker), false)
      assert.deepEqual(JSON.parse(readFileSync(log, 'utf8')), ['scan', 'a&echo pwned>x.txt'])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
