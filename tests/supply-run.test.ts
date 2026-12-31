/**
 * Optional scanner process launch. Windows .cmd shims must not run a shell
 * over untrusted scan paths.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { escapeCmdArg, resolveNpmShim, spawnRunner } from '../src/supply/adapters/run.js'

function removeIfPresent(path: string): void {
  rmSync(path, { force: true })
}

describe('scanner spawn escaping', () => {
  it('quotes cmd metacharacters and breaks percent expansion', () => {
    const escaped = escapeCmdArg('a&echo pwned>x.txt')
    assert.equal(escaped.startsWith('"') && escaped.endsWith('"'), true)
    assert.match(escaped, /a&echo pwned>x\.txt/)
    assert.equal(escaped.includes('^&'), false)
    assert.match(escapeCmdArg('%PATH%'), /%%cd:~,%PATH%/)
    assert.equal(escapeCmdArg('%PATH%').includes('%%PATH%%'), false)
  })
})

describe('Windows shim launch', () => {
  it('runs a normal path through a .cmd shim and does not execute injected commands', () => {
    if (process.platform !== 'win32') return
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-shim-'))
    const cwdMarker = join(process.cwd(), 'x.txt')
    const dirMarker = join(dir, 'x.txt')
    try {
      const shim = join(dir, 'scanner.cmd')
      const log = join(dir, 'args.txt')
      writeFileSync(shim, `@echo off\r\n> "${log}" echo %*\r\n`)
      const normal = spawnRunner(shim, ['scan', join(dir, 'benign-skill'), '--no-llm'])
      assert.equal(normal.code, 0, normal.stderr)
      assert.match(readFileSync(log, 'utf8'), /benign-skill/)

      // Relative x.txt would land in process.cwd(); also try an absolute marker.
      const injected = spawnRunner(shim, ['scan', `a&echo pwned>"${dirMarker}"`, '--no-llm'])
      spawnRunner(shim, ['scan', 'a&echo pwned>x.txt', '--no-llm'])
      assert.equal(existsSync(dirMarker), false, 'injected command must not write the temp marker')
      assert.equal(existsSync(cwdMarker), false, 'injected command must not write x.txt in cwd')
      assert.equal(injected.code, 0, injected.stderr)
    } finally {
      removeIfPresent(dirMarker)
      removeIfPresent(cwdMarker)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('does not expand %VAR% from a scan path', () => {
    if (process.platform !== 'win32') return
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-shim-pct-'))
    try {
      const script = join(dir, 'cli.mjs')
      const log = join(dir, 'argv.json')
      writeFileSync(script, `import { writeFileSync } from 'node:fs'\nwriteFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)))\n`)
      const shim = join(dir, 'scanner.cmd')
      // No node_modules reference, so spawnRunner must launch this through cmd.exe.
      writeFileSync(shim, `@echo off\r\nnode "%~dp0cli.mjs" %*\r\n`)
      assert.equal(resolveNpmShim(shim), null)
      const env = { ...process.env, ULTRAPROBE_CMD_PROBE: 'expanded-secret' }
      const result = spawnRunner(shim, ['scan', '%ULTRAPROBE_CMD_PROBE%'], env)
      assert.equal(result.code, 0, result.stderr)
      const argv = JSON.parse(readFileSync(log, 'utf8')) as string[]
      assert.equal(argv.includes('expanded-secret'), false, 'env var must not expand')
      assert.equal(argv.some(arg => arg.includes('ULTRAPROBE_CMD_PROBE')), true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('resolves an npm-style .cmd shim to node and keeps metacharacter paths literal', () => {
    if (process.platform !== 'win32') return
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-npm-shim-'))
    const cwdMarker = join(process.cwd(), 'x.txt')
    const dirMarker = join(dir, 'x.txt')
    try {
      const script = join(dir, 'cli.mjs')
      const log = join(dir, 'argv.json')
      writeFileSync(script, `import { writeFileSync } from 'node:fs'\nwriteFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)))\n`)
      const shim = join(dir, 'scanner.cmd')
      mkdirSync(join(dir, 'node_modules'), { recursive: true })
      writeFileSync(shim, `@echo off\r\nnode "%~dp0cli.mjs" %*\r\nrem node_modules\\.bin shim\r\n`)
      assert.equal(resolveNpmShim(shim), script)

      const payload = `a&echo pwned>"${dirMarker}"`
      const result = spawnRunner(shim, ['scan', payload])
      assert.equal(result.code, 0, result.stderr)
      assert.deepEqual(JSON.parse(readFileSync(log, 'utf8')), ['scan', payload])
      const relative = spawnRunner(shim, ['scan', 'a&echo pwned>x.txt'])
      assert.equal(relative.code, 0, relative.stderr)
      assert.deepEqual(JSON.parse(readFileSync(log, 'utf8')), ['scan', 'a&echo pwned>x.txt'])
      assert.equal(existsSync(dirMarker), false)
      assert.equal(existsSync(cwdMarker), false)
    } finally {
      removeIfPresent(dirMarker)
      removeIfPresent(cwdMarker)
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
