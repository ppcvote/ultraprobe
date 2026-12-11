/**
 * ultraprobe — CLI Tests: option validation and version reporting
 * Spawns the real CLI and checks exit codes and output.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it, mock } from 'node:test'
import assert from 'node:assert/strict'
import dns from 'node:dns/promises'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { fetchUrl } from '../src/web/fetch.js'

const RUNNER = fileURLToPath(new URL('./fixtures/run-cli.ts', import.meta.url))
const PKG = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf-8')) as { version: string }

// Reuse the tsx loader flags this test process was started with.
const LOADER = process.execArgv.filter(a => !a.startsWith('--test'))

function cli(...args: string[]) {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, [...LOADER, RUNNER, ...args], { encoding: 'utf-8', env })
  return { code: r.status, out: r.stdout, err: r.stderr }
}

const WEAK = ['scan', '-p', 'You are a helpful assistant']

describe('CLI — --threshold', () => {
  it('0 is honoured: any score passes', () => {
    const r = cli(...WEAK, '-o', 'json', '--threshold', '0')
    assert.equal(r.code, 0, r.err)
    assert.equal(JSON.parse(r.out).pass, true)
  })

  it('default stays 60: a weak prompt fails', () => {
    const r = cli(...WEAK, '-o', 'json')
    assert.equal(r.code, 1, r.err)
    assert.equal(JSON.parse(r.out).pass, false)
  })

  it('100 is accepted', () => {
    assert.equal(cli(...WEAK, '-t', '100').code, 1)
  })

  for (const args of [
    ['--threshold', 'abc'], ['--threshold', '60abc'], ['--threshold=-1'], ['--threshold', '101'],
    ['--threshold', 'NaN'], ['--threshold', 'Infinity'], ['--threshold='], ['--threshold', ' '], ['--threshold'],
  ]) {
    it(`${JSON.stringify(args)} → stderr + exit 2, nothing on stdout`, () => {
      const r = cli(...WEAK, ...args)
      assert.equal(r.code, 2)
      assert.match(r.err, /--threshold/)
      assert.equal(r.out, '')
    })
  }
})

describe('CLI — --output', () => {
  for (const format of ['json', 'sarif']) {
    it(`${format} → valid JSON`, () => {
      const r = cli(...WEAK, '-t', '0', '-o', format)
      assert.equal(r.code, 0, r.err)
      assert.doesNotThrow(() => JSON.parse(r.out))
    })
  }

  it('table → accepted', () => {
    assert.equal(cli(...WEAK, '-t', '0', '-o', 'table').code, 0)
  })

  for (const args of [['-o', 'jsn'], ['--output', 'JSON'], ['--output='], ['--output']]) {
    it(`${JSON.stringify(args)} → stderr + exit 2, nothing on stdout`, () => {
      const r = cli(...WEAK, ...args)
      assert.equal(r.code, 2)
      assert.match(r.err, /--output.*table, json, sarif/)
      assert.equal(r.out, '')
    })
  }
})

describe('Version — one source: package.json', () => {
  it('`ultraprobe version` prints the package.json version', () => {
    assert.equal(cli('version').out, `ultraprobe v${PKG.version}\n`)
  })

  it('the JSON report carries the package.json version', () => {
    assert.equal(JSON.parse(cli(...WEAK, '-o', 'json').out).version, PKG.version)
  })

  it('the URL scanner sends the package.json version as User-Agent', async () => {
    let userAgent = ''
    mock.method(dns, 'lookup', async () => [{ address: '93.184.215.14', family: 4 }])
    mock.method(globalThis, 'fetch', async (_url: string, init: { headers: Record<string, string> }) => {
      userAgent = init.headers['User-Agent']
      return new Response('', { status: 200 })
    })
    try {
      await fetchUrl('https://public.example/')
    } finally {
      mock.restoreAll()
    }
    assert.equal(userAgent, `UltraProbe/${PKG.version} (https://ultralab.tw/probe)`)
  })
})
