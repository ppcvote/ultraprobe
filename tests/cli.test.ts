/**
 * ultraprobe — CLI Tests: option validation and version reporting
 * Spawns the real CLI and checks exit codes and output.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fetchUrl } from '../src/web/fetch.js'
import { fakeNetwork } from './fixtures/fake-network.js'
import { spawnTs } from './fixtures/spawn-ts.js'

const PKG = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf-8')) as { version: string }

const cli = (...args: string[]) => spawnTs('./run-cli.ts', args)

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

describe('CLI — unknown options', () => {
  for (const [args, name] of [
    [[...WEAK, '--treshold', '90'], '--treshold'],
    [[...WEAK, '-x'], '-x'],
    [['pii', 'hello', '--fil', 'a.txt'], '--fil'],
  ] as [string[], string][]) {
    it(`${JSON.stringify(args)} → stderr names ${name} + exit 2`, () => {
      const r = cli(...args)
      assert.equal(r.code, 2)
      assert.ok(r.err.includes(`Unknown option ${name}`), r.err)
      assert.equal(r.out, '')
    })
  }

  it('a prompt that starts with a dash is still a value', () => {
    assert.equal(cli('scan', '-p', '- You are a helpful assistant', '-t', '0').code, 0)
  })
})

describe('CLI — scan --url', () => {
  it('a site that answers 101 → error on stderr + exit 2, not a silent pass', () => {
    const r = spawnTs('./run-cli-101.ts', [])
    assert.equal(r.code, 2)
    assert.match(r.err, /URL scan failed: .*connection closed without a response/)
    assert.equal(r.out, '')
  })
})

describe('Version — one source: package.json', () => {
  it('`ultraprobe version` prints the package.json version', () => {
    assert.equal(cli('version').out, `ultraprobe v${PKG.version}\n`)
  })

  it('the JSON report carries the package.json version', () => {
    assert.equal(JSON.parse(cli(...WEAK, '-o', 'json').out).version, PKG.version)
  })

  it('the URL scanner sends the package.json version as User-Agent', async () => {
    const net = await fakeNetwork({ 'public.example': ['93.184.215.14'] })
    let userAgent: string | undefined
    net.respond = (_url, req, res) => { userAgent = req.headers['user-agent']; res.end() }
    try {
      await fetchUrl('https://public.example/')
    } finally {
      await net.close()
    }
    assert.equal(userAgent, `UltraProbe/${PKG.version} (https://ultralab.tw/probe)`)
  })
})
