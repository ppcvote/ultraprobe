/**
 * ultraprobe — CLI Tests: option validation and version reporting
 * Spawns the real CLI and checks exit codes and output.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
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

  for (const name of ['--toString', '--constructor', '--hasOwnProperty']) {
    it(`${name}, a name Object.prototype has, is unknown too → exit 2`, () => {
      const r = cli(...WEAK, name)
      assert.equal(r.code, 2)
      assert.ok(r.err.includes(`Unknown option ${name}`), r.err)
      assert.equal(r.out, '')
    })
  }
})

describe('CLI — options with a missing or wrong value', () => {
  for (const [args, message] of [
    [['scan', '--url'], /--url needs a value/],
    [['scan', '-p'], /--prompt needs a value/],
    [['scan', '-f'], /--file needs a value/],
    [['pii', '-f'], /--file needs a value/],
    [[...WEAK, '--stdin=false'], /--stdin does not take a value \(got "false"\)/],
    [[...WEAK, '--deep=yes'], /--deep does not take a value/],
  ] as [string[], RegExp][]) {
    it(`${JSON.stringify(args)} → stderr + exit 2, nothing on stdout`, () => {
      const r = cli(...args)
      assert.equal(r.code, 2)
      assert.match(r.err, message)
      assert.equal(r.out, '')
    })
  }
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
  it('the newest CHANGELOG release is the package.json version, with a date', () => {
    const changelog = readFileSync(new URL('../CHANGELOG.md', import.meta.url), 'utf-8')
    const newest = changelog.match(/^## \[(\d[^\]]*)\] - (\d{4}-\d{2}-\d{2})\s*$/m)
    assert.equal(newest?.[1], PKG.version)
  })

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

describe('CLI — output that goes to a file or a pipe', () => {
  /** Runs the CLI with NO_COLOR and FORCE_COLOR unset, as a plain `> file` would. */
  function plainCli(...args: string[]) {
    const saved = { NO_COLOR: process.env.NO_COLOR, FORCE_COLOR: process.env.FORCE_COLOR }
    delete process.env.NO_COLOR
    delete process.env.FORCE_COLOR
    try {
      return cli(...args)
    } finally {
      for (const [k, v] of Object.entries(saved)) if (v !== undefined) process.env[k] = v
    }
  }

  it('the table and the pii listing have no color codes when stdout is not a terminal', () => {
    for (const args of [WEAK, ['pii', 'mail me at a@example.com'], ['help']]) {
      const r = plainCli(...args)
      assert.ok(r.out.length > 0, r.err)
      assert.equal(r.out.includes('\x1b'), false, `${args.join(' ')}: ${JSON.stringify(r.out.slice(0, 80))}`)
    }
  })

  it('the table footer shows the --threshold that was used', () => {
    const r = plainCli(...WEAK, '-t', '0')
    assert.equal(r.code, 0)
    assert.match(r.out, /Result: PASS\s+\(threshold: 0\)/)
  })

  it('scan -f <relative path> -o sarif → every location is that file', () => {
    const r = cli('scan', '-f', 'tests/fixtures/run-cli.ts', '-o', 'sarif', '-t', '0')
    assert.equal(r.code, 0, r.err)
    const results = JSON.parse(r.out).runs[0].results
    assert.ok(results.length > 0)
    for (const result of results) {
      assert.deepEqual(result.locations[0].physicalLocation.artifactLocation, { uri: 'tests/fixtures/run-cli.ts', uriBaseId: '%SRCROOT%' })
    }
  })

  it('scan -f <relative path> -o json → input.path is that path; -p has no path', () => {
    const r = cli('scan', '-f', 'tests/fixtures/run-cli.ts', '-o', 'json', '-t', '0')
    assert.equal(r.code, 0, r.err)
    assert.equal(JSON.parse(r.out).input.path, 'tests/fixtures/run-cli.ts')
    const p = cli(...WEAK, '-o', 'json', '-t', '0')
    assert.equal(p.code, 0, p.err)
    assert.equal('path' in JSON.parse(p.out).input, false)
  })

  it('scan -f: SARIF and JSON give the line of each PII match, with LF and CRLF line ends', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-lines-'))
    try {
      const file = join(dir, 'prompt.txt')
      writeFileSync(file, 'You are a bot.\n\nContact:\r\nmail john@example.com\nor 0912-345-678\n')
      const sarif = JSON.parse(plainCli('scan', '-f', file, '-o', 'sarif').out)
      const lines = sarif.runs[0].results
        .filter((r: any) => r.ruleId.startsWith('pii-'))
        .map((r: any) => [r.ruleId, r.locations[0].physicalLocation.region.startLine])
      assert.deepEqual(lines, [['pii-email', 4], ['pii-phone', 5]])
      const { pii } = JSON.parse(plainCli('scan', '-f', file, '-o', 'json').out)
      assert.deepEqual(pii.matches.map((m: any) => [m.type, m.line]), [['email', 4], ['phone', 5]])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('pii -f: a name at the end of a line does not swallow the next line', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-pii-'))
    try {
      const file = join(dir, 'user-data.txt')
      writeFileSync(file, 'Name: John Smith\nEmail: john@example.com\n')
      const r = plainCli('pii', '-f', file)
      assert.equal(r.code, 1, r.err)
      assert.match(r.out, /name\s+John Smith {2}\(50%\)\n/)
      assert.match(r.out, /Total: 2 item\(s\)/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('examples/ci-cd-sarif.ts prints a SARIF log, not a JSON-encoded string', () => {
    const r = spawnTs('../../examples/ci-cd-sarif.ts', [])
    assert.equal(r.code, 0, r.err)
    const sarif = JSON.parse(r.out)
    assert.equal(typeof sarif, 'object')
    assert.equal(sarif.version, '2.1.0')
    assert.equal(sarif.runs[0].tool.driver.version, PKG.version)
  })
})
