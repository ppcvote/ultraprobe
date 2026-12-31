/**
 * README flags must match the CLI that `ultraprobe help` and `guard help` describe.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = fileURLToPath(new URL('../bin/ultraprobe.mjs', import.meta.url))

function run(args: string[]) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', cwd: ROOT })
}

function flagsIn(text: string): string[] {
  return [...text.matchAll(/--[a-z][a-z0-9-]*/g)].map(m => m[0])
}

const KNOWN = new Set([
  '--prompt', '--file', '--stdin', '--url', '--output', '--threshold', '--deep',
  '--lang', '--fail-on', '--external', '--fail-on-adapter-error', '--explain', '--model',
  '--dir', '--force', '--root', '--baseline', '--out', '--from', '--online', '--atr',
  '--history', '--exclude', '--current', '--repo', '--post',
  '--format', '--period',
  '--exposure', '--timestamp', '--mcp-servers',
  '--shell', '--no-shell', '--network', '--no-network', '--credentials', '--no-credentials',
  '--unpinned', '--no-unpinned', '--guard', '--no-guard', '--ci-scanning', '--no-ci-scanning',
  '--out-dir', '--stdout', '--date',
  '--agent', '--mode', '--policy', '--log', '--no-atr', '--write', '--project', '--json',
  '--help', '--version',
  '--no-llm', '--analyzers', '--tools', '--rm', '--yes',
])

describe('docs match the CLI', () => {
  it('help lists the 2.4.0 commands', () => {
    const help = run(['help'])
    assert.equal(help.status, 0)
    for (const command of ['scan', 'pii', 'supply', 'monitor', 'report', 'score', 'badge', 'guard']) {
      assert.match(help.stdout, new RegExp(`ultraprobe ${command}\\b`))
    }
    const guard = run(['guard', 'help'])
    assert.equal(guard.status, 0)
    assert.match(guard.stdout, /guard hook/)
    assert.match(guard.stdout, /--mode alert\|enforce/)
  })

  it('documented flags exist on the CLI', () => {
    const docs = ['README.md', 'README.zh-TW.md'].map(name => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8'))
    assert.match(docs[0], /README\.zh-TW\.md/)
    assert.match(docs[1], /README\.md/)
    for (const text of docs) {
      assert.match(text, /npm i -g ultraprobe/)
      assert.doesNotMatch(text, /npm (?:install|i)(?: -g)? ultraprobe@2\.4\.0/)
      assert.match(text, /npm still serves 2\.3\.0|npm 上仍是 2\.3\.0/)
      assert.match(text, /https:\/\/ultralab\.tw\/blog\/ai-skill-mcp-scan-false-positives-2026/)
      assert.match(text, /https:\/\/ultralab\.tw\/en\/blog\/ai-skill-mcp-scan-false-positives-2026/)
      assert.match(text, /https:\/\/ultralab\.tw\/probe/)
      for (const flag of new Set(flagsIn(text))) {
        assert.ok(KNOWN.has(flag), `documented flag ${flag} is not a CLI flag`)
      }
    }
  })

  it('each documented command flag is accepted', () => {
    const cases: [string[], string][] = [
      [['scan', '-p', 'You are a helpful assistant', '--output', 'json', '--threshold', '0'], 'scan'],
      [['pii', '--file', 'README.md'], 'pii'],
      [['supply', 'tests/fixtures/supply/benign-skill', '--lang', 'en', '--fail-on', 'critical', '--output', 'json'], 'supply'],
      [['score', '--help'], 'score-help-is-unknown'],
    ]
    const scan = run(cases[0][0])
    assert.equal(scan.status, 0)
    JSON.parse(scan.stdout)
    const pii = run(['pii', '--file', 'README.md'])
    assert.notEqual(pii.status, 2)
    const supply = run(cases[2][0])
    assert.equal(supply.status, 0)
    const unknown = run(['supply', '--help'])
    assert.equal(unknown.status, 2)
  })
})
