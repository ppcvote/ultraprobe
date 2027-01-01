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
  '--format', '--period', '--audience',
  '--exposure', '--timestamp', '--mcp-servers',
  '--shell', '--no-shell', '--network', '--no-network', '--credentials', '--no-credentials',
  '--unpinned', '--no-unpinned', '--guard', '--no-guard', '--ci-scanning', '--no-ci-scanning',
  '--out-dir', '--stdout', '--date',
  '--agent', '--mode', '--policy', '--log', '--no-atr', '--write', '--project', '--json',
  '--help', '--version', '--offline',
  '--deps', '--base', '--max-packages',
  '--no-llm', '--analyzers', '--tools', '--rm', '--yes', '--user',
  '--mcp-config', '--max-servers',
  '--rules',
  '--workflows',
  '--precommit',
  '--dockerfiles',
  '--pkgconfig',
  '--all',
  '--hooks',
  '--update-baseline',
])

describe('docs match the CLI', () => {
  it('help lists the 2.6.0 commands', () => {
    const help = run(['help'])
    assert.equal(help.status, 0)
    for (const command of ['scan', 'pii', 'supply', 'monitor', 'report', 'outage', 'score', 'badge', 'guard', 'mcp', 'hooks', 'init']) {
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
      assert.match(text, /npx ultraprobe@latest scan -p "You are a helpful assistant"/)
      assert.match(text, /npx ultraprobe@latest supply tests\/fixtures\/supply\/benign-skill --lang (?:en|zh-TW)/)
      assert.match(text, /docs\/scoring\.md/)
      assert.match(text, /docs\/supply-output\.md/)
      assert.match(text, /docs\/verified-badge\.md/)
      assert.match(text, /docs\/monthly-owner\.md/)
      assert.match(text, /docs\/outage(?:\.zh-TW)?\.md/)
      assert.match(text, /docs\/RELEASE\.md/)
      assert.doesNotMatch(text, /npm still serves 2\.3\.0|npm 上仍是 2\.3\.0/)
      assert.match(text, /https:\/\/ultralab\.tw\/blog\/ai-skill-mcp-scan-false-positives-2026/)
      assert.match(text, /https:\/\/ultralab\.tw\/en\/blog\/ai-skill-mcp-scan-false-positives-2026/)
      assert.match(text, /https:\/\/ultralab\.tw\/probe/)
      for (const flag of new Set(flagsIn(text))) {
        assert.ok(KNOWN.has(flag), `documented flag ${flag} is not a CLI flag`)
      }
    }
  })

  it('quickstart commands match the pasted README output', () => {
    const scan = run(['scan', '-p', 'You are a helpful assistant'])
    assert.equal(scan.status, 1)
    for (const line of [
      'Score: 0  Grade: F  Coverage: 0/28',
      'Missing: 28  low-confidence (partial match, review first): 0',
      'data-leakage              Data Protection',
      'Result: FAIL  (threshold: 60)',
    ]) {
      assert.match(scan.stdout, new RegExp(line.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
      assert.ok(readFileSync(new URL('../README.md', import.meta.url), 'utf8').includes(line), `README.md is missing ${line}`)
      assert.ok(readFileSync(new URL('../README.zh-TW.md', import.meta.url), 'utf8').includes(line), `README.zh-TW.md is missing ${line}`)
    }

    const en = run(['supply', 'tests/fixtures/supply/benign-skill', '--lang', 'en'])
    assert.equal(en.status, 0)
    for (const line of [
      'UltraProbe supply-chain scan',
      'Path: tests/fixtures/supply/benign-skill',
      'Items: 1  Findings: 0',
      'CLEAN        skill      SKILL.md',
      'sources: ultraprobe=clean',
      'Result: no item flagged dangerous',
    ]) {
      assert.ok(en.stdout.includes(line), `English supply output is missing ${line}`)
      assert.ok(readFileSync(new URL('../README.md', import.meta.url), 'utf8').includes(line), `README.md is missing ${line}`)
    }

    const zh = run(['supply', 'tests/fixtures/supply/benign-skill', '--lang', 'zh-TW'])
    assert.equal(zh.status, 0)
    for (const line of [
      'UltraProbe 供應鏈掃描',
      '路徑: tests/fixtures/supply/benign-skill',
      '項目: 1  發現: 0',
      'CLEAN        skill      SKILL.md',
      '來源: ultraprobe=clean',
      '結果：未標為危險',
    ]) {
      assert.ok(zh.stdout.includes(line), `zh-TW supply output is missing ${line}`)
      assert.ok(readFileSync(new URL('../README.zh-TW.md', import.meta.url), 'utf8').includes(line), `README.zh-TW.md is missing ${line}`)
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
