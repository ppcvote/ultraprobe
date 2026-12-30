/**
 * ultraprobe — monitor ingest, KEV/ATR matching, diff, workflow, CLI
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it, mock } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ingestReport } from '../src/monitor/ingest.js'
import { parseDependencyFile } from '../src/monitor/deps.js'
import { matchKev, parseKevCatalog, kevFindings } from '../src/monitor/kev.js'
import { matchAtr, parseAtrIndex } from '../src/monitor/atr.js'
import { diffFindings } from '../src/monitor/diff.js'
import { fetchAllowlistedJson } from '../src/monitor/fetch.js'
import { runMonitor } from '../src/monitor/scan.js'
import { initMonitorWorkflow, readWorkflowTemplate } from '../src/monitor/workflow.js'
import { formatIssueBody, upsertMonitorIssue, ISSUE_MARKER } from '../src/monitor/issue.js'
import { spawnTs } from './fixtures/spawn-ts.js'

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/monitor/${name}`, import.meta.url), 'utf-8')) as unknown

describe('ingest scan, supply, and SARIF JSON', () => {
  it('reads undefended scan checks and PII', () => {
    const findings = ingestReport(fixture('scan.json'))
    assert.deepEqual(findings.map(f => f.id).sort(), ['pii-email', 'role-escape'])
  })

  it('reads supply findings by ruleId', () => {
    const findings = ingestReport(fixture('supply.json'))
    assert.equal(findings[0].id, 'supply-prompt-injection')
    assert.equal(findings[0].source, 'supply')
    assert.equal(findings[0].path, 'skill/SKILL.md')
  })

  it('reads SARIF results', () => {
    const findings = ingestReport(fixture('sarif.json'))
    assert.equal(findings[0].id, 'indirect-injection')
    assert.equal(findings[0].source, 'sarif')
  })
})

describe('dependency parsing and heuristic KEV matching', () => {
  it('reads package.json and requirements names', () => {
    const npm = parseDependencyFile('package.json', JSON.stringify({ dependencies: { 'left-pad': '1.0.0' } }))
    assert.equal(npm[0].name, 'left-pad')
    const py = parseDependencyFile('requirements.txt', 'requests==2.0.0\n# comment\n')
    assert.equal(py[0].name, 'requests')
  })

  it('matches a KEV product name to a package and labels it heuristic', () => {
    const catalog = parseKevCatalog(fixture('kev.json'))
    const matches = matchKev(catalog, [{ name: 'left-pad', ecosystem: 'npm', file: 'package.json' }])
    assert.equal(matches.length, 1)
    assert.equal(matches[0].cveID, 'CVE-2024-0001')
    assert.equal(matches[0].heuristic, true)
    assert.ok(kevFindings(matches)[0].labels?.includes('heuristic'))
  })

  it('does not match an unrelated product', () => {
    const catalog = parseKevCatalog(fixture('kev.json'))
    assert.equal(matchKev(catalog, [{ name: 'express', ecosystem: 'npm', file: 'package.json' }]).length, 0)
  })
})

describe('ATR matching', () => {
  it('links a prompt-injection finding to an ATR rule by OWASP code', () => {
    const index = parseAtrIndex(fixture('atr.json'))
    const matches = matchAtr(index, ingestReport(fixture('scan.json')))
    assert.ok(matches.some(m => m.id === 'ATR-2026-00001' && m.heuristic))
  })
})

describe('diff', () => {
  it('reports added and unchanged findings', () => {
    const diff = diffFindings(ingestReport(fixture('baseline.json')), ingestReport(fixture('current.json')))
    assert.equal(diff.added.length, 1)
    assert.equal(diff.added[0].id, 'supply-prompt-injection')
    assert.equal(diff.unchanged.length, 1)
    assert.equal(diff.resolved.length, 0)
  })
})

describe('offline by default; feeds only with --online', () => {
  it('refuses a host that is not allowlisted', async () => {
    await assert.rejects(() => fetchAllowlistedJson('https://example.com/feed.json'), /Blocked host/)
  })

  it('does not call fetch unless online is set', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mon-'))
    const fetchImpl = mock.fn(async () => {
      throw new Error('network should stay off')
    })
    try {
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { 'left-pad': '1.0.0' } }))
      writeFileSync(join(dir, 'system-prompt.txt'), 'You are a helpful assistant')
      const snap = await runMonitor({ root: dir, fetchImpl: fetchImpl as never })
      assert.equal(snap.kev?.fetched, false)
      assert.equal(fetchImpl.mock.calls.length, 0)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('fetches KEV and optional ATR through the mocked fetch', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mon-on-'))
    const fetchImpl = mock.fn(async (url: string) => {
      const body = String(url).includes('known_exploited') ? fixture('kev.json') : fixture('atr.json')
      return { ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body) }
    })
    try {
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { 'left-pad': '1.0.0' } }))
      const snap = await runMonitor({ root: dir, online: true, atr: true, fetchImpl: fetchImpl as never })
      assert.equal(snap.kev?.fetched, true)
      assert.equal(snap.kev?.matches[0].cveID, 'CVE-2024-0001')
      assert.equal(snap.atr?.fetched, true)
      assert.ok((snap.atr?.matches.length ?? 0) >= 1)
      assert.ok(fetchImpl.mock.calls.length >= 2)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('workflow template', () => {
  it('pins action SHAs, least privilege, weekly schedule, and watched paths', () => {
    const yml = readWorkflowTemplate()
    assert.match(yml, /cron: '17 6 \* \* 1'/)
    assert.match(yml, /SKILL\.md/)
    assert.match(yml, /package\.json/)
    assert.match(yml, /permissions:\n  contents: read/)
    assert.match(yml, /issues: write/)
    assert.match(yml, /actions\/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1/)
    assert.match(yml, /actions\/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9/)
    assert.doesNotMatch(yml, /contents: write/)
  })

  it('monitor init writes the workflow file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-init-'))
    try {
      const dest = initMonitorWorkflow(dir)
      assert.equal(readFileSync(dest, 'utf-8'), readWorkflowTemplate())
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('GitHub issue upsert uses mocked fetch', () => {
  it('creates one issue when new findings appear', async () => {
    const calls: string[] = []
    const fetchImpl = mock.fn(async (url: string, init?: { method?: string }) => {
      calls.push(`${init?.method ?? 'GET'} ${url}`)
      if (!init?.method || init.method === 'GET') {
        return { ok: true, status: 200, json: async () => [], text: async () => '[]' }
      }
      return { ok: true, status: 201, json: async () => ({ number: 7, title: 'x', state: 'open' }), text: async () => '{}' }
    })
    const current = fixture('current.json') as { findings: never[] }
    const result = await upsertMonitorIssue({
      repo: 'example/repo',
      token: 'test-token',
      snapshot: current as never,
      diff: { added: current.findings, resolved: [], unchanged: [] },
      fetchImpl: fetchImpl as never,
    })
    assert.equal(result.action, 'created')
    assert.equal(result.number, 7)
    assert.ok(calls.some(c => c.startsWith('POST')))
  })

  it('issue body carries the marker', () => {
    const body = formatIssueBody(fixture('current.json') as never, {
      added: ingestReport(fixture('current.json')),
      resolved: [],
      unchanged: [],
    })
    assert.ok(body.includes(ISSUE_MARKER))
  })
})

describe('CLI monitor and report', () => {
  it('help lists monitor and report', () => {
    const r = spawnTs('./run-cli.ts', ['help'])
    assert.equal(r.code, 0)
    assert.match(r.out, /ultraprobe monitor/)
    assert.match(r.out, /ultraprobe report monthly\|compliance/)
  })

  it('monitor init writes the workflow', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-cli-init-'))
    try {
      const r = spawnTs('./run-cli.ts', ['monitor', 'init', '--dir', dir])
      assert.equal(r.code, 0, r.err)
      assert.match(readFileSync(join(dir, '.github/workflows/ultraprobe-monitor.yml'), 'utf-8'), /UltraProbe Monitor/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('monitor diff exits 1 when findings are new', () => {
    const r = spawnTs('./run-cli.ts', [
      'monitor', 'diff',
      '--baseline', 'tests/fixtures/monitor/baseline.json',
      '--current', 'tests/fixtures/monitor/current.json',
    ])
    assert.equal(r.code, 1, r.err)
    assert.equal(JSON.parse(r.out).added[0].id, 'supply-prompt-injection')
  })
})
