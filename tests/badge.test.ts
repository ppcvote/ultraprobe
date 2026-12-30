/**
 * ultraprobe — badge SVG and attestation
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { renderBadgeSvg, badgeHasNetworkReference } from '../src/badge/svg.js'
import { buildAttestation, utcDate } from '../src/badge/attest.js'
import { computeScore } from '../src/score/formula.js'
import { ingestJson } from '../src/score/ingest.js'
import { formatScoreJson } from '../src/score/report.js'
import { sha256Hex } from '../src/score/hash.js'
import { spawnTs } from './fixtures/spawn-ts.js'

const TS = '2026-12-30T15:04:05.000Z'
const cli = (...args: string[]) => spawnTs('./run-cli.ts', args)

const CLEAN = {
  defense: {
    score: 100, grade: 'A', coverage: '1/1', undefended: [],
    checks: [{ id: 'role-escape', name: 'x', nameEn: 'Role', defended: true, confidence: 1, evidence: '', severity: 'high' }],
  },
  pii: { found: 0, types: {}, matches: [] },
}

describe('badge SVG', () => {
  it('is a self-contained shields-style SVG with grade and date', () => {
    const svg = renderBadgeSvg({ grade: 'B', date: '2026-12-30' })
    assert.match(svg, /^<svg xmlns="http:\/\/www.w3.org\/2000\/svg"/)
    assert.match(svg, />B 2026-12-30</)
    assert.match(svg, />ultraprobe</)
    assert.equal(badgeHasNetworkReference(svg), false)
    assert.equal(svg.includes('https://img.shields.io'), false)
    assert.equal(/<image[\s>]/.test(svg), false)
  })

  it('escapes XML in the label', () => {
    const svg = renderBadgeSvg({ grade: 'A', date: '2026-12-30', label: 'a<b>&c\'d' })
    assert.match(svg, /a&lt;b&gt;&amp;c&apos;d/)
    assert.equal(svg.includes('a<b>'), false)
  })
})

describe('attestation', () => {
  it('hashes inputs independently of order and records versions and score', () => {
    const raw = JSON.stringify(CLEAN)
    const inputs = ingestJson(CLEAN, 'scan.json', sha256Hex(raw))
    const report = computeScore(inputs, {
      timestamp: TS,
      declared: { shell: false, network: false, credentials: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false },
    })
    const json = formatScoreJson(report)
    const a = buildAttestation(report, [{ path: 'b.json', sha256: 'bb' }, { path: 'a.json', sha256: 'aa' }], json)
    const b = buildAttestation(report, [{ path: 'a.json', sha256: 'aa' }, { path: 'b.json', sha256: 'bb' }], json)
    assert.equal(a.inputsHash, b.inputsHash)
    assert.equal(a.toolVersion, report.version)
    assert.equal(a.rulesVersion, report.rulesVersion)
    assert.equal(a.score, report.score)
    assert.equal(a.grade, report.grade)
    assert.equal(a.timestamp, TS)
    assert.equal(a.date, '2026-12-30')
    assert.equal(a.scoreReportHash, sha256Hex(json))
    assert.equal(utcDate(TS), '2026-12-30')
  })
})

describe('badge CLI', () => {
  it('writes SVG and attestation from scan JSON', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-badge-'))
    try {
      const scan = join(dir, 'scan.json')
      writeFileSync(scan, JSON.stringify(CLEAN))
      const r = cli('badge', scan, '--out-dir', dir, '--timestamp', TS, '--guard', '--ci-scanning', '--no-shell', '--no-network', '--no-credentials', '--no-unpinned', '--mcp-servers', '0')
      assert.equal(r.code, 0, r.err)
      const svg = readFileSync(join(dir, 'ultraprobe-badge.svg'), 'utf8')
      const att = JSON.parse(readFileSync(join(dir, 'ultraprobe-attestation.json'), 'utf8'))
      assert.match(svg, /2026-12-30/)
      assert.equal(badgeHasNetworkReference(svg), false)
      assert.equal(att.schema, 'ultraprobe.attestation.v1')
      assert.equal(att.date, '2026-12-30')
      assert.equal(att.inputs[0].sha256, sha256Hex(JSON.stringify(CLEAN)))
      assert.equal(typeof att.inputsHash, 'string')
      assert.equal(att.inputsHash.length, 64)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('is deterministic for the same timestamp', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-badge-det-'))
    try {
      const scan = join(dir, 'scan.json')
      writeFileSync(scan, JSON.stringify(CLEAN))
      const args = ['badge', scan, '--out-dir', dir, '--timestamp', TS]
      assert.equal(cli(...args).code, 0)
      const first = readFileSync(join(dir, 'ultraprobe-attestation.json'), 'utf8')
      const svg1 = readFileSync(join(dir, 'ultraprobe-badge.svg'), 'utf8')
      assert.equal(cli(...args).code, 0)
      assert.equal(readFileSync(join(dir, 'ultraprobe-attestation.json'), 'utf8'), first)
      assert.equal(readFileSync(join(dir, 'ultraprobe-badge.svg'), 'utf8'), svg1)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('--date is written to both the SVG and the attestation', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-badge-date-'))
    try {
      const scan = join(dir, 'scan.json')
      writeFileSync(scan, JSON.stringify(CLEAN))
      const r = cli('badge', scan, '--out-dir', dir, '--timestamp', TS, '--date', '2026-01-15')
      assert.equal(r.code, 0, r.err)
      const svg = readFileSync(join(dir, 'ultraprobe-badge.svg'), 'utf8')
      const att = JSON.parse(readFileSync(join(dir, 'ultraprobe-attestation.json'), 'utf8'))
      assert.equal(att.date, '2026-01-15')
      assert.match(svg, new RegExp(`>${att.grade} ${att.date}<`))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('--stdout prints SVG only; bad date exits 2', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-badge-out-'))
    try {
      const scan = join(dir, 'scan.json')
      writeFileSync(scan, JSON.stringify(CLEAN))
      const r = cli('badge', scan, '--stdout', '--timestamp', TS)
      assert.equal(r.code, 0, r.err)
      assert.match(r.out, /^<svg /)
      const bad = cli('badge', scan, '--date', '30-12-2026', '--out-dir', dir)
      assert.equal(bad.code, 2)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
