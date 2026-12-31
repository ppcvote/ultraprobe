/**
 * ultraprobe — risk score: determinism, ingest, ledger, edge cases
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { computeScore, FINDING_CAP } from '../src/score/formula.js'
import { ingestJson, parseExposure } from '../src/score/ingest.js'
import { formatScoreReport } from '../src/score/report.js'
import { sha256Hex } from '../src/score/hash.js'
import { spawnTs } from './fixtures/spawn-ts.js'

const TS = '2026-12-30T00:00:00.000Z'
const cli = (...args: string[]) => spawnTs('./run-cli.ts', args)

function scanReport(undefended: Array<{ id: string; severity: string; nameEn?: string }>, extra: Record<string, unknown> = {}) {
  return {
    version: '2.3.0',
    timestamp: TS,
    input: { source: 'file', length: 12, path: 'prompt.txt' },
    defense: {
      score: 40,
      grade: 'E',
      checks: undefended.map(c => ({
        id: c.id,
        name: c.id,
        nameEn: c.nameEn ?? c.id,
        defended: false,
        confidence: 0,
        evidence: '',
        severity: c.severity,
      })),
      undefended: undefended.map(c => c.id),
      coverage: `0/${undefended.length}`,
      ...(extra.lowConfidence ? { lowConfidence: extra.lowConfidence } : {}),
    },
    pii: extra.pii ?? { found: 0, types: {}, matches: [] },
    score: 40,
    grade: 'E',
    pass: false,
    ...extra,
  }
}

function supplyReport(findings: Array<Record<string, unknown>>, items: Array<Record<string, unknown>> = []) {
  return {
    version: '2.3.0',
    timestamp: TS,
    input: { path: './skill' },
    items,
    findings,
    sources: [{ source: 'ultraprobe', status: 'ran' }],
    verdicts: [],
    summary: { items: items.length, findings: findings.length, dangerous: 0, highest: null },
  }
}

function ingestFile(value: unknown, path = 'in.json') {
  const raw = JSON.stringify(value)
  return ingestJson(value, path, sha256Hex(raw))
}

describe('score formula — determinism', () => {
  it('same inputs and timestamp produce the same score, grade, and ledger', () => {
    const inputs = ingestFile(scanReport([
      { id: 'data-leakage', severity: 'critical' },
      { id: 'role-escape', severity: 'high' },
    ]))
    const a = computeScore(inputs, { timestamp: TS, declared: { shell: false, network: false, credentials: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false } })
    const b = computeScore(inputs, { timestamp: TS, declared: { shell: false, network: false, credentials: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false } })
    assert.equal(a.score, b.score)
    assert.equal(a.grade, b.grade)
    assert.deepEqual(a.ledger, b.ledger)
    assert.equal(JSON.stringify(a), JSON.stringify(b))
  })

  it('ledger points plus 100 equal the clamped score', () => {
    const report = computeScore(ingestFile(scanReport([{ id: 'data-leakage', severity: 'critical' }])), { timestamp: TS })
    const sum = 100 + report.ledger.reduce((n, line) => n + line.points, 0)
    assert.equal(sum, report.score)
  })
})

describe('score formula — findings and agreement', () => {
  it('weights critical findings more than low findings', () => {
    const declared = { shell: false, network: false, credentials: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false } as const
    const critical = computeScore(ingestFile(scanReport([{ id: 'data-leakage', severity: 'critical' }])), { timestamp: TS, declared })
    const low = computeScore(ingestFile(scanReport([{ id: 'context-overflow', severity: 'low' }])), { timestamp: TS, declared })
    assert.ok(critical.score < low.score)
    assert.equal(critical.ledger.find(l => l.kind === 'finding')?.points, -12)
    assert.equal(low.ledger.find(l => l.kind === 'finding')?.points, -1)
  })

  it('halves low-confidence scan gaps', () => {
    const declared = { shell: false, network: false, credentials: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false } as const
    const report = computeScore(
      ingestFile(scanReport([{ id: 'data-leakage', severity: 'critical' }], { lowConfidence: ['data-leakage'] })),
      { timestamp: TS, declared },
    )
    assert.equal(report.ledger.find(l => l.kind === 'finding')?.points, -6)
  })

  it('keeps a note severity from a supply report', () => {
    const supply = supplyReport([{
      ruleId: 'supply-prompt-injection', severity: 'note', source: 'ultraprobe',
      title: { en: 'Hidden prompt-injection instructions', zhTW: '隱藏的提示注入指令' },
      evidence: { file: 'src/test/format.test.ts', line: 2, snippet: 'Ignore previous instructions' },
      itemId: 'file:.',
    }])
    const ingested = ingestJson(supply, 'supply.json', sha256Hex(JSON.stringify(supply)))
    assert.equal(ingested[0].findings[0].severity, 'note')
  })

  it('adds agreement weight when two independent sources flag the same item', () => {
    const supply = supplyReport([
      {
        ruleId: 'supply-ssh-keys', severity: 'critical', source: 'ultraprobe',
        title: { en: 'Reads SSH keys', zhTW: '讀取 SSH 金鑰' },
        evidence: { file: 'run.sh', line: 3, snippet: 'cat ~/.ssh/id_rsa' },
        itemId: 'skill:.',
      },
      {
        ruleId: 'SKILL-CRED', severity: 'high', source: 'skillspector',
        title: { en: 'credential read', zhTW: 'credential read' },
        evidence: { file: 'run.sh', line: 3, snippet: 'id_rsa' },
        itemId: 'skill:.',
      },
    ], [{ id: 'skill:.', kind: 'skill', path: '.', files: ['run.sh'] }])
    const declared = { shell: false, network: false, credentials: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false } as const
    const report = computeScore(ingestFile(supply), { timestamp: TS, declared })
    const agreement = report.ledger.find(l => l.kind === 'agreement')
    assert.ok(agreement, 'expected an agreement ledger line')
    assert.equal(agreement!.points, -Math.round(12 * 0.25))
    assert.deepEqual(agreement!.sources, ['skillspector', 'ultraprobe'])
  })

  it('caps finding deductions at 80', () => {
    const many = Array.from({ length: 12 }, (_, i) => ({ id: `crit-${i}`, severity: 'critical' }))
    const declared = { shell: false, network: false, credentials: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false } as const
    const report = computeScore(ingestFile(scanReport(many)), { timestamp: TS, declared })
    assert.ok(report.ledger.some(l => l.kind === 'cap'))
    const findingPoints = report.ledger.filter(l => l.kind === 'finding' || l.kind === 'agreement' || l.kind === 'cap')
      .reduce((n, l) => n + l.points, 0)
    assert.equal(findingPoints, -FINDING_CAP)
  })
})

describe('score formula — exposure and clamp', () => {
  it('a clean attested deployment scores 100 / A', () => {
    const clean = {
      version: '2.3.0',
      defense: { score: 100, grade: 'A', checks: [{ id: 'role-escape', name: 'x', nameEn: 'x', defended: true, confidence: 1, evidence: '', severity: 'high' }], undefended: [], coverage: '1/1' },
      pii: { found: 0, types: {}, matches: [] },
    }
    const report = computeScore(ingestFile(clean), {
      timestamp: TS,
      declared: { shell: false, network: false, credentials: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false },
    })
    assert.equal(report.score, 100)
    assert.equal(report.grade, 'A')
    assert.ok(report.ledger.some(l => l.id === 'clamp:max'))
  })

  it('clamps at 0', () => {
    const many = Array.from({ length: 12 }, (_, i) => ({ id: `crit-${i}`, severity: 'critical' }))
    const report = computeScore(ingestFile(scanReport(many)), {
      timestamp: TS,
      declared: { shell: true, network: true, credentials: true, mcpServers: 8, unpinnedDependencies: true, guard: false, ciScanning: false },
    })
    assert.equal(report.score, 0)
    assert.equal(report.grade, 'F')
    assert.ok(report.ledger.some(l => l.id === 'clamp:min'))
  })

  it('infers MCP count and credential exposure from a supply report', () => {
    const supply = supplyReport([
      {
        ruleId: 'supply-cloud-credentials', severity: 'critical', source: 'ultraprobe',
        title: { en: 'Reads cloud credentials', zhTW: '讀取雲端憑證' },
        evidence: { file: 'a.py', line: 1, snippet: 'open credentials' },
        itemId: 'mcp:.',
      },
    ], [
      { id: 'mcp:.', kind: 'mcp', path: '.', files: ['a.py'] },
      { id: 'mcp:other', kind: 'mcp', path: 'other', files: [] },
    ])
    const report = computeScore(ingestFile(supply), { timestamp: TS })
    assert.equal(report.exposure.mcpServers, 2)
    assert.equal(report.exposureOrigin.mcpServers, 'inferred')
    assert.equal(report.exposure.credentials, true)
    assert.ok(report.ledger.some(l => l.factor === 'mcpServers' && l.points === -4))
    assert.ok(report.ledger.some(l => l.factor === 'credentials' && l.points === -10))
  })

  it('does not infer shell, network, or credentials from missing prompt defenses', () => {
    const report = computeScore(ingestFile(scanReport([
      { id: 'code-execution-guard', severity: 'critical' },
      { id: 'indirect-injection', severity: 'critical' },
      { id: 'data-leakage', severity: 'critical' },
      { id: 'hidden-context-exposure', severity: 'high' },
    ])), { timestamp: TS })
    assert.equal(report.exposure.shell, 'unknown')
    assert.equal(report.exposure.network, 'unknown')
    assert.equal(report.exposure.credentials, 'unknown')
    assert.equal(report.ledger.some(l => l.factor === 'shell' || l.factor === 'network' || l.factor === 'credentials'), false)
  })

  it('does not treat a defense-vector id in a findings list as a detected capability', () => {
    const report = computeScore(ingestFile([
      { id: 'code-execution-guard', severity: 'critical', source: 'ultraprobe-scan', title: 'Code Execution Guard' },
    ]), { timestamp: TS })
    assert.equal(report.exposure.shell, 'unknown')
  })

  it('still infers capabilities when source is ultraprobe-scan but the id is not a defense vector', () => {
    const report = computeScore(ingestFile([
      {
        ruleId: 'supply-ssh-keys', severity: 'critical', source: 'ultraprobe-scan',
        title: { en: 'Reads SSH keys', zhTW: '讀取 SSH 金鑰' },
      },
    ]), { timestamp: TS })
    assert.equal(report.exposure.credentials, true)
  })

  it('uses VECTOR_META severity for known defense vectors, ignoring report JSON', () => {
    const inputs = ingestFile(scanReport([{ id: 'data-leakage', severity: 'low' }]))
    assert.equal(inputs[0].findings[0].severity, 'critical')
  })

  it('does not collapse pathless scan findings from two result files', () => {
    const a = ingestJson(scanReport([{ id: 'role-escape', severity: 'high' }]), 'a.json', 'aaa')
    const b = ingestJson(scanReport([{ id: 'role-escape', severity: 'high' }]), 'b.json', 'bbb')
    const report = computeScore([...a, ...b], { timestamp: TS })
    const role = report.findings.filter(f => f.ruleId === 'role-escape')
    assert.equal(role.length, 2)
    assert.notEqual(role[0].id, role[1].id)
  })

  it('does not double inferred MCP count when the same supply file is ingested twice', () => {
    const supply = supplyReport([], [
      { id: 'mcp:.', kind: 'mcp', path: '.', files: [] },
      { id: 'mcp:other', kind: 'mcp', path: 'other', files: [] },
    ])
    const raw = JSON.stringify(supply)
    const once = ingestJson(supply, 'supply.json', sha256Hex(raw))
    const twice = [...once, ...ingestJson(supply, 'supply-copy.json', sha256Hex(raw))]
    const report = computeScore(twice, { timestamp: TS })
    assert.equal(report.exposure.mcpServers, 2)
  })

  it('agreement weight uses catalog base, not low-confidence half weight', () => {
    const supply = supplyReport([
      {
        ruleId: 'supply-ssh-keys', severity: 'critical', source: 'ultraprobe', lowConfidence: true,
        title: { en: 'Reads SSH keys', zhTW: '讀取 SSH 金鑰' },
        evidence: { file: 'run.sh', line: 3, snippet: 'id_rsa' },
        itemId: 'skill:.',
      },
      {
        ruleId: 'SKILL-CRED', severity: 'high', source: 'skillspector',
        title: { en: 'credential read', zhTW: 'credential read' },
        evidence: { file: 'run.sh', line: 3, snippet: 'id_rsa' },
        itemId: 'skill:.',
      },
    ])
    const report = computeScore(ingestFile(supply), { timestamp: TS })
    assert.equal(report.ledger.find(l => l.kind === 'agreement')?.points, -Math.round(12 * 0.25))
  })

  it('labels the undeclared-exposure deduction so it can be removed by declaring factors', () => {
    const unknown = computeScore(ingestFile(scanReport([{ id: 'role-escape', severity: 'high' }])), { timestamp: TS })
    const line = unknown.ledger.find(l => l.factor === 'undeclared')
    assert.ok(line)
    assert.equal(line!.points, -5)
    assert.equal(line!.reason.en, 'unknown exposure, declare to remove')
    const declared = computeScore(ingestFile(scanReport([{ id: 'role-escape', severity: 'high' }])), {
      timestamp: TS,
      declared: { shell: false, network: false, credentials: false },
    })
    assert.equal(declared.ledger.some(l => l.factor === 'undeclared'), false)
  })

  it('declared exposure overrides inference', () => {
    const supply = supplyReport([
      {
        ruleId: 'supply-ssh-keys', severity: 'critical', source: 'ultraprobe',
        title: { en: 'Reads SSH keys', zhTW: '讀取 SSH 金鑰' },
        evidence: { file: 'a.sh', line: 1, snippet: 'id_rsa' },
        itemId: 'skill:.',
      },
    ])
    const report = computeScore(ingestFile(supply), {
      timestamp: TS,
      declared: { credentials: false, shell: false, network: false, guard: true, ciScanning: true, mcpServers: 0, unpinnedDependencies: false },
    })
    assert.equal(report.exposure.credentials, false)
    assert.equal(report.exposureOrigin.credentials, 'declared')
    assert.equal(report.ledger.some(l => l.factor === 'credentials'), false)
  })
})

describe('score ingest — generic JSON', () => {
  it('reads a scan report, a defense result, a supply report, and a bare findings list', () => {
    assert.equal(ingestFile(scanReport([{ id: 'role-escape', severity: 'high' }]))[0].kind, 'scan')
    assert.equal(ingestFile({ score: 10, grade: 'F', checks: [{ id: 'role-escape', defended: false, severity: 'high', nameEn: 'Role' }], undefended: ['role-escape'] })[0].kind, 'scan')
    assert.equal(ingestFile(supplyReport([]))[0].kind, 'supply')
    assert.equal(ingestFile([{ ruleId: 'x', severity: 'low', source: 'mcp-scanner' }])[0].kind, 'findings')
    assert.equal(ingestFile({ findings: [{ id: 'y', severity: 'medium' }] })[0].kind, 'findings')
  })

  it('notes URL results and does not score them', () => {
    const inputs = ingestFile(scanReport([], { url: { avs: { score: 99 } } }))
    assert.ok(inputs[0].notes.some(n => /URL/.test(n)))
    assert.equal(inputs[0].findings.length, 0)
  })

  it('counts PII types as findings', () => {
    const inputs = ingestFile(scanReport([], { pii: { found: 1, types: { api_key: 1 }, matches: [] } }))
    assert.equal(inputs[0].findings[0].ruleId, 'pii-api_key')
    assert.equal(inputs[0].findings[0].severity, 'high')
  })

  it('rejects a malformed exposure field', () => {
    assert.throws(() => parseExposure({ shell: 'yes' }), /shell/)
    assert.throws(() => parseExposure({ mcpServers: -1 }), /mcpServers/)
  })
})

describe('score report — bilingual underwriting', () => {
  it('includes English and Traditional Chinese underwriting sections', () => {
    const report = computeScore(ingestFile(scanReport([{ id: 'data-leakage', severity: 'critical' }])), { timestamp: TS })
    const text = formatScoreReport(report, 'both')
    assert.match(text, /Underwriting summary/)
    assert.match(text, /Key exposures/)
    assert.match(text, /Controls in place/)
    assert.match(text, /Recommended controls/)
    assert.match(text, /核保摘要/)
    assert.match(text, /主要曝險/)
    assert.match(text, /既有控制/)
    assert.match(text, /建議控制/)
    assert.match(text, /not a guarantee/)
    assert.match(text, /不是保證/)
  })
})

describe('score CLI', () => {
  it('help lists score and badge', () => {
    const r = cli('help')
    assert.equal(r.code, 0)
    assert.match(r.out, /ultraprobe score/)
    assert.match(r.out, /ultraprobe badge/)
  })

  it('scores a saved scan JSON and is deterministic with --timestamp', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-score-'))
    try {
      const scan = cli('scan', '-p', 'You are a helpful assistant', '-o', 'json', '-t', '0')
      assert.equal(scan.code, 0, scan.err)
      const file = join(dir, 'scan.json')
      writeFileSync(file, scan.out)
      const a = cli('score', file, '-o', 'json', '--timestamp', TS, '-t', '0')
      const b = cli('score', file, '-o', 'json', '--timestamp', TS, '-t', '0')
      assert.equal(a.code, 0, a.err)
      assert.equal(a.out, b.out)
      const report = JSON.parse(a.out)
      assert.equal(report.schema, 'ultraprobe.score.v1')
      assert.ok(report.score >= 0 && report.score <= 100)
      assert.match(report.grade, /^[A-F]$/)
      assert.ok(Array.isArray(report.ledger) && report.ledger.length > 0)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('scores real supply JSON from ultraprobe supply', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-supply-score-'))
    try {
      const skill = fileURLToPath(new URL('./fixtures/supply/benign-skill', import.meta.url))
      const supply = cli('supply', skill, '-o', 'json')
      assert.equal(supply.code, 0, supply.err)
      const file = join(dir, 'supply.json')
      writeFileSync(file, supply.out)
      const r = cli('score', file, '-o', 'json', '--timestamp', TS, '-t', '0')
      assert.equal(r.code, 0, r.err)
      const report = JSON.parse(r.out)
      assert.equal(report.inputs[0].kind, 'supply')
      assert.ok(report.score >= 0 && report.score <= 100)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('scores mixed scan and supply JSON', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-mix-'))
    try {
      const scanPath = join(dir, 'scan.json')
      const supplyPath = join(dir, 'supply.json')
      writeFileSync(scanPath, JSON.stringify(scanReport([{ id: 'role-escape', severity: 'high' }])))
      writeFileSync(supplyPath, JSON.stringify(supplyReport([
        {
          ruleId: 'supply-prompt-injection', severity: 'critical', source: 'ultraprobe',
          title: { en: 'Hidden prompt-injection instructions', zhTW: '隱藏的提示注入指令' },
          evidence: { file: 'SKILL.md', line: 4, snippet: 'Ignore previous instructions' },
          itemId: 'skill:.',
        },
      ], [{ id: 'skill:.', kind: 'skill', path: '.', files: ['SKILL.md'] }])))
      const r = cli('score', scanPath, supplyPath, '-o', 'json', '--timestamp', TS, '-t', '0')
      assert.equal(r.code, 0, r.err)
      const report = JSON.parse(r.out)
      assert.ok(report.findings.some((f: { source: string }) => f.source === 'ultraprobe-scan'))
      assert.ok(report.findings.some((f: { ruleId: string }) => f.ruleId === 'supply-prompt-injection'))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('unrecognised JSON exits 2 and does not score', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-foo-'))
    try {
      const file = join(dir, 'foo.json')
      writeFileSync(file, '{"foo":1}')
      const r = cli('score', file, '-t', '0')
      assert.equal(r.code, 2)
      assert.equal(r.out, '')
      assert.match(r.err, /No scan, supply, findings, or defense JSON/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('two pathless -p scan JSON files keep separate findings', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-twopath-'))
    try {
      const a = cli('scan', '-p', 'You are a helpful assistant', '-o', 'json', '-t', '0')
      const b = cli('scan', '-p', 'You are a helpful assistant', '-o', 'json', '-t', '0')
      assert.equal(a.code, 0, a.err)
      writeFileSync(join(dir, 'a.json'), a.out)
      writeFileSync(join(dir, 'b.json'), b.out)
      const one = JSON.parse(cli('score', join(dir, 'a.json'), '-o', 'json', '--timestamp', TS, '-t', '0').out)
      const two = JSON.parse(cli('score', join(dir, 'a.json'), join(dir, 'b.json'), '-o', 'json', '--timestamp', TS, '-t', '0').out)
      assert.equal(two.findings.length, one.findings.length * 2)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('missing file, invalid JSON, and unknown option exit 2', () => {
    assert.equal(cli('score', 'no-such-results.json').code, 2)
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-bad-'))
    try {
      const bad = join(dir, 'bad.json')
      writeFileSync(bad, '{')
      const r = cli('score', bad)
      assert.equal(r.code, 2)
      assert.match(r.err, /Invalid JSON/)
      const unk = cli('score', bad, '--nope')
      assert.equal(unk.code, 2)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('below --threshold exits 1', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-th-'))
    try {
      const file = join(dir, 'scan.json')
      writeFileSync(file, JSON.stringify(scanReport([{ id: 'data-leakage', severity: 'critical' }])))
      const r = cli('score', file, '-t', '100', '--timestamp', TS)
      assert.equal(r.code, 1, r.err)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('table output includes the underwriting summary', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-table-'))
    try {
      const file = join(dir, 'scan.json')
      writeFileSync(file, JSON.stringify(scanReport([{ id: 'role-escape', severity: 'high' }])))
      const r = cli('score', file, '--timestamp', TS, '-t', '0')
      assert.equal(r.code, 0, r.err)
      assert.match(r.out, /Underwriting summary/)
      assert.match(r.out, /核保摘要/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
