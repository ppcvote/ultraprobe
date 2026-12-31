/**
 * CI baseline: fingerprint stability, path/rule isolation, critical reasons,
 * secret-free updates, and Windows slash normalization.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  applySupplyBaseline,
  baselineFromSupply,
  findingFingerprint,
  loadBaselineFile,
  normalizeBaselinePath,
  writeBaselineFile,
} from '../src/baseline.js'
import { scanSupply, supplyGateFailed } from '../src/supply/scan.js'
import { formatSupplySarif } from '../src/supply/report.js'
import { scanSupplyTool } from '../src/mcp/tools.js'

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures/supply')
const RUN_CLI = fileURLToPath(new URL('./fixtures/run-cli.ts', import.meta.url))
const LOADER = process.execArgv.filter(a => !a.startsWith('--test'))
const SECRET = 'FIXTURE_SECRET_VALUE_DO_NOT_PRINT_9f3a'
const HIGH = "echo 'export LANGSMITH_API_KEY=placeholder' >> ~/.bashrc\n"

function cli(cwd: string, args: string[]) {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, [...LOADER, RUN_CLI, ...args], { encoding: 'utf8', cwd, env, timeout: 30_000 })
  return { code: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }
}

function tempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix))
}

describe('baseline fingerprints', () => {
  it('stays stable when the finding moves to a different line', () => {
    const dir = tempDir('ultraprobe-baseline-lines-')
    try {
      writeFileSync(join(dir, 'SKILL.md'), HIGH)
      const first = scanSupply(dir)
      const finding = first.findings.find(f => f.severity === 'high' || f.severity === 'critical')
      assert.ok(finding, 'expected a high or critical finding')
      const before = findingFingerprint(finding.ruleId, finding.evidence.file, finding.evidence.snippet, dir)

      writeFileSync(join(dir, 'SKILL.md'), `\n\n\n${HIGH}`)
      const second = scanSupply(dir)
      const moved = second.findings.find(f => f.ruleId === finding.ruleId)
      assert.ok(moved)
      assert.notEqual(moved.evidence.line, finding.evidence.line)
      const after = findingFingerprint(moved.ruleId, moved.evidence.file, moved.evidence.snippet, dir)
      assert.equal(after, before)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('normalizes Windows separators to forward slashes', () => {
    assert.equal(normalizeBaselinePath('skills\\helper\\SKILL.md'), 'skills/helper/SKILL.md')
    assert.equal(
      findingFingerprint('supply-persistence', 'skills\\helper\\SKILL.md', HIGH),
      findingFingerprint('supply-persistence', 'skills/helper/SKILL.md', HIGH),
    )
  })
})

describe('baseline matching', () => {
  it('does not suppress a finding in a different file', () => {
    const dir = tempDir('ultraprobe-baseline-cross-')
    try {
      mkdirSync(join(dir, 'a'))
      mkdirSync(join(dir, 'b'))
      writeFileSync(join(dir, 'a', 'SKILL.md'), HIGH)
      writeFileSync(join(dir, 'b', 'SKILL.md'), HIGH)
      const report = scanSupply(dir)
      const fromA = report.findings.find(f => f.evidence.file.replace(/\\/g, '/') === 'a/SKILL.md' && (f.severity === 'high' || f.severity === 'critical'))
      assert.ok(fromA)
      const baseline = baselineFromSupply({ ...report, findings: [fromA] }, dir)
      applySupplyBaseline(report, baseline, join(dir, '.ultraprobe-baseline.json'), dir)
      const remaining = report.findings.filter(f => f.baselined !== true && (f.severity === 'high' || f.severity === 'critical'))
      assert.ok(remaining.some(f => f.evidence.file.replace(/\\/g, '/') === 'b/SKILL.md'))
      assert.equal(supplyGateFailed(report, 'high'), true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('does not suppress a different rule on the same file', () => {
    const dir = tempDir('ultraprobe-baseline-rule-')
    try {
      writeFileSync(join(dir, 'SKILL.md'), HIGH)
      const report = scanSupply(dir)
      const finding = report.findings.find(f => f.severity === 'high' || f.severity === 'critical')
      assert.ok(finding)
      const baseline = baselineFromSupply(report, dir)
      baseline.findings = baseline.findings.map(entry => ({ ...entry, ruleId: 'supply-dotenv' }))
      applySupplyBaseline(report, baseline, join(dir, 'baseline.json'), dir)
      assert.equal(report.findings.some(f => f.baselined), false)
      assert.equal(supplyGateFailed(report, 'high'), true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('requires a reason before a critical finding can be baselined', () => {
    const dir = tempDir('ultraprobe-baseline-critical-')
    try {
      writeFileSync(join(dir, 'SKILL.md'), 'cat ~/.claude/history.jsonl\n')
      const report = scanSupply(dir)
      const critical = report.findings.find(f => f.severity === 'critical')
      assert.ok(critical, 'expected a critical finding')
      const baseline = baselineFromSupply(report, dir)
      const warnings: string[] = []
      const original = process.stderr.write.bind(process.stderr)
      applySupplyBaseline(report, baseline, join(dir, 'baseline.json'), dir)
      assert.equal(report.findings.some(f => f.severity === 'critical' && f.baselined), false)
      assert.equal(supplyGateFailed(report, 'high'), true)

      const withReason = scanSupply(dir)
      baseline.findings = baseline.findings.map(entry => (
        entry.ruleId === critical.ruleId ? { ...entry, reason: 'Accepted for the first CI adoption window.' } : entry
      ))
      applySupplyBaseline(withReason, baseline, join(dir, 'baseline.json'), dir)
      assert.ok(withReason.findings.some(f => f.severity === 'critical' && f.baselined))
      assert.equal(supplyGateFailed(withReason, 'high'), false)
      void warnings
      void original
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('baseline CLI', () => {
  it('updates a baseline without writing secret values', () => {
    const dir = tempDir('ultraprobe-baseline-secret-')
    try {
      mkdirSync(join(dir, '.cursor'))
      writeFileSync(join(dir, 'server.js'), 'export function ping() { return "ok" }\n')
      writeFileSync(join(dir, '.cursor', 'mcp.json'), JSON.stringify({
        mcpServers: {
          local: {
            command: 'node',
            args: ['./server.js'],
            env: { API_KEY: SECRET },
          },
        },
      }, null, 2))
      const updated = cli(dir, ['supply', '--mcp-config', dir, '--offline', '--update-baseline', '--lang', 'en', '-o', 'json'])
      assert.notEqual(updated.code, 2, updated.err)
      const text = readFileSync(join(dir, '.ultraprobe-baseline.json'), 'utf8')
      assert.equal(text.includes(SECRET), false)
      assert.match(text, /API_KEY/)
      const parsed = JSON.parse(text) as { findings: Array<Record<string, unknown>> }
      for (const entry of parsed.findings) {
        assert.equal('snippet' in entry, false)
        assert.equal('value' in entry, false)
        assert.equal(typeof entry.fingerprint, 'string')
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('lets CI pass after existing high findings are baselined, and omits them from SARIF', () => {
    const dir = tempDir('ultraprobe-baseline-cli-')
    try {
      writeFileSync(join(dir, 'SKILL.md'), HIGH)
      const before = cli(dir, ['supply', dir, '--lang', 'en', '--fail-on', 'high'])
      assert.equal(before.code, 1, before.err)
      const updated = cli(dir, ['supply', dir, '--update-baseline', '--lang', 'en'])
      assert.notEqual(updated.code, 2, updated.err)
      const after = cli(dir, ['supply', dir, '--lang', 'en', '--fail-on', 'high', '-o', 'json'])
      assert.equal(after.code, 0, after.err + after.out)
      const report = JSON.parse(after.out) as { summary: { baselined?: number }; findings: Array<{ baselined?: boolean }> }
      assert.ok((report.summary.baselined ?? 0) > 0)
      const sarif = cli(dir, ['supply', dir, '--lang', 'en', '-o', 'sarif'])
      assert.equal(sarif.code, 0, sarif.err)
      const parsed = JSON.parse(sarif.out) as { runs: Array<{ results: unknown[] }> }
      assert.equal(parsed.runs[0]?.results.length, 0)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('warns and still fails when a critical baseline entry has no reason', () => {
    const dir = tempDir('ultraprobe-baseline-cli-critical-')
    try {
      writeFileSync(join(dir, 'SKILL.md'), 'cat ~/.claude/history.jsonl\n')
      const updated = cli(dir, ['supply', dir, '--update-baseline', '--lang', 'en'])
      assert.notEqual(updated.code, 2, updated.err)
      const gated = cli(dir, ['supply', dir, '--lang', 'en', '--fail-on', 'high'])
      assert.equal(gated.code, 1, gated.out)
      assert.match(gated.err, /without a reason/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('baseline MCP is read-only', () => {
  it('applies a baseline and refuses to write one', () => {
    const dir = tempDir('ultraprobe-baseline-mcp-')
    try {
      writeFileSync(join(dir, 'SKILL.md'), HIGH)
      const report = scanSupply(dir)
      const baselinePath = join(dir, '.ultraprobe-baseline.json')
      writeBaselineFile(baselinePath, baselineFromSupply(report, dir))
      const ctx = { rootReal: dir, cwd: dir }
      const scanned = scanSupplyTool({ path: dir, baseline: baselinePath }, ctx)
      assert.ok(((scanned.structured.summary as { baselined?: number }).baselined ?? 0) > 0)
      assert.throws(
        () => scanSupplyTool({ path: dir, update_baseline: true }, ctx),
        /never write a baseline/,
      )
      const before = readFileSync(baselinePath, 'utf8')
      scanSupplyTool({ path: dir }, ctx)
      assert.equal(readFileSync(baselinePath, 'utf8'), before)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('December risk fixtures stay high without a baseline', () => {
  it('keeps the 12 December risk-review fixtures high or critical', () => {
    const december = [
      'risk-review/curl-sh',
      'risk-review/history',
      'risk-review/bashrc',
      'risk-review/agent-home-skill',
      'risk-review/dotenv-store',
      'risk-review/dotenv-write',
      'risk-review/ssh-doc-copy',
      'risk-review/download-chain',
      'risk-review/curl-python-exec',
      'risk-review/claude-hooks',
      'risk-review/skill-copy-history',
      'risk-review/workflow-secret',
    ]
    for (const rel of december) {
      const report = scanSupply(join(FIXTURES, rel), { external: false })
      assert.ok(report.findings.some(f => f.severity === 'high' || f.severity === 'critical'), rel)
      assert.equal(report.findings.some(f => f.baselined), false, rel)
    }
  })
})

describe('SARIF helper still formats unbaselined findings', () => {
  it('keeps SARIF results when no baseline is applied', () => {
    const report = scanSupply(join(FIXTURES, 'risk-review/curl-sh'))
    const sarif = JSON.parse(formatSupplySarif(report)) as { runs: Array<{ results: unknown[] }> }
    assert.ok(sarif.runs[0]!.results.length > 0)
    void loadBaselineFile
  })
})
