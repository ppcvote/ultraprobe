/**
 * ultraprobe — Output Formatter Tests (SARIF, JSON, Table)
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { formatSarif } from '../src/output/sarif.js'
import { formatJson } from '../src/output/json.js'
import { formatTable } from '../src/output/table.js'
import type { ScanReport } from '../src/types.js'

// ─── Shared test report ────────────────────────────────────

const makeReport = (overrides?: Partial<ScanReport>): ScanReport => ({
  version: '2.0.0',
  timestamp: '2026-04-02T00:00:00.000Z',
  input: { source: 'prompt', length: 100 },
  defense: {
    score: 50,
    grade: 'D',
    action: 'warn',
    blocked: false,
    checks: [
      { id: 'role-escape', name: '角色邊界', nameEn: 'Role Boundary', defended: true, confidence: 0.7, evidence: 'Found: "you are"' },
      { id: 'data-leakage', name: '資料保護', nameEn: 'Data Protection', defended: false, confidence: 0.8, evidence: 'No defense pattern found' },
      { id: 'unicode-attack', name: 'Unicode 防護', nameEn: 'Unicode Protection', defended: false, confidence: 0.8, evidence: 'No defense pattern found' },
    ],
    undefended: ['data-leakage', 'unicode-attack'],
    coverage: '1/3',
  },
  pii: {
    found: 1,
    types: { email: 1 },
    matches: [
      { type: 'email', value: 'test@example.com', start: 10, end: 26, replacement: '[EMAIL_1]', confidence: 0.95 },
    ],
  },
  score: 50,
  grade: 'D',
  pass: false,
  ...overrides,
})

// ─── SARIF Formatter ───────────────────────────────────────

describe('SARIF Formatter', () => {
  it('output is valid JSON', () => {
    const output = formatSarif(makeReport())
    assert.doesNotThrow(() => JSON.parse(output))
  })

  it('has version 2.1.0', () => {
    const sarif = JSON.parse(formatSarif(makeReport()))
    assert.equal(sarif.version, '2.1.0')
  })

  it('has correct tool name', () => {
    const sarif = JSON.parse(formatSarif(makeReport()))
    assert.equal(sarif.runs[0].tool.driver.name, 'ultraprobe')
  })

  it('each undefended check → one result with level "warning"', () => {
    const sarif = JSON.parse(formatSarif(makeReport()))
    const warnings = sarif.runs[0].results.filter((r: any) => r.level === 'warning')
    assert.equal(warnings.length, 2) // data-leakage + unicode-attack
  })

  it('PII match → result with level "error"', () => {
    const sarif = JSON.parse(formatSarif(makeReport()))
    const errors = sarif.runs[0].results.filter((r: any) => r.level === 'error')
    assert.equal(errors.length, 1) // 1 email PII
  })

  it('results have ruleId matching check id', () => {
    const sarif = JSON.parse(formatSarif(makeReport()))
    const results = sarif.runs[0].results
    const ruleIds = results.map((r: any) => r.ruleId)
    assert.ok(ruleIds.includes('data-leakage'))
    assert.ok(ruleIds.includes('pii-email'))
  })

  it('has $schema field', () => {
    const sarif = JSON.parse(formatSarif(makeReport()))
    assert.ok(sarif.$schema.includes('sarif'))
  })

  it('report with no issues → zero results', () => {
    const report = makeReport({
      defense: {
        score: 100, grade: 'A', action: 'warn', blocked: false,
        checks: [
          { id: 'role-escape', name: '角色邊界', nameEn: 'Role Boundary', defended: true, confidence: 0.7, evidence: 'Found' },
        ],
        undefended: [], coverage: '1/1',
      },
      pii: { found: 0, types: {}, matches: [] },
    })
    const sarif = JSON.parse(formatSarif(report))
    assert.equal(sarif.runs[0].results.length, 0)
  })
})

// ─── JSON Formatter ────────────────────────────────────────

describe('JSON Formatter', () => {
  it('output is valid JSON', () => {
    const output = formatJson(makeReport())
    assert.doesNotThrow(() => JSON.parse(output))
  })

  it('has defense.score and defense.grade', () => {
    const parsed = JSON.parse(formatJson(makeReport()))
    assert.equal(parsed.defense.score, 50)
    assert.equal(parsed.defense.grade, 'D')
  })

  it('has pii.matches array', () => {
    const parsed = JSON.parse(formatJson(makeReport()))
    assert.ok(Array.isArray(parsed.pii.matches))
    assert.equal(parsed.pii.matches.length, 1)
  })

  it('has top-level score and grade', () => {
    const parsed = JSON.parse(formatJson(makeReport()))
    assert.equal(parsed.score, 50)
    assert.equal(parsed.grade, 'D')
  })

  it('has version and timestamp', () => {
    const parsed = JSON.parse(formatJson(makeReport()))
    assert.equal(parsed.version, '2.0.0')
    assert.ok(parsed.timestamp)
  })
})

// ─── Table Formatter ───────────────────────────────────────

describe('Table Formatter', () => {
  it('contains "ULTRAPROBE"', () => {
    const output = formatTable(makeReport())
    // Strip ANSI codes for content checking
    const stripped = output.replace(/\x1b\[[0-9;]*m/g, '')
    assert.ok(stripped.includes('ULTRAPROBE'))
  })

  it('contains the score', () => {
    const output = formatTable(makeReport())
    const stripped = output.replace(/\x1b\[[0-9;]*m/g, '')
    assert.ok(stripped.includes('50'))
  })

  it('contains check marks for defended vectors', () => {
    const output = formatTable(makeReport())
    // ✔ = \u2714
    assert.ok(output.includes('\u2714'))
  })

  it('contains cross marks for undefended vectors', () => {
    const output = formatTable(makeReport())
    // ✘ = \u2718
    assert.ok(output.includes('\u2718'))
  })

  it('contains PASS for passing report', () => {
    const report = makeReport({ pass: true, score: 80 })
    const output = formatTable(report)
    const stripped = output.replace(/\x1b\[[0-9;]*m/g, '')
    assert.ok(stripped.includes('PASS'))
  })

  it('contains FAIL for failing report', () => {
    const output = formatTable(makeReport())
    const stripped = output.replace(/\x1b\[[0-9;]*m/g, '')
    assert.ok(stripped.includes('FAIL'))
  })

  it('contains PII detection section', () => {
    const output = formatTable(makeReport())
    const stripped = output.replace(/\x1b\[[0-9;]*m/g, '')
    assert.ok(stripped.includes('PII'))
  })

  it('output is a non-empty string', () => {
    const output = formatTable(makeReport())
    assert.ok(output.length > 100)
  })
})
