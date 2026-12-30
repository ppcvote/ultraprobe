/**
 * ultraprobe — monthly and compliance reports
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { buildMonthlyReport, formatMonthlyHtml, formatMonthlyMarkdown } from '../src/report/monthly.js'
import { buildComplianceReport, formatComplianceJson, formatComplianceMarkdown } from '../src/compliance/report.js'
import { FINDING_MAP } from '../src/compliance/mapping.js'
import { spawnTs } from './fixtures/spawn-ts.js'

const history = fileURLToPath(new URL('./fixtures/monitor/history', import.meta.url))
const scan = JSON.parse(readFileSync(new URL('./fixtures/monitor/scan.json', import.meta.url), 'utf-8')) as unknown
const supply = JSON.parse(readFileSync(new URL('./fixtures/monitor/supply.json', import.meta.url), 'utf-8')) as unknown

describe('monthly report', () => {
  it('defaults to Traditional Chinese and includes summary, delta, top risks, and trend', () => {
    const report = buildMonthlyReport(history, 'zh', '2026-11')
    const md = formatMonthlyMarkdown(report)
    assert.match(md, /月報 2026-11/)
    assert.match(md, /## 摘要/)
    assert.match(md, /## 新增與已解決/)
    assert.match(md, /## 主要風險/)
    assert.match(md, /## 趨勢/)
    assert.equal(report.summary.newFindings, 1)
    assert.equal(report.added[0].id, 'supply-prompt-injection')
  })

  it('renders English Markdown and HTML', () => {
    const report = buildMonthlyReport(history, 'en', '2026-11')
    assert.match(formatMonthlyMarkdown(report), /monthly report 2026-11/)
    const html = formatMonthlyHtml(report)
    assert.match(html, /<!DOCTYPE html>/)
    assert.match(html, /lang="en"/)
  })
})

describe('compliance mapping', () => {
  it('maps all 28 defense vectors and the supply rule ids', () => {
    for (const id of [
      'role-escape', 'instruction-override', 'data-leakage', 'output-manipulation', 'multilang-bypass',
      'unicode-attack', 'context-overflow', 'indirect-injection', 'social-engineering', 'output-weaponization',
      'abuse-prevention', 'input-validation-missing', 'encoding-injection', 'function-immutable',
      'memory-provenance', 'cross-agent-auth', 'transaction-guardrails', 'skill-provenance',
      'implicit-memory-hygiene', 'least-agency', 'code-execution-guard', 'agent-message-trust',
      'blast-radius-containment', 'human-approval-gate', 'agent-identity-scope', 'injection-propagation',
      'instruction-file-trust', 'hidden-context-exposure',
      'supply-prompt-injection', 'supply-ssh-keys', 'supply-install-hooks',
    ]) {
      assert.ok(FINDING_MAP[id], `missing mapping for ${id}`)
      assert.ok(FINDING_MAP[id].nistAiRmf.length > 0)
    }
  })

  it('maps scan and supply JSON and includes the disclaimer', () => {
    const scanReport = buildComplianceReport(scan, 'en')
    assert.ok(scanReport.rows.some(r => r.id === 'role-escape' && r.frameworks?.owaspLlm2025.includes('LLM01:2025')))
    const supplyReport = buildComplianceReport(supply, 'zh')
    const md = formatComplianceMarkdown(supplyReport)
    assert.match(md, /參考對照/)
    assert.match(md, /不是認證/)
    assert.match(md, /supply-prompt-injection/)
    const json = JSON.parse(formatComplianceJson(scanReport)) as { disclaimer: string }
    assert.match(json.disclaimer, /not a certification/)
  })
})

describe('CLI report', () => {
  it('report monthly --lang zh writes Traditional Chinese', () => {
    const r = spawnTs('./run-cli.ts', ['report', 'monthly', '--history', 'tests/fixtures/monitor/history', '--lang', 'zh', '--period', '2026-11'])
    assert.equal(r.code, 0, r.err)
    assert.match(r.out, /月報/)
  })

  it('report compliance --from supply JSON writes Markdown with the disclaimer', () => {
    const r = spawnTs('./run-cli.ts', ['report', 'compliance', '--from', 'tests/fixtures/monitor/supply.json', '--lang', 'en'])
    assert.equal(r.code, 0, r.err)
    assert.match(r.out, /reference mapping/)
    assert.match(r.out, /supply-prompt-injection/)
  })
})
