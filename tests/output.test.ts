/**
 * ultraprobe — Output Formatter Tests (SARIF, JSON, Table)
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { formatSarif } from '../src/output/sarif.js'
import { formatJson } from '../src/output/json.js'
import { formatTable } from '../src/output/table.js'
import { red, stripAnsi, truncateVisible } from '../src/output/ansi.js'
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

  it('a PII result points at the line of the match; a missing defense belongs to the whole prompt, line 1', () => {
    const report = makeReport()
    report.pii.matches[0].line = 4
    const lines = JSON.parse(formatSarif(report)).runs[0].results
      .map((r: any) => [r.ruleId, r.locations[0].physicalLocation.region.startLine])
    assert.deepEqual(lines, [['data-leakage', 1], ['unicode-attack', 1], ['pii-email', 4]])
  })

  it('a PII match without a line (a report built by hand) → line 1', () => {
    const pii = JSON.parse(formatSarif(makeReport())).runs[0].results.find((r: any) => r.ruleId === 'pii-email')
    assert.equal(pii.locations[0].physicalLocation.region.startLine, 1)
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

  it('every result has a ruleIndex that points at the rule with the same id', () => {
    const run = JSON.parse(formatSarif(makeReport({ pii: {
      found: 2, types: { email: 2 },
      matches: [
        { type: 'email', value: 'a@example.com', start: 0, end: 13, replacement: '[EMAIL_1]', confidence: 0.95 },
        { type: 'email', value: 'b@example.com', start: 20, end: 33, replacement: '[EMAIL_2]', confidence: 0.95 },
      ],
    } }))).runs[0]
    assert.equal(run.results.length, 4)
    for (const result of run.results) {
      assert.equal(typeof result.ruleIndex, 'number')
      assert.equal(run.tool.driver.rules[result.ruleIndex].id, result.ruleId)
    }
    const ids = run.tool.driver.rules.map((r: any) => r.id)
    assert.equal(new Set(ids).size, ids.length, 'rules must be unique')
  })

  it('a defense rule defaults to "warning" whether or not this prompt is defended', () => {
    const rules = JSON.parse(formatSarif(makeReport())).runs[0].tool.driver.rules
    assert.equal(rules.find((r: any) => r.id === 'role-escape').defaultConfiguration.level, 'warning')  // defended
    assert.equal(rules.find((r: any) => r.id === 'data-leakage').defaultConfiguration.level, 'warning') // not defended
    assert.equal(rules.find((r: any) => r.id === 'pii-email').defaultConfiguration.level, 'error')
  })

  const locationOf = (input: ScanReport['input']) =>
    JSON.parse(formatSarif(makeReport({ input }))).runs[0].results.map((r: any) => r.locations[0].physicalLocation.artifactLocation)

  it('--file with a relative path → that path, percent-encoded, relative to %SRCROOT%', () => {
    for (const [path, uri] of [
      ['prompts/system.txt', 'prompts/system.txt'],
      ['./prompts/system.txt', 'prompts/system.txt'],
      ['prompts\\system.txt', 'prompts/system.txt'],
      ['sub dir/提示.txt', 'sub%20dir/%E6%8F%90%E7%A4%BA.txt'],
    ]) {
      for (const loc of locationOf({ source: 'file', length: 1, path })) assert.deepEqual(loc, { uri, uriBaseId: '%SRCROOT%' }, path)
    }
  })

  it('--file with an absolute path → a file:// URI and no uriBaseId, never a reference that starts with "/"', () => {
    for (const [path, uri] of [
      ['/home/ci/prompt.txt', 'file:///home/ci/prompt.txt'],
      ['C:\\work\\my prompt.txt', 'file:///C:/work/my%20prompt.txt'],
    ]) {
      for (const loc of locationOf({ source: 'file', length: 1, path })) assert.deepEqual(loc, { uri }, path)
    }
  })

  it('text that did not come from a file is labelled with its real source', () => {
    for (const source of ['prompt', 'stdin', 'url'] as const) {
      for (const loc of locationOf({ source, length: 1 })) assert.deepEqual(loc, { uri: source })
    }
  })

  it('"." and ".." segments are resolved; a path outside the scan directory or an empty one → prompt-file', () => {
    for (const [path, uri] of [
      ['prompts/./sub/../system.txt', 'prompts/system.txt'],
      ['a\\..\\b.txt', 'b.txt'],
    ]) {
      for (const loc of locationOf({ source: 'file', length: 1, path })) assert.deepEqual(loc, { uri, uriBaseId: '%SRCROOT%' }, path)
    }
    for (const path of ['../secret/prompt.txt', '..\\prompt.txt', 'a/../../prompt.txt', './', '.']) {
      for (const loc of locationOf({ source: 'file', length: 1, path })) assert.deepEqual(loc, { uri: 'prompt-file' }, path)
    }
    for (const loc of locationOf({ source: 'file', length: 1 })) assert.deepEqual(loc, { uri: 'prompt-file' })
  })

  it('a Windows share → file://server/share/... (RFC 8089)', () => {
    for (const loc of locationOf({ source: 'file', length: 1, path: '\\\\server\\share\\prompt.txt' })) {
      assert.deepEqual(loc, { uri: 'file://server/share/prompt.txt' })
    }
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

  it('the footer shows the threshold the scan was judged against', () => {
    assert.ok(formatTable(makeReport()).includes('(threshold: 60)'))
    assert.ok(formatTable(makeReport({ pass: true }), 0).includes('(threshold: 0)'))
  })
})

// ─── Colors and long colored lines ─────────────────────────

describe('Colors', () => {
  const ENV = ['NO_COLOR', 'FORCE_COLOR'] as const
  /** Runs `fn` with these environment values and stdout.isTTY, then restores both. */
  function withEnv(env: Partial<Record<typeof ENV[number], string>>, isTTY: boolean, fn: () => void) {
    const saved = Object.fromEntries(ENV.map(k => [k, process.env[k]]))
    const savedTTY = Object.getOwnPropertyDescriptor(process.stdout, 'isTTY')
    try {
      for (const k of ENV) { if (k in env) process.env[k] = env[k]; else delete process.env[k] }
      Object.defineProperty(process.stdout, 'isTTY', { value: isTTY, configurable: true })
      fn()
    } finally {
      for (const k of ENV) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k] }
      if (savedTTY) Object.defineProperty(process.stdout, 'isTTY', savedTTY)
      else delete (process.stdout as { isTTY?: boolean }).isTTY
    }
  }

  it('on for a terminal, off for a file or pipe', () => {
    withEnv({}, true, () => assert.equal(red('x'), '\x1b[31mx\x1b[0m'))
    withEnv({}, false, () => assert.equal(red('x'), 'x'))
  })

  it('NO_COLOR (non-empty) turns them off, an empty NO_COLOR does not', () => {
    withEnv({ NO_COLOR: '1' }, true, () => assert.equal(red('x'), 'x'))
    withEnv({ NO_COLOR: '' }, true, () => assert.equal(red('x'), '\x1b[31mx\x1b[0m'))
  })

  it('FORCE_COLOR turns them on for a pipe; "0" does not; NO_COLOR still wins', () => {
    withEnv({ FORCE_COLOR: '1' }, false, () => assert.equal(red('x'), '\x1b[31mx\x1b[0m'))
    withEnv({ FORCE_COLOR: '0' }, false, () => assert.equal(red('x'), 'x'))
    withEnv({ FORCE_COLOR: '1', NO_COLOR: '1' }, false, () => assert.equal(red('x'), 'x'))
  })

  it('a long colored line is cut without splitting a color code, and every box line has the same width', () => {
    const part = (summary: string) => ({ score: 45, grade: 'E' as const, summary, categories: [] })
    const report = makeReport({ url: {
      avs: {
        score: 45, grade: 'E',
        seo: part('Significant SEO issues. 3 critical problem(s) detected.'),
        aeo: part('Poorly optimized for AI search engines. 3 critical issue(s) need attention.'),
        aao: part('Low agent accessibility. 3 issue(s) make it difficult for AI agents to use your site.'),
      },
      chatbots: [], fetchedUrl: 'https://example.com/', fetchStatus: 200,
    } } as Partial<ScanReport>)
    withEnv({ FORCE_COLOR: '1' }, false, () => {
      const boxLines = formatTable(report).split('\n').filter(l => /[║╔╚╠╟]/.test(stripAnsi(l)))
      assert.ok(boxLines.length > 20)
      for (const line of boxLines) {
        assert.equal(stripAnsi(line).length, 76, JSON.stringify(stripAnsi(line)))
        const opened = (line.match(/\x1b\[(?!0m)[0-9;]*m/g) || []).length
        const reset = (line.match(/\x1b\[0m/g) || []).length
        assert.ok(opened === 0 || reset > 0, `color left open: ${JSON.stringify(line)}`)
        assert.equal(line.replace(/\x1b\[[0-9;]*m/g, '').includes('\x1b'), false, `split color code: ${JSON.stringify(line)}`)
      }
      assert.ok(boxLines.some(l => stripAnsi(l).includes('AAO: 45 E  Low agent accessibility') && stripAnsi(l).includes('…')))
    })
  })

  it('truncateVisible keeps short strings, and ends a cut one with an ellipsis and a reset', () => {
    assert.equal(truncateVisible('abc', 3), 'abc')
    assert.equal(truncateVisible('abcdef', 4), 'abc…')
    assert.equal(truncateVisible('\x1b[2mabcdef\x1b[0m', 4), '\x1b[2mabc…\x1b[0m')
  })

  it('truncateVisible counts an escape sequence that is not a color as text, and gives "" for a width of 0', () => {
    const cut = truncateVisible('\x1b[X' + 'a'.repeat(80), 72)
    assert.equal(stripAnsi(cut).length, 72)
    assert.equal(truncateVisible('\x1b[2m\x1b[X' + 'a'.repeat(80), 10).endsWith('…\x1b[0m'), true)
    assert.equal(truncateVisible('abc', 0), '')
    assert.equal(truncateVisible('abc', -1), '')
  })

  it('a table line with an escape sequence that is not a color keeps its width instead of throwing', () => {
    const report = makeReport({ pii: { found: 1, types: { ['\x1b[X' + 'a'.repeat(90)]: 1 } } } as Partial<ScanReport>)
    const lines = formatTable(report).split('\n').filter(l => l.includes('\x1b[X'))
    assert.ok(lines.length > 0)
    for (const line of lines) assert.equal(stripAnsi(line).length, 76)
  })

  it('FORCE_COLOR "0" and "false" turn colors off, also on a terminal', () => {
    for (const value of ['0', 'false', 'FALSE']) {
      withEnv({ FORCE_COLOR: value }, true, () => assert.equal(red('x'), 'x', value))
      withEnv({ FORCE_COLOR: value }, false, () => assert.equal(red('x'), 'x', value))
    }
    withEnv({ FORCE_COLOR: 'true' }, false, () => assert.equal(red('x'), '\x1b[31mx\x1b[0m'))
  })
})

// ─── Wave 2 C2 — low-confidence triage in table and SARIF ──────

describe('Low-confidence MISSING (C2)', () => {
  const low = () => {
    const r = makeReport()
    r.defense.lowConfidence = ['data-leakage']
    r.defense.checks[1].confidence = 0.4
    return r
  }
  it('table headline shows the low-confidence count', () => {
    const out = formatTable(low()).replace(/\x1b\[[0-9;]*m/g, '')
    assert.ok(/Missing: 2 .*low-confidence.*: 1/.test(out), out)
  })
  it('table marks the partial vector with ? and a review hint', () => {
    const out = formatTable(low()).replace(/\x1b\[[0-9;]*m/g, '')
    assert.ok(out.includes('data-leakage (partial, review'), out)
  })
  it('SARIF downgrades a low-confidence gap to note, keeps others as warning', () => {
    const sarif = JSON.parse(formatSarif(low()))
    const byRule = Object.fromEntries(sarif.runs[0].results.filter((x: any) => !x.ruleId.startsWith('pii')).map((x: any) => [x.ruleId, x.level]))
    assert.equal(byRule['data-leakage'], 'note')
    assert.equal(byRule['unicode-attack'], 'warning')
  })
  it('reports without lowConfidence (older producers) still render', () => {
    assert.doesNotThrow(() => formatTable(makeReport()))
  })
})
