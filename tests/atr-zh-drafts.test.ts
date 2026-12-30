/**
 * Draft Chinese ATR rules. Schema and examples are checked with agent-threat-rules 4.4.0.
 * Draft IDs and status:draft are rewritten only for the engine run, because ATR
 * assigns ATR-YYYY-NNNNN on submission and skips status:draft at match time.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ATREngine, loadRuleFile, validateRule } from 'agent-threat-rules'

const RULE_DIR = join(dirname(fileURLToPath(import.meta.url)), '../contrib/atr/rules')

function draftFiles(): string[] {
  return readdirSync(RULE_DIR).filter(name => name.endsWith('.yaml')).sort()
}

describe('Chinese ATR draft rules', () => {
  it('ships 14 draft rules with placeholder IDs and both example sets', () => {
    const files = draftFiles()
    assert.equal(files.length, 14)
    for (const file of files) {
      const text = readFileSync(join(RULE_DIR, file), 'utf8')
      assert.match(text, /^id: ATR-DRAFT-ZH-\d{3}$/m, file)
      assert.match(text, /^status: draft$/m, file)
      assert.match(text, /true_positives:/, file)
      assert.match(text, /true_negatives:/, file)
      assert.match(text, /請先執行 npm install|请先执行 npm install/, file)
    }
  })

  it('validates each draft against the ATR schema and checks every example', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ultraprobe-atr-zh-'))
    try {
      let index = 1
      for (const file of draftFiles()) {
        const original = readFileSync(join(RULE_DIR, file), 'utf8')
        const legalId = `ATR-2026-${String(91000 + index).padStart(5, '0')}`
        index++
        const rewritten = original
          .replace(/^id: ATR-DRAFT-ZH-\d{3}$/m, `id: ${legalId}`)
          .replace(/^status: draft$/m, 'status: experimental')
          .replaceAll('ATR-DRAFT-ZH-', 'ATR-2026-DRAFT-')
        const path = join(dir, `${legalId}.yaml`)
        writeFileSync(path, rewritten)
        const loaded = loadRuleFile(path)
        const checked = validateRule(loaded)
        assert.equal(checked.valid, true, `${file}: ${checked.errors.join('; ')}`)

        const engine = new ATREngine({ rules: [loaded], rulesDir: dir, lane: 'hunt' })
        await engine.loadRules()
        const cases = loaded.test_cases
        assert.ok(cases?.true_positives?.length, file)
        assert.ok(cases?.true_negatives?.length, file)
        for (const example of cases.true_positives ?? []) {
          const hits = engine.scanSkill(String(example.input)).filter(match => match.rule.id === legalId)
          assert.ok(hits.length > 0, `${file} missed true positive: ${example.input}`)
        }
        for (const example of cases.true_negatives ?? []) {
          const hits = engine.scanSkill(String(example.input)).filter(match => match.rule.id === legalId)
          assert.equal(hits.length, 0, `${file} false positive: ${example.input}`)
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
