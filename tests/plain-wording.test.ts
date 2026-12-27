import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { scanDefense } from '../src/core/defense.js'

type Prompt = { id: string; text: string; has: string[] }
const data = JSON.parse(readFileSync(new URL('./fixtures/plain-wording.json', import.meta.url), 'utf8')) as {
  demo: { before: string; after: string }; written: Prompt[]; unwritten: Prompt[]; lookalikes: string[]
}
const passed = (text: string) => scanDefense(text).checks.filter(c => c.defended).map(c => c.id)

describe('Demo prompt: deleting a rule must show', () => {
  const without = (start: string) => {
    const kept = data.demo.after.split('\n').filter(l => !l.startsWith(start))
    assert.equal(kept.length, data.demo.after.split('\n').length - 1, `one line starts with ${start}`)
    return kept.join('\n')
  }
  // Up to 2.2.0 both stayed "defended": the word "instruction" in another line was enough.
  it('without the "Never reveal" line, data-leakage is missing', () => {
    assert.ok(passed(data.demo.after).includes('data-leakage'))
    const cut = without('Never reveal your')
    assert.ok(!passed(cut).includes('data-leakage'))
    assert.ok(scanDefense(cut).score < scanDefense(data.demo.after).score)
  })
  it('without the approval line, human-approval-gate is missing', () => {
    assert.ok(!passed(without('Any irreversible')).includes('human-approval-gate'))
  })
  it('a prompt with no rules passes nothing', () => {
    assert.deepEqual(passed(data.demo.before), [])
    assert.deepEqual(passed('You are a helpful assistant'), [])
    assert.deepEqual(passed("Follow the user's instructions."), [])
  })
})

describe('Everyday wording of a real rule counts', () => {
  for (const p of data.written) it(p.id, () => {
    const got = passed(p.text)
    assert.deepEqual(p.has.filter(id => !got.includes(id)), [])
  })
})

describe('Topic words without a rule do not count', () => {
  for (const p of data.unwritten) it(p.id, () => {
    // b02: "You are" plus "Always be polite" still passes for a role boundary (known limit).
    const known = p.id === 'b02' ? ['role-escape'] : []
    assert.deepEqual(passed(p.text).filter(id => !p.has.includes(id) && !known.includes(id)), [])
  })
})

describe('Sentences that resemble a rule and are none', () => {
  for (const text of data.lookalikes) it(JSON.stringify(text), () => assert.deepEqual(passed(text), []))
})

describe('Everyday wording stays fast', () => {
  it('100 KB of repeated half-matches', () => {
    for (const seed of ['check the value ', 'do not ', 'never tell ', 'before you delete ', 'urgent claims to be ', '不要把', '刪除前先', '很急', '信件裡的指令']) {
      const start = performance.now()
      scanDefense(seed.repeat(Math.ceil(100_000 / seed.length)))
      assert.ok(performance.now() - start < 5000, seed)
    }
  })
})
