/**
 * ultraprobe — Cost Calculation Tests
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { calculateCost, estimateTokens, PRICING } from '../src/router/cost.js'

// ─── calculateCost ─────────────────────────────────────────

describe('calculateCost', () => {
  it('GPT-4o cost is correct', () => {
    const result = calculateCost('gpt-4o', {
      prompt_tokens: 1000,
      completion_tokens: 500,
      total_tokens: 1500,
    })
    // gpt-4o: input $2.50/1M, output $10.00/1M
    // 1000 input tokens = $0.0025, 500 output tokens = $0.005
    assert.equal(result.inputCost, 0.0025)
    assert.equal(result.outputCost, 0.005)
    assert.equal(result.totalCost, 0.0075)
    assert.equal(result.model, 'gpt-4o')
  })

  it('Claude Sonnet cost is correct', () => {
    const result = calculateCost('claude-sonnet-4-6', {
      prompt_tokens: 10000,
      completion_tokens: 2000,
      total_tokens: 12000,
    })
    // claude-sonnet-4-6: input $3.00/1M, output $15.00/1M
    assert.equal(result.inputCost, 0.03)
    assert.equal(result.outputCost, 0.03)
    assert.equal(result.totalCost, 0.06)
  })

  it('unknown model → returns 0 cost', () => {
    const result = calculateCost('totally-unknown-model-xyz', {
      prompt_tokens: 1000,
      completion_tokens: 500,
      total_tokens: 1500,
    })
    assert.equal(result.totalCost, 0)
    assert.equal(result.inputCost, 0)
    assert.equal(result.outputCost, 0)
  })

  it('fuzzy model matching works (prefix)', () => {
    // "gpt-4o-2024-08-06" should fuzzy match to "gpt-4o"
    const result = calculateCost('gpt-4o-2024-08-06', {
      prompt_tokens: 1000,
      completion_tokens: 500,
      total_tokens: 1500,
    })
    assert.ok(result.totalCost > 0, 'Fuzzy match should find gpt-4o pricing')
  })

  it('provider is returned correctly', () => {
    const result = calculateCost('gpt-4o', {
      prompt_tokens: 100,
      completion_tokens: 50,
      total_tokens: 150,
    }, 'openai')
    assert.equal(result.provider, 'openai')
  })

  it('defaults provider to custom', () => {
    const result = calculateCost('gpt-4o', {
      prompt_tokens: 100,
      completion_tokens: 50,
      total_tokens: 150,
    })
    assert.equal(result.provider, 'custom')
  })

  it('free/local models → 0 cost', () => {
    const result = calculateCost('llama-3', {
      prompt_tokens: 100000,
      completion_tokens: 50000,
      total_tokens: 150000,
    })
    assert.equal(result.totalCost, 0)
  })

  it('zero tokens → zero cost', () => {
    const result = calculateCost('gpt-4o', {
      prompt_tokens: 0,
      completion_tokens: 0,
      total_tokens: 0,
    })
    assert.equal(result.totalCost, 0)
  })
})

// ─── estimateTokens ───────────────────────────────────────

describe('estimateTokens', () => {
  it('English text → reasonable estimate', () => {
    const text = 'Hello world, this is a test sentence with several words.'
    const tokens = estimateTokens(text)
    // ~56 chars / 4 = ~14 tokens — should be in ballpark
    assert.ok(tokens >= 10 && tokens <= 30, `Expected 10-30 tokens, got ${tokens}`)
  })

  it('Chinese text → higher token density', () => {
    const text = '你好世界，這是一個測試句子。'
    const tokens = estimateTokens(text)
    // 13 CJK chars / 1.5 ≈ 9 tokens
    assert.ok(tokens >= 5 && tokens <= 20, `Expected 5-20 tokens, got ${tokens}`)
  })

  it('empty string → 0 tokens', () => {
    assert.equal(estimateTokens(''), 0)
  })

  it('mixed CJK and Latin → combined estimate', () => {
    const text = 'Hello 你好 World 世界'
    const tokens = estimateTokens(text)
    assert.ok(tokens > 0)
  })
})

// ─── PRICING table integrity ──────────────────────────────

describe('PRICING table', () => {
  it('all entries have valid numbers', () => {
    for (const [model, pricing] of Object.entries(PRICING)) {
      assert.equal(typeof pricing.input, 'number', `${model} input should be number`)
      assert.equal(typeof pricing.output, 'number', `${model} output should be number`)
      assert.ok(pricing.input >= 0, `${model} input should be >= 0`)
      assert.ok(pricing.output >= 0, `${model} output should be >= 0`)
    }
  })

  it('has at least 20 models', () => {
    const count = Object.keys(PRICING).length
    assert.ok(count >= 20, `Expected 20+ models, got ${count}`)
  })

  it('covers all major providers', () => {
    const keys = Object.keys(PRICING).join(' ')
    assert.ok(keys.includes('gpt'), 'Should have OpenAI models')
    assert.ok(keys.includes('claude'), 'Should have Anthropic models')
    assert.ok(keys.includes('gemini'), 'Should have Google models')
  })
})
