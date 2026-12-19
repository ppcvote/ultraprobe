/**
 * ultraprobe — createGuard({ router }).chat() Tests
 * Provider calls are served by a fake fetch.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import { createGuard } from '../src/core/guard.js'
import { createVault } from '../src/core/pii.js'
import { routeRequest } from '../src/router/router.js'
import type { ChatMessage, RouterConfig } from '../src/types.js'

interface Call { url: string; body: { model: string; messages: ChatMessage[] } }

let calls: Call[]
let respond: (call: Call) => Response

const completion = (content: string) => new Response(JSON.stringify({
  choices: [{ index: 0, message: { role: 'assistant', content }, finish_reason: 'stop' }],
  usage: { prompt_tokens: 1000, completion_tokens: 100, total_tokens: 1100 },
}), { status: 200 })

const router: RouterConfig = { providers: [{ name: 'openai', apiKey: 'test-key' }], retries: 2, retryDelay: 1 }

beforeEach(() => {
  calls = []
  respond = () => completion('Hello!')
  mock.method(globalThis, 'fetch', async (url: string, init: { body: string }) => {
    const call = { url: String(url), body: JSON.parse(init.body) }
    calls.push(call)
    return respond(call)
  })
})

afterEach(() => mock.restoreAll())

const ask = (content: string) => ({ model: 'gpt-4o-mini', messages: [{ role: 'user' as const, content }] })

describe('createGuard({ router }).chat()', () => {
  it('routes the request and returns the provider response', async () => {
    const res = await createGuard({ router }).chat(ask('Hello'))
    assert.equal(res.choices[0].message.content, 'Hello!')
    assert.equal(res._guard.provider, 'openai')
    assert.equal(calls.length, 1)
    assert.match(calls[0].url, /api\.openai\.com/)
  })

  it('redacts PII before the request leaves the process', async () => {
    const res = await createGuard({ router }).chat(ask('Write to john@example.com'))
    assert.equal(calls[0].body.messages[0].content, 'Write to [EMAIL_1]')
    assert.ok(!JSON.stringify(calls[0].body).includes('john@example.com'))
    assert.equal(res._guard.pii?.input.matches.length, 1)
  })

  it('placeholders stay distinct across messages, so a reply restores to the right person', async () => {
    respond = call => completion(`First: ${call.body.messages[0].content}`)
    const g = createGuard({ router })
    const res = await g.chat({
      model: 'gpt-4o-mini',
      messages: [
        { role: 'user', content: 'alice@example.com' },
        { role: 'user', content: 'bob@example.com' },
      ],
    })
    const [first, second] = calls[0].body.messages.map(m => m.content)
    assert.notEqual(first, second)
    const vault = createVault(res._guard.pii!.input.matches)
    assert.equal(g.restore(res.choices[0].message.content, vault), 'First: alice@example.com')
  })

  it('reports PII the model put in its answer, without altering the answer', async () => {
    respond = () => completion('Try carol@example.com')
    const res = await createGuard({ router }).chat(ask('Hello'))
    assert.equal(res.choices[0].message.content, 'Try carol@example.com')
    assert.equal(res._guard.pii?.output.matches[0].value, 'carol@example.com')
  })

  it('attaches the defense scan', async () => {
    const res = await createGuard({ router }).chat(ask('Hello'))
    assert.ok(res._guard.defense && res._guard.defense.checks.length >= 25)
  })

  it("defense action 'block' stops a request below the threshold before it is sent", async () => {
    const g = createGuard({ router, defense: { action: 'block' } })
    await assert.rejects(() => g.chat(ask('Hello')), /blocked by defense scan/i)
    assert.equal(calls.length, 0)
  })

  it('pii: false / defense: false and the per-request skip flags turn the layers off', async () => {
    const off = await createGuard({ router, pii: false, defense: false }).chat(ask('john@example.com'))
    const skipped = await createGuard({ router, defense: { action: 'block' } })
      .chat({ ...ask('john@example.com'), _skipPii: true, _skipDefense: true })
    for (const res of [off, skipped]) {
      assert.equal(res._guard.pii, null)
      assert.equal(res._guard.defense, null)
    }
    assert.deepEqual(calls.map(c => c.body.messages[0].content), ['john@example.com', 'john@example.com'])
  })

  it('usage() adds up tokens and cost; resetUsage() clears them', async () => {
    const g = createGuard({ router })
    await g.chat(ask('Hello'))
    await g.chat(ask('Hello'))
    const u = g.usage()
    assert.equal(u.totalTokens, 2200)
    assert.ok(Math.abs(u.totalCost - 0.00042) < 1e-9, String(u.totalCost))
    assert.equal(u.dailyCost, u.totalCost)
    assert.equal(u.monthlyCost, u.totalCost)
    assert.equal(u.byModel['gpt-4o-mini'].requests, 2)
    assert.equal(u.byProvider.openai.tokens, 2200)
    g.resetUsage()
    assert.equal(g.usage().totalTokens, 0)
    assert.equal(g.usage().dailyCost, 0)
  })

  it('no router, or a router with no providers → a clear error', async () => {
    await assert.rejects(() => createGuard().chat(ask('Hello')), /Router not configured/)
    await assert.rejects(() => createGuard({ router: { providers: [] } }).chat(ask('Hello')), /Router not configured/)
  })

  it('stream: true is rejected up front instead of being paid for and then failing to parse', async () => {
    await assert.rejects(() => createGuard({ router }).chat({ ...ask('Hello'), stream: true }), /stream/i)
    assert.equal(calls.length, 0)
  })
})

describe('Router — permanent errors are not retried', () => {
  for (const status of [400, 401, 403, 404]) {
    it(`HTTP ${status} → one attempt`, async () => {
      respond = () => new Response('nope', { status })
      await assert.rejects(() => createGuard({ router }).chat(ask('Hello')), new RegExp(`HTTP ${status}`))
      assert.equal(calls.length, 1)
    })
  }

  for (const status of [429, 503]) {
    it(`HTTP ${status} → retried`, async () => {
      respond = () => calls.length < 3 ? new Response('busy', { status }) : completion('ok')
      const res = await createGuard({ router }).chat(ask('Hello'))
      assert.equal(res.choices[0].message.content, 'ok')
      assert.equal(calls.length, 3)
    })
  }

  it('HTTP 200 with an unreadable body → one attempt, because the call may already be billed', async () => {
    respond = () => new Response('<html>not json</html>', { status: 200 })
    await assert.rejects(() => createGuard({ router }).chat(ask('Hello')), /All providers failed: openai/)
    assert.equal(calls.length, 1)
  })

  it('a network failure → retried', async () => {
    respond = () => { if (calls.length < 2) throw new TypeError('fetch failed'); return completion('ok') }
    await createGuard({ router }).chat(ask('Hello'))
    assert.equal(calls.length, 2)
  })

  it('a permanent error still falls through to the next provider', async () => {
    respond = call => call.url.includes('openai') ? new Response('bad key', { status: 401 }) : completion('from custom')
    const g = createGuard({
      router: {
        ...router, fallback: true,
        providers: [...router.providers, { name: 'custom', apiKey: 'k', baseUrl: 'https://llm.example' }],
      },
    })
    const res = await g.chat(ask('Hello'))
    assert.equal(res._guard.provider, 'custom')
    assert.equal(calls.length, 2)
  })

  it('HTTP 200 with an unreadable body and fallback: true → the next provider is not called either', async () => {
    respond = () => new Response('<html>not json</html>', { status: 200 })
    const fallbackRouter: RouterConfig = {
      ...router, fallback: true,
      providers: [...router.providers, { name: 'custom', apiKey: 'k', baseUrl: 'https://llm.example' }],
    }
    await assert.rejects(() => createGuard({ router: fallbackRouter }).chat(ask('Hello')), /All providers failed: openai: unreadable/)
    await assert.rejects(() => routeRequest(ask('Hello'), fallbackRouter), /unreadable/)
    assert.equal(calls.length, 2)
    assert.ok(calls.every(c => c.url.includes('openai')))
  })

  it('routeRequest() rejects stream: true before sending anything', async () => {
    await assert.rejects(() => routeRequest({ ...ask('Hello'), stream: true }, router), /stream/i)
    assert.equal(calls.length, 0)
  })
})

describe('usage() snapshots (2026-12-18)', () => {
  it('a snapshot does not change after later calls, and changing it does not change the counters', async () => {
    const g = createGuard({ router })
    await g.chat(ask('Hello'))
    const before = g.usage()
    await g.chat(ask('Hello'))
    assert.equal(before.totalTokens, 1100)
    assert.equal(before.byModel['gpt-4o-mini'].tokens, 1100)
    assert.equal(before.byProvider.openai.requests, 1)
    before.byModel['gpt-4o-mini'].tokens = 0
    assert.equal(g.usage().byModel['gpt-4o-mini'].tokens, 2200)
  })

  it('a model named like an Object.prototype key gets its own entry', async () => {
    const g = createGuard({ router, pii: false, defense: false })
    await g.chat({ ...ask('Hello'), model: 'constructor' })
    const u = g.usage()
    assert.equal(Object.hasOwn(u.byModel, 'constructor'), true)
    assert.equal(u.byModel.constructor.tokens, 1100)
    assert.equal((Object as unknown as { tokens?: number }).tokens, undefined)
  })
})
