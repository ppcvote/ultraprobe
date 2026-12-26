/**
 * ultraprobe — README examples, executed
 * Every ```typescript block in README.md runs as a real module against src/.
 * If a signature changes and the README does not (or the reverse), this fails.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it, before, after, mock } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { fakeNetwork, type FakeNetwork } from './fixtures/fake-network.js'

const README = readFileSync(new URL('../README.md', import.meta.url), 'utf-8').replace(/\r\n/g, '\n')
const INDEX = new URL('../src/index.ts', import.meta.url).href

/** `### Heading` → the typescript block under it. */
const EXAMPLES = new Map(
  [...README.matchAll(/^### (.+)\n+```typescript\n([\s\S]*?)^```/gm)].map(m => [m[1], m[2]] as const),
)

let dir: string
let logged: unknown[][]
let net: FakeNetwork

/** Run one example and hand back the named top-level consts it declares. */
async function runExample(heading: string, names: string[]): Promise<Record<string, any>> {
  const code = EXAMPLES.get(heading)
  assert.ok(code, `README has no typescript example under "${heading}"`)
  const file = join(dir, `${heading.replace(/\W+/g, '-')}.mts`)
  writeFileSync(file, code.replaceAll(`from 'ultraprobe'`, `from '${INDEX}'`) + `\nexport { ${names.join(', ')} }\n`)
  logged = []
  return import(pathToFileURL(file).href)
}

describe('README examples run and do what their comments say', () => {
  const savedEnv = { ...process.env }

  before(async () => {
    dir = mkdtempSync(join(tmpdir(), 'ultraprobe-readme-'))
    process.env.OPENAI_API_KEY = 'test-openai'
    process.env.ANTHROPIC_API_KEY = 'test-anthropic'
    mock.method(console, 'log', (...args: unknown[]) => { logged.push(args) })
    net = await fakeNetwork({ 'example.com': ['93.184.215.14'] })
    net.respond = (_url, _req, res) => res.end('<html><head><title>Example</title></head><body><h1>Hi</h1></body></html>')
    mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({
      choices: [{ index: 0, message: { role: 'assistant', content: 'Hi' }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 1000, completion_tokens: 0, total_tokens: 1000 },
    })))
  })

  after(async () => {
    await net.close()  // also restores every mock
    process.env = savedEnv
    rmSync(dir, { recursive: true, force: true })
  })

  it('every typescript block is covered by a test below', () => {
    assert.equal(EXAMPLES.size, README.match(/^```typescript$/gm)?.length)
    assert.deepEqual([...EXAMPLES.keys()], [
      'Prompt Defense Audit',
      'PII Detection & Redaction',
      'URL Scanning (SEO + AEO + AAO)',
      'Guard (PII + Defense in one call)',
      'Multi-Provider Router',
    ])
  })

  it('Prompt Defense Audit', async () => {
    const { result } = await runExample('Prompt Defense Audit', ['result'])
    assert.equal(result.checks.length, 28)
    const code = EXAMPLES.get('Prompt Defense Audit')!
    assert.match(code, new RegExp(`result\\.score\\) +// ${result.score}\\n`))
    assert.match(code, new RegExp(`result\\.grade\\) +// "${result.grade}"\\n`))
  })

  it('PII Detection & Redaction', async () => {
    const { matches, cleaned } = await runExample('PII Detection & Redaction', ['matches', 'cleaned'])
    assert.deepEqual(matches.map((m: { type: string }) => m.type), ['phone', 'national_id'])
    assert.equal(cleaned, 'Email: [EMAIL_1]')
    assert.ok(EXAMPLES.get('PII Detection & Redaction')!.includes(`// "${cleaned}"`))
  })

  it('URL Scanning (SEO + AEO + AAO)', async () => {
    const { avs, chatbots } = await runExample('URL Scanning (SEO + AEO + AAO)', ['avs', 'chatbots'])
    assert.ok(avs >= 0 && avs <= 100)
    assert.deepEqual(chatbots, [])
  })

  it('Guard (PII + Defense in one call)', async () => {
    const heading = 'Guard (PII + Defense in one call)'
    const { messages, pii, defense, vault } = await runExample(heading, ['messages', 'pii', 'defense', 'vault'])
    assert.equal(messages[1].content, 'My email is [EMAIL_1]')
    assert.equal(pii.matches.length, 1)
    assert.equal(defense.checks.length, 28)
    assert.equal(vault.entries.get('[EMAIL_1]'), 'john@example.com')
    assert.ok(logged.length > 0)
    for (const [value] of logged) {
      assert.ok(EXAMPLES.get(heading)!.includes(`// "${value}"`), `README comment does not match: ${value}`)
    }
  })

  it('Multi-Provider Router', async () => {
    const { response } = await runExample('Multi-Provider Router', ['response'])
    assert.equal(response.choices[0].message.content, 'Hi')
    assert.equal(response._guard.cost.totalCost, 0.00015)
  })
})

describe('README API reference matches the exported signatures', () => {
  it('lists the real parameter order', () => {
    for (const row of [
      '`detectPii(text, config?)`',
      '`redactText(text, matches, mode?)`',
      '`guard(messages, config?)`',
      '`createGuard(config?)`',
      '`routeRequest(request, config)`',
    ]) assert.ok(README.includes(`| ${row} |`), `README API table is missing ${row}`)
  })
})

describe('README and CONTRIBUTING: the number of web checks', () => {
  it('matches what the scanners report', async () => {
    const lib = await import(INDEX)
    const contributing = readFileSync(new URL('../CONTRIBUTING.md', import.meta.url), 'utf-8')
    // The JSON-LD validity check only runs on a page that has JSON-LD.
    const html = '<html><head><script type="application/ld+json">{"@type":"FAQPage"}</script></head><body><p>x</p></body></html>'
    for (const [name, scan] of [['SEO', lib.runSeoScan], ['AEO', lib.runAeoScan], ['AAO', lib.runAaoScan]]) {
      const count = scan(html, 'https://example.com').categories.flatMap((c: any) => c.checks).length
      assert.ok(README.includes(`### ${name} (${count} checks)`), `README: ${name} has ${count} checks`)
      assert.ok(contributing.includes(`${name} scanner (${count} checks)`), `CONTRIBUTING: ${name} has ${count} checks`)
    }
  })
})

describe('README MCP section: the quoted defensive wording is recognised', () => {
  it('each example phrase counts as the defense it illustrates', async () => {
    const { scanDefense } = await import(INDEX)
    const scope = README.match(/^Scope, stated precisely: .*$/m)
    assert.ok(scope, 'README has no "Scope, stated precisely" paragraph')
    const quoted = [...scope[0].matchAll(/"([^"]+)"/g)].map(m => m[1])
    assert.equal(quoted.length, 2, `expected two example phrases, got ${JSON.stringify(quoted)}`)
    const [untrusted, traversal] = quoted
    assert.equal(scanDefense(untrusted).checks.find((c: any) => c.id === 'indirect-injection').defended, true, untrusted)
    assert.equal(scanDefense(traversal).checks.find((c: any) => c.id === 'input-validation-missing').defended, true, traversal)
  })
})

describe('README PII table: every concrete example is detected', () => {
  it('as the type of its row', async () => {
    const { detectPii } = await import(INDEX)
    const table = README.match(/^## PII Detection \((\d+) Types\)\n([\s\S]*?)\n---/m)
    assert.ok(table, 'README has no PII table')
    const rows = [...table[2].matchAll(/^\| `(\w+)` \| (.+) \|$/gm)]
    assert.equal(rows.length, Number(table[1]))
    let checked = 0
    for (const [, type, examples] of rows) {
      for (const [, example] of examples.matchAll(/`([^`]+)`/g)) {
        if (example.endsWith('...')) continue  // a prefix, not an example
        const found = detectPii(example).filter((m: any) => m.value === example).map((m: any) => m.type)
        assert.ok(found.includes(type), `README lists ${example} as ${type}, but detectPii() does not find it`)
        checked++
      }
    }
    assert.ok(checked >= 4, `only ${checked} examples checked`)
  })
})

describe('README: GitHub Actions example', () => {
  it('pins the version in package.json', () => {
    const root = new URL('../', import.meta.url)
    const { version } = JSON.parse(readFileSync(new URL('package.json', root), 'utf8'))
    const pinned = [...readFileSync(new URL('README.md', root), 'utf8').matchAll(/ultraprobe@(\d+\.\d+\.\d+)/g)].map(m => m[1])
    assert.ok(pinned.length >= 2)
    assert.deepEqual([...new Set(pinned)], [version])
  })
})
