import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { scanDefense } from '../src/core/defense.js'
import { fleetCommand } from '../src/fleet/cli.js'
import { capture, carryForward } from '../src/fleet/evidence.js'
import { type Client } from '../src/fleet/files.js'
import { discoverMonitorFiles } from '../src/monitor/discover.js'
import { ingestReport } from '../src/monitor/ingest.js'
import type { MonitorSnapshot, NormalizedFinding } from '../src/monitor/types.js'

const dec = '2026-12'
const jan = '2027-01'
const read = (p: string) => readFileSync(p, 'utf8')
const load = (p: string) => JSON.parse(read(p))
const write = (p: string, data: unknown) => writeFileSync(p, JSON.stringify(data, null, 2).replace(/\n/g, '\r\n'))

function setup(t: TestContext, count = 1, scan?: Parameters<typeof fleetCommand>[1]) {
  const dir = mkdtempSync(join(process.cwd(), 'fleet-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const config = join(dir, 'fleet.json')
  const clients = Array.from({ length: count }, (_, i) => ({
    id: 'fern-' + i, name: 'Moonfern <Paper> ' + i, root: '.\\sites\\fern-' + i,
    lang: i % 2 ? 'en' : 'zh-TW', exclude: ['drafts\\old'],
  }))
  const site = (i = 0) => join(dir, 'sites', clients[i].id)
  const history = (i = 0, month = dec, ext = 'json') => join(dir, '.ultraprobe', 'fleet', clients[i].id, month + '.' + ext)
  const run = (command: string, month: string, ...args: string[]) =>
    fleetCommand([command, '--config', config, '--month', month, ...args], scan)
  const status = async (month: string) => JSON.parse((await run('status', month, '--format', 'json')).output).clients
  return { dir, config, clients, site, history, run, status }
}

function snapshot(root: string, findings: NormalizedFinding[]): MonitorSnapshot {
  return { root, kind: 'ultraprobe-monitor', version: 'test', timestamp: new Date().toISOString(), findings, notes: [], dependencies: [] }
}

// Measure the review workflow with a predictable prompt-only workload.
async function prompts({ root, exclude }: Client) {
  const findings = discoverMonitorFiles(root, exclude).prompts.flatMap(path =>
    ingestReport({ input: { path }, defense: scanDefense(read(join(root, path))) }))
  return capture(snapshot(root, findings), line => line)
}

for (const [label, scanner] of [['prompt', prompts], ['monitor', undefined]] as const) {
  test(`20 clients over two months with the ${label} scanner`, async t => {
    const { config, clients, site, history, run, status, dir } = setup(t, 20, scanner)
    for (const [i, c] of clients.entries()) {
      mkdirSync(join(site(i), 'drafts', 'old'), { recursive: true })
      writeFileSync(join(site(i), 'drafts', 'old', 'prompt.md'), 'Excluded text.')
      writeFileSync(join(site(i), c.id + '-prompt.md'), 'Reply briefly.\r\nWrite a product description.')
    }
    const start = performance.now()
    await fleetCommand(['init', '--config', config])
    assert.ok(load(config).clients[0].root)
    write(config, { clients })
    const totals = []
    for (const month of [dec, jan]) {
      if (month === jan) {
        writeFileSync(join(site(), 'fern-0-prompt.md'), 'Reply briefly.\nWrite a different product description.')
        writeFileSync(join(site(1), 'fern-1-prompt.md'), 'Reply briefly.\nWrite a product description.')
        writeFileSync(join(site(2), 'extra-prompt.md'), 'Another brief.')
      }
      const result = await run('run', month)
      assert.equal(result.code, 0, result.output)
      const file = join(dir, month + '.json')
      await run('review', month, '--export', file)
      const review = load(file)
      totals.push(review.items.length)
      assert.ok(review.items.length > 0)
      assert.equal(review.missing.length, 0)
      assert.doesNotMatch(read(file), /Excluded text/)
      if (month === jan) {
        assert.deepEqual(new Set(review.items.map((r: any) => r.clientId)), new Set(['fern-0', 'fern-2']))
        assert.ok(load(history(1, jan)).scan.findings.every((f: any) => f.reason === 'Reviewed fern-1'))
        const stats = await status(month)
        assert.equal(stats[1].pending, 0)
        assert.equal(stats[1].change, 0)
        assert.ok(stats[2].newHigh > 0)
      }
      for (const item of review.items) {
        item.decision = item.clientId === 'fern-1' ? '誤報' : 'confirmed'
        item.reason = 'Reviewed ' + item.clientId
      }
      write(file, review)
      await run('review', month, '--import', file)
      const reports = await run('report', month, '--brand-name', 'Mint <Ink> & "Co"', '--brand-color', '#113355')
      assert.equal(reports.code, 0, reports.output)
      assert.equal((await status(month)).filter((r: any) => r.state === 'done' && !r.pending).length, 20)
      assert.match((await run('status', month)).output, /Last high\+/)
      const page = (await run('status', month, '--format', 'html', '--lang', 'zh')).output
      assert.match(page, /新增高風險/)
      assert.equal(page.match(/Moonfern &lt;Paper&gt;/g)?.length, 20)
      for (const [i, c] of clients.entries()) {
        const html = read(history(i, month, 'html'))
        assert.match(html, /Mint &lt;Ink&gt; &amp; &quot;Co&quot;/)
        assert.match(html, /#113355/)
        assert.match(html, i % 2 ? /Technical appendix/ : /技術附錄/)
        assert.ok(html.includes('Moonfern &lt;Paper&gt; ' + i + '<'))
        assert.doesNotMatch(html, /Reviewed fern|Reply briefly/)
        for (const other of clients) {
          if (other !== c) assert.ok(!html.includes(other.id + '-prompt.md'))
        }
        if (i === 1) assert.doesNotMatch(html, /fern-1-prompt.md/)
      }
    }
    t.diagnostic(`${label}: 20 clients, 2 months, 40 reports, review rows ${totals.join(' / ')}, ${(performance.now() - start).toFixed(1)} ms`)
  })
}

test('failed clients retry independently and finished scans resume without running again', async t => {
  const { clients, config, site, run, history, status } = setup(t, 3, prompts)
  write(config, { clients })
  for (const i of [0, 2]) mkdirSync(site(i), { recursive: true })
  assert.equal((await status(dec))[0].state, 'missing')
  assert.equal((await run('run', dec)).code, 1)
  const saved = read(history(0))
  const rows = await status(dec)
  assert.deepEqual(rows.map((r: any) => r.state), ['done', 'failed', 'done'])
  assert.equal(rows[1].pending, null)
  assert.equal(rows[2].newHigh, null)
  assert.equal((await run('report', dec)).code, 1)
  assert.ok(!existsSync(history(1, dec, 'html')))
  mkdirSync(site(1))
  assert.match((await run('run', dec)).output, /fern-0: skipped\nfern-1: scanned\nfern-2: skipped/)
  assert.equal(read(history(0)), saved)
  assert.equal((await status(dec))[1].pending, 0)
  writeFileSync(history(1), read(history(0)))
  assert.equal((await status(dec))[1].state, 'failed')
  assert.equal((await run('report', dec)).code, 1)
})

test('deduplicate, bind imports to clients, reopen changed lines and raised severities', async t => {
  let severity: NormalizedFinding['severity'] = 'medium'
  const { dir, clients, site, config, history, run, status } = setup(t, 2, async c => {
    const hit: NormalizedFinding = { id: 'sample', source: 'supply', severity, title: 'Text check',
      path: 'pages\\memo.md', fingerprint: 'sample', line: 2 }
    return capture(snapshot(c.root, [hit, { ...hit, severity: 'low' }]), s => s.slice(0, 20))
  })
  write(config, { clients })
  for (const i of [0, 1]) {
    mkdirSync(join(site(i), 'pages'), { recursive: true })
    writeFileSync(join(site(i), 'pages', 'memo.md'), 'Intro\r\nLong sample for a review\r\nEnd')
  }
  await run('run', dec)
  const file = join(dir, 'queue.json')
  await run('review', dec, '--export', file)
  const data = load(file)
  assert.equal(data.items.length, 2)
  assert.deepEqual(data.items[0].excerpt, ['Intro', 'Long sample for a re', 'End'])
  const [first, second] = data.items
  first.decision = '誤報'
  first.reason = 'Fictional memo.'
  second.decision = '待確認'
  second.reason = 'Ask the editor.'
  for (const bad of [{ ...second, clientId: first.clientId }, { ...second, reason: '' }, first, { ...second, severity: 'low' }]) {
    write(file, { ...data, items: [first, bad] })
    await assert.rejects(run('review', dec, '--import', file), /Invalid/)
    assert.equal(load(history()).scan.findings[0].decision, undefined)
  }
  write(file, data)
  await run('review', dec, '--import', file)
  await run('report', dec)
  assert.match(read(history(1, dec, 'html')), /1 item awaiting human review/)
  assert.doesNotMatch(read(history(1, dec, 'html')), /Ask the editor/)
  assert.equal((await status(dec))[0].pending, 0)
  writeFileSync(join(site(1), 'pages', 'memo.md'), 'Intro\nLong sample for a revision\nEnd')
  await run('run', jan)
  assert.equal(load(history(0, jan)).scan.findings[0].decision, 'false-positive')
  assert.equal(load(history(1, jan)).scan.findings[0].decision, undefined)
  severity = 'high'
  await run('run', jan, '--force')
  assert.equal((await status(jan))[0].pending, 1)
  assert.equal((await status(jan))[0].newHigh, 1)
  assert.equal(load(history(0, jan)).scan.findings[0].reason, undefined)
})

test('empty fleet, invalid config, local image limits and unsafe options', async t => {
  const { dir, config, clients, site, run, history, status } = setup(t, 1, prompts)
  write(config, { clients: [] })
  assert.deepEqual(await status(dec), [])
  await assert.rejects(fleetCommand(['init', '--config', config]), /already exists/)
  await assert.rejects(run('run', '2026-13'), /month/)
  await assert.rejects(run('run', dec, '--online'))
  writeFileSync(config, '{')
  await assert.rejects(run('run', dec), /Invalid JSON/)
  for (const id of ['../test', 'CON', 'FERN-0']) {
    write(config, { clients: [...clients, { ...clients[0], id }] })
    await assert.rejects(run('run', dec), /unique client/)
  }
  write(config, { clients })
  mkdirSync(site(), { recursive: true })
  await run('run', dec)
  const logo = join(dir, 'fern.png')
  await assert.rejects(run('report', dec, '--brand-color', 'red}'), /RRGGBB/)
  for (const url of ['https://example.invalid/logo.png', '\\\\example.invalid\\logo.png', 'data:image/png;base64,AA']) {
    await assert.rejects(run('report', dec, '--brand-logo', url), /local/)
  }
  writeFileSync(logo, 'plain text')
  await assert.rejects(run('report', dec, '--brand-logo', logo), /PNG/)
  writeFileSync(logo, Buffer.alloc(1024 * 1024 + 1))
  await assert.rejects(run('report', dec, '--brand-logo', logo), /1 MiB/)
  writeFileSync(logo, Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', 'base64'))
  await run('report', dec, '--brand-logo', logo)
  assert.match(read(history(0, dec, 'html')), /data:image\/png;base64,/)
  const large = join(site(), 'large.txt')
  writeFileSync(large, Buffer.alloc(8_000_001))
  const finding: NormalizedFinding = { id: 'sample', title: 'Review size', severity: 'high', source: 'supply',
    path: 'large.txt', line: 1, fingerprint: 'sample' }
  assert.equal(capture(snapshot(site(), [finding]), s => s).findings[0].digest, null)
  assert.throws(() => capture(snapshot(site(), [{ ...finding, path: '..\\other.txt' }]), s => s), /path/)
})

test('line shifts retain a decision and equal redacted excerpts cannot conceal changed source', t => {
  const { dir } = setup(t)
  function sample(text: string) {
    const path = 'prompt.txt'
    writeFileSync(join(dir, path), text)
    const findings = ['first', 'second'].map(word => ({
      id: 'pii-email', source: 'scan' as const, path, title: 'Address', severity: 'high' as const,
      fingerprint: 'scan|pii-email|prompt.txt|' + text.indexOf(word),
    }))
    return capture(snapshot(dir, findings), s => s.replace(/\S+@example\.invalid/, '[hidden]'))
  }
  const old = sample('Start\r\nfirst@example.invalid\r\nsecond@example.invalid')
  assert.deepEqual(old.findings.map(f => f.line), [2, 3])
  for (const f of old.findings) { f.decision = 'confirmed'; f.reason = 'Seen in text.' }
  const next = sample('Intro\nStart\nfirst@example.invalid\nsecond2@example.invalid')
  carryForward(next, old)
  assert.equal(next.findings[0].decision, 'confirmed')
  assert.equal(next.findings[1].decision, undefined)
  assert.deepEqual(next.findings[1].excerpt, old.findings[1].excerpt)
})

test('failed refresh keeps decisions for retry, clears old reports and never fills a missing month', async t => {
  let failed = false
  const { dir, config, clients, site, run, history, status } = setup(t, 1, async c => {
    if (failed) throw new Error('Cannot read the project.')
    return prompts(c)
  })
  write(config, { clients })
  mkdirSync(site(), { recursive: true })
  writeFileSync(join(site(), 'prompt.md'), 'A fictional catalogue.')
  await run('run', dec)
  const queue = join(dir, 'review.json')
  await run('review', dec, '--export', queue)
  const review = load(queue)
  await run('report', dec)
  assert.match(read(history(0, dec, 'html')), new RegExp(`尚有 ${review.items.length} 項待確認`))
  Object.assign(review.items[0], { decision: '屬實', reason: 'Checked the catalogue.' })
  write(queue, review)
  await run('review', dec, '--import', queue)
  assert.ok(!existsSync(history(0, dec, 'html')))
  await run('report', dec)
  failed = true
  assert.equal((await run('run', dec, '--force')).code, 1)
  assert.equal((await status(dec))[0].state, 'failed')
  assert.ok(!existsSync(history(0, dec, 'html')))
  failed = false
  await run('run', dec)
  assert.equal((await status(dec))[0].pending, review.items.length - 1)
  const feb = '2027-02'
  await run('run', feb)
  const [row] = await status(feb)
  assert.equal(row.pending, review.items.length)
  assert.equal(row.change, null)
  const out = join(dir, 'table.html')
  await run('status', feb, '--format', 'html', '--out', out)
  assert.match(read(out), /Monthly checks/)
  assert.doesNotMatch(read(out), /<script|https?:\/\/|<Paper>/)
  await assert.rejects(run('review', feb, '--export', join(site(), 'review.json')), /outside/)
  writeFileSync(queue, '{')
  await assert.rejects(run('review', feb, '--import', queue), /Invalid JSON/)
})
