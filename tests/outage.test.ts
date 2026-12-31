import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import https from 'node:https'
import { EventEmitter } from 'node:events'
import { fileURLToPath } from 'node:url'
import { checkOutage, formatOutage, runOutage } from '../src/outage/cli.js'
import { live } from '../src/outage/network.js'
import { runReportCli } from '../src/report/cli.js'
import { buildOwnerReport } from '../src/report/owner.js'
import { replay } from './fixtures/outage.js'

const site = 'example.com'
const history = fileURLToPath(new URL('./fixtures/monitor/history/', import.meta.url))
const success = { status: 'finished', statusCode: 200 }

describe('outage diagnosis from recorded public responses', () => {
  it('reproduces the fictional example without a network connection', async () => {
    const example = readFileSync(new URL('../examples/outage.txt', import.meta.url), 'utf8')
    assert.equal(formatOutage(await checkOutage(site, replay().net)), example.trim().replaceAll('\r\n', '\n'))
  })

  it('uses a missing address as DNS evidence without treating timeouts as absence', async () => {
    const { data, net, gets, posts } = replay()
    data.dns[site].A = []
    const r = await checkOutage(site, net)
    assert.equal(r.diagnosis.cause, 'dns')
    assert.equal(r.health.concentration, 'unknown')
    assert.deepEqual([gets, posts], [[], []])
    data.dnsTimeout = true
    assert.equal((await checkOutage(site, net)).diagnosis.cause, null)
  })

  it('suggests a host issue only with high visibility and stable routing', async () => {
    const { data, net } = replay()
    data['bgp-updates'].updates = []
    const r = await checkOutage(site, net)
    assert.equal(r.diagnosis.cause, 'host')
    assert.equal(r.health.concentration, 'shared')
    assert.equal(r.routes[0].visibility?.percent, 99)
    assert.ok(r.diagnosis.evidence.length >= 2)
    data['routing-status'].query_time = '2026-11-14T08:00:00'
    assert.equal((await checkOutage(site, net)).diagnosis.cause, null)
  })

  it('shows the first observed origin change and withdrawal without inferring an attack', async () => {
    const { data, net } = replay()
    data['bgp-updates'].updates[1].attrs.community = ['64496:6660']
    const r = await checkOutage(site, net)
    assert.equal(r.diagnosis.cause, 'provider')
    const u = r.routes[0].updates!
    assert.deepEqual([u.announcements, u.withdrawals, u.blackholeHints.length], [1, 1, 0])
    assert.equal(u.firstWithdrawal, '2026-11-15T11:29:00.000Z')
    assert.deepEqual(u.changes, [{ at: '2026-11-15T11:30:00.000Z', from: 64497, to: 64496, prefix: '192.0.2.0/24' }])
    assert.match(formatOutage(r), /AS64497.*AS64496/)
  })

  it('treats blackholing as a clue and filters unrelated, old and post-cutoff data', async () => {
    const { data, net } = replay()
    const events = data['bgp-updates'].updates
    events.push({ ...events[0], timestamp: '2026-11-14T11:59:59' },
      { ...events[0], timestamp: '2026-11-15T11:56:00' },
      { ...events[0], attrs: { target_prefix: '192.0.2.11/32' } })
    const r = await checkOutage(site, net)
    assert.equal(r.diagnosis.cause, 'mitigation')
    assert.equal(r.diagnosis.confidence, 'low')
    assert.match(r.diagnosis.limitation, /無法確認.*攻擊種類/)
    assert.equal(r.routes[0].updates!.withdrawals, 1)
    assert.match(formatOutage(r), /65535:666/)
    data['bgp-updates'].updates = [events[1]]
    events[1].attrs.source_id = 'peer2'
    assert.equal((await checkOutage(site, net)).diagnosis.cause, null)
  })

  it('finds a detour through a scrubbing network in day-old data and ignores private 666 tags', async () => {
    const { data, net, posts } = replay()
    const via = (id: string, path: number[]) => ({ type: 'A', timestamp: '2026-11-15T04:10:00',
      attrs: { source_id: id, target_prefix: '192.0.2.0/24', path, community: ['3356:666', '3223:666'] } })
    data['bgp-updates'].query_endtime = '2026-11-15T09:59:58'
    data['bgp-updates'].updates = ['p1', 'p2', 'p3'].map(id => via(id, [64498, 3223, 64497]))
    const r = await checkOutage(site, net, false)
    assert.equal(posts.length, 0)
    assert.deepEqual([r.diagnosis.cause, r.diagnosis.confidence], ['mitigation', 'low'])
    assert.match(formatOutage(r), /3 個觀測點看到流量改走 Voxility（AS3223）/)
    assert.deepEqual(r.routes[0].updates!.blackholeHints, [])
    assert.equal((await checkOutage(site, net)).diagnosis.confidence, 'medium')
    // Always behind that network: normal, not a detour.
    data['bgp-state'].bgp_state[0].path = [64498, 3223, 64497]
    assert.notEqual((await checkOutage(site, net)).diagnosis.cause, 'mitigation')
    // The site answers: never call it an outage.
    data['bgp-state'].bgp_state[0].path = [64498, 64497]
    data.http = 200
    assert.match(formatOutage(await checkOutage(site, net, false)), /目前連得上，沒看到斷線/)
  })

  it('distinguishes a local failure from a working or redirected site', async () => {
    const { data, net } = replay()
    for (const p of data.finished.results) p.result = success
    assert.equal((await checkOutage(site, net)).diagnosis.cause, 'local')
    data.http = 302
    const r = await checkOutage(site, net)
    assert.equal(r.diagnosis.cause, null)
    assert.match(formatOutage(r), /未觀察到連線中斷/)
  })

  it('reports stale updates and UTC cutoffs independently of the check time', async () => {
    const { net, data } = replay()
    data['bgp-updates'].query_endtime = '2026-11-15T03:30:00'
    const r = await checkOutage(site, net)
    assert.equal(r.diagnosis.cause, null)
    assert.equal(r.routes[0].updates?.delayed, true)
    const text = formatOutage(r)
    assert.match(text, /資料延遲/)
    assert.match(text, /03:30:00.000Z/)
    assert.match(text, /08:00:00.000Z/)
  })

  it('handles quota, limits, timeouts and unavailable probes without counting them as site failures', async () => {
    for (const mode of ['quota', 'status', 'timeout', 'offline', 'running']) {
      const { data, net, posts, waits } = replay()
      if (mode === 'quota') data.limits.rateLimit.measurements.create.remaining = 1
      if (mode === 'status') data.postStatus = 429
      if (mode === 'timeout') data.timeout = true
      if (mode === 'running') data.finished = { status: 'in-progress', results: [] }
      if (mode === 'offline') data.finished.results[0].result = { status: 'failed', failureSource: 'internal' }
      if (mode === 'offline') data.finished.results[1].result = { status: 'offline' }
      const r = await checkOutage(site, net)
      assert.equal(r.diagnosis.cause, null)
      assert.equal(r.probes.length, 0)
      assert.equal(posts.length, mode === 'quota' ? 0 : 1)
      assert.ok(waits.every(ms => ms >= 500) && waits.length <= 12)
      assert.match(r.notes.join(' '), /Globalping/)
      if (mode === 'timeout' || mode === 'running') assert.match(r.notes.join(' '), /逾時/)
      if (mode === 'status') assert.match(r.notes.join(' '), /429/)
    }
  })

  it('does not confuse a RIPEstat limit with a route withdrawal', async () => {
    const { net, data, requests } = replay()
    data.ripeError = true
    const r = await checkOutage(site, net)
    assert.equal(r.diagnosis.cause, null)
    assert.equal(r.routes[0].updates, null)
    assert.match(formatOutage(r), /RIPEstat.*429/)
    assert.equal(requests.filter(url => url.hostname === 'stat.ripe.net').length, 1)
  })

  it('checks the last known prefix after withdrawal and marks its age', async () => {
    const { net, data } = replay()
    data['network-info'] = { prefix: null, asns: [] }
    data['routing-status'].last_seen = { prefix: '192.0.2.0/24' }
    data['bgp-updates'].updates.pop()
    const r = await checkOutage(site, net)
    assert.equal(r.diagnosis.cause, 'provider')
    assert.match(formatOutage(r), /上次觀測到的網段/)
    assert.equal(r.routes[0].updates?.withdrawals, 1)
    assert.equal(r.health.concentration, 'unknown')
  })

  it('keeps the local check when the routing service sends invalid records', async () => {
    const { net, data } = replay()
    data['bgp-updates'].updates = [null]
    data.http = 200
    const r = await checkOutage(site, net)
    assert.equal(r.local, 200)
    assert.equal(r.routes[0].updates, null)
    assert.match(formatOutage(r), /格式無法判讀/)
  })

  it('does not infer mitigation when a country responds or a withdrawal is old', async () => {
    const { net, data } = replay()
    data.finished.results[0].result = success
    assert.notEqual((await checkOutage(site, net)).diagnosis.cause, 'mitigation')
    data.finished.results[0].result = { status: 'failed', failureSource: 'target' }
    data['bgp-updates'].updates[0].timestamp = '2026-11-15T01:00:00'
    data['bgp-updates'].updates[1].attrs.source_id = 'peer2'
    assert.equal((await checkOutage(site, net)).diagnosis.cause, null)
  })

  it('retains IPv6 and marks the review incomplete when DNS returns many IPs', async () => {
    const { net, data } = replay()
    data.dns[site].A = [1, 2, 3, 4, 5].map(i => '192.0.2.' + i)
    data.dns[site].AAAA = ['2001:db8::1']
    const r = await checkOutage(site, net)
    assert.equal(r.routes.length, 4)
    assert.equal(r.routes[3].ip, '2001:db8::1')
    assert.equal(r.health.concentration, 'unknown')
  })

  it('keeps IP families separate, reuses prefix data and budgets requests per run', async () => {
    const { net, data, gets, posts, requests, dns } = replay()
    data.dns[site].A.push('192.0.2.11')
    data.dns[site].AAAA.push('2001:db8::10')
    const r = await checkOutage('http://example.com/private?secret=1', net)
    assert.equal(r.routes.length, 3)
    assert.equal(r.routes[2].visibility!.percent, 80)
    assert.equal(r.health.concentration, 'distributed')
    assert.equal(requests.filter(req => req.pathname.includes('bgp-updates')).length, 2)
    assert.deepEqual(gets, ['http://example.com/'])
    assert.deepEqual(posts, [{ type: 'http', target: site,
      locations: [{ country: 'JP', limit: 1 }, { country: 'US', limit: 1 }],
      measurementOptions: { protocol: 'HTTP', ipVersion: 4, request: { method: 'HEAD' } } }])
    assert.doesNotMatch(JSON.stringify(r), /secret|private/)
    assert.ok(dns.every(name => Object.keys(data.dns).includes(name.split('/')[0])))
    data.dns[site].A = []
    await checkOutage(site, net)
    assert.equal(posts[1].measurementOptions.ipVersion, 6)
  })

  it('flags record types for owner review without printing TXT data or identifying an origin', async () => {
    const { net, data } = replay()
    data['as-overview'].holder = 'Example CDN'
    data.dns[site].TXT = ['v=spf1 ip4:198.51.100.9 -all', 'secret=example']
    const r = await checkOutage(site, net)
    assert.equal(r.health.exposure, 'review')
    assert.deepEqual(r.health.records, ['TXT'])
    assert.doesNotMatch(JSON.stringify(r), /198\.51\.100\.9|secret/)
  })

  it('rejects non-public destinations and credentials before calling measurement services', async () => {
    const { net, requests, data, gets } = replay()
    for (const url of ['file:///x', 'https://user@example.com/', 'localhost', 'example.com:1234']) {
      await assert.rejects(checkOutage(url, net))
    }
    data.dns[site].A = ['127.0.0.1']
    await assert.rejects(checkOutage(site, net), /non-public/)
    assert.deepEqual([requests, gets], [[], []])
  })

  it('makes just one local GET even on a redirect', async t => {
    const requests: string[] = []
    const redirect = { statusCode: 302, headers: { location: '/next' }, destroy() {} }
    t.mock.method(https, 'request', (url: URL, options: https.RequestOptions, reply: (res: typeof redirect) => void) => {
      requests.push((options.method ?? 'GET') + ' ' + url.href)
      return Object.assign(new EventEmitter(), { end: () => reply(redirect) })
    })
    const { net } = replay()
    const r = await checkOutage(site, { ...net, local: live.local })
    assert.equal(r.local, 302)
    assert.deepEqual(requests, ['GET https://example.com/'])
  })

  it('round trips CLI JSON into owner HTML and Markdown only for the selected month', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'up-outage-'))
    try {
      const file = join(dir, 'outage.json')
      await runOutage([site, '--json', '--out', file], replay().net)
      const check = JSON.parse(readFileSync(file, 'utf8'))
      const base = ['monthly', '--history', history, '--audience', 'owner']
      for (const format of ['md', 'html']) {
        const out = join(dir, 'review.' + format)
        const args = [...base, '--format', format, '--out', out]
        runReportCli(args)
        assert.doesNotMatch(readFileSync(out, 'utf8'), /連線體質/)
        runReportCli([...args, '--outage', file])
        assert.match(readFileSync(out, 'utf8'), /連線體質[\s\S]+同一個網路/)
        runReportCli([...args, '--outage', file, '--lang', 'en'])
        assert.match(readFileSync(out, 'utf8'), /Connectivity health[\s\S]+share one network/)
      }
      assert.throws(() => buildOwnerReport(history, 'en', '2026-10', check), /month/)
      assert.throws(() => buildOwnerReport(history, 'en', undefined, { ...check, domain: '<script>' }), /Invalid/)
      assert.throws(() => runReportCli(['monthly', '--outage', file]), /audience/)
      assert.equal(buildOwnerReport(dir, 'zh', '2026-11').current, undefined)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
})
