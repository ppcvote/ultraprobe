import { writeFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { globalping, live, target, type Network } from './network.js'
import { ripe } from './routing.js'
import { diagnose, type DNSStatus } from './diagnosis.js'
import { checkHealth, recommendations, records } from './health.js'

export async function checkOutage(input: string, net: Network = live, remote = true) {
  const url = target(input)
  const now = net.now()
  const notes: string[] = []
  const dns = records(net, notes)
  const ris = ripe(net, now, notes)
  const { ips, complete } = await dns.addresses(url.hostname)
  const status: DNSStatus = ips.length ? 'resolved' : complete ? 'missing' : 'unknown'
  const version = ips.length && ips.every(ip => ip.includes(':')) ? 6 : 4
  if (!ips.length) notes.push('DNS 未取得公開位址，略過本機 GET 和 Globalping。')
  if (!remote) notes.push('沒有用外地測點，只看你的電腦和公開路由。')
  const selected = ips.slice(0, 4)
  if (selected.length < ips.length) {
    const v6 = ips.find(ip => ip.includes(':'))
    if (v6 && !selected.includes(v6)) selected[3] = v6
    notes.push('只查四個 IP 的路由，優先涵蓋兩種位址。')
  }
  const full = complete && selected.length === ips.length && selected.length > 0
  const [local, probes, routes] = await Promise.all([
    ips.length ? net.local(url).catch(() => null) : null,
    ips.length && remote ? globalping(net, url, version, notes) : [],
    Promise.all(selected.map(ip => ris.route(ip))),
  ])
  const health = await checkHealth(url.hostname, dns, ris, routes, full, notes)
  const diagnosis = diagnose(status, local, probes, routes, now, full)
  return {
    kind: 'ultraprobe-outage', checkedAt: new Date(now).toISOString(), domain: url.hostname, url: url.href,
    dns: { status, ips, complete }, local, probes, probeIpVersion: version, routes, diagnosis,
    health: { ...health, recommendations: recommendations(health) }, notes: [...new Set(notes)],
  }
}

export type Outage = Awaited<ReturnType<typeof checkOutage>>

export function formatOutage(r: Outage) {
  const { diagnosis: d } = r
  const confidence = { high: '高', medium: '中', low: '低' }
  const lines = [
    r.url + ' · ' + r.checkedAt,
    d.label + ' · 把握程度' + confidence[d.confidence],
    ...d.evidence, d.limitation, '',
    '現在的狀況', 'DNS · ' + (r.dns.ips.join(', ') || (r.dns.status === 'missing' ? '查無位址' : '無法確認')),
    '本機 GET · ' + (r.local ? 'HTTP ' + r.local : r.dns.ips.length ? '沒有回應' : '略過'),
    'Globalping HEAD IPv' + r.probeIpVersion + ' · ' + (r.probes.map(p =>
      p.country + ' ' + (p.http ? 'HTTP ' + p.http : '未連上')).join('，') || '略過'),
    '', 'RIPEstat 路由 · 時間為 UTC，資料可能延遲',
  ]
  for (const route of r.routes) {
    const { ip, prefix, networks, visibility: v, updates: u } = route
    lines.push([ip, prefix ?? '網段未知', networks.map(n => 'AS' + n.asn + ' ' + (n.holder ?? '名稱未知')).join(', ') || '網路未知'].join(' · '))
    lines.push(v ? `全球觀測點看得到 ${v.seen}/${v.total} (${v.percent}%) · 截至 ${v.at ?? '未知'}` : '全球可見率與快照時間未知')
    if (!u) {
      lines.push('近 24 小時路由更新與截止時間未知')
      continue
    }
    lines.push(`近 24 小時 · ${u.start ?? '未知'} 至 ${u.until ?? '未知'} · 宣告 ${u.announcements} 筆，撤回 ${u.withdrawals} 筆`)
    if (u.firstWithdrawal) lines.push('期間首次觀測到撤回 · ' + u.firstWithdrawal)
    for (const c of u.changes) lines.push(`${c.at} · ${c.prefix} 宣告來源從 AS${c.from} 改為 AS${c.to}`)
    if (!u.changes.length) lines.push('期間未觀察到宣告來源改變')
    for (const s of u.scrubbing) lines.push(`${s.at} 起 · ${s.peers} 個觀測點改走防護清洗網路 ${s.name}（AS${s.asn}）`)
    lines.push('黑洞標記僅供參考 · ' + (u.blackholeHints.map(t => t.community + ' ' + t.at).join(', ') || '期間未觀察到'))
  }
  if (!r.routes.length) lines.push('沒有可查的 IP')
  const { web, nameservers, mail, records, recommendations } = r.health
  const asns = (g: typeof web) => g.asns.map(n => 'AS' + n).join(', ') || '未知'
  lines.push('', '連線體質', `網站 ${asns(web)} · DNS ${asns(nameservers)} · 信箱 ${asns(mail)}`,
    recommendations[0], recommendations[1] + (records.length ? '請核對 ' + records.join('、') + '。' : ''))
  if (r.notes.length) lines.push('', '資料限制', ...r.notes)
  return lines.join('\n')
}

export async function runOutage(argv: string[], net: Network = live) {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, options: {
    json: { type: 'boolean' }, private: { type: 'boolean' }, out: { type: 'string' }, help: { type: 'boolean' },
  } })
  const usage = 'ultraprobe outage <domain-or-url> [--json] [--private] [--out file]'
  if (values.help) {
    process.stdout.write(usage + '\nChecks the public site root. Shares the hostname with Globalping.\n--private skips Globalping and uses only this computer and public routing data.\n')
    return
  }
  if (positionals.length !== 1) throw new Error(usage)
  const result = await checkOutage(positionals[0], net, !values.private)
  const output = (values.json ? JSON.stringify(result, null, 2) : formatOutage(result)) + '\n'
  if (values.out) writeFileSync(values.out, output, 'utf8')
  else process.stdout.write(output)
}
