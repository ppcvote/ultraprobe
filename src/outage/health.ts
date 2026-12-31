import { isIP } from 'node:net'
import { publicIP, publicName, type Network, type RecordType } from './network.js'
import type { ripe, Route } from './routing.js'

export function records(net: Network, notes: string[]) {
  const cache = new Map<string, Promise<string[] | null>>()
  function read(name: string, type: RecordType) {
    const key = name + ':' + type
    if (!cache.has(key)) {
      cache.set(key, net.resolve(name, type).catch(error => {
        if (['ENODATA', 'ENOTFOUND'].includes(error.code)) return []
        notes.push('DNS ' + type + ' · ' + (error.code === 'ETIMEOUT' ? '逾時' : '查詢失敗'))
        return null
      }))
    }
    return cache.get(key)!
  }

  async function addresses(name: string) {
    const [v4, v6] = await Promise.all([read(name, 'A'), read(name, 'AAAA')])
    const all = [...new Set([...(v4 ?? []), ...(v6 ?? [])])]
    if (all.some(ip => !publicIP(ip))) throw new Error('Blocked a non-public DNS answer.')
    return { ips: all, complete: v4 !== null && v6 !== null }
  }

  return { read, addresses }
}

type Group = { asns: number[], complete: boolean }
const unique = (values: number[]) => [...new Set(values)]

export async function checkHealth(name: string, dns: ReturnType<typeof records>, ris: ReturnType<typeof ripe>,
  routes: Route[], complete: boolean, notes: string[]) {
  // NS is used only to compare network dependencies. Never probe the mail or DNS servers.
  async function dependency(type: 'NS' | 'MX') {
    const names = await dns.read(name, type)
    const hosts = [...new Set(names?.map(n => n.toLowerCase().replace(/\.$/, '')))]
    const group: Group = { asns: [], complete: hosts.length > 0 && hosts.length <= 4 }
    const ips = new Set<string>()
    for (const host of hosts.slice(0, 4)) {
      if (!publicName(host)) {
        group.complete = false
        continue
      }
      const result = await dns.addresses(host).catch(() => null)
      if (!result?.complete || !result.ips.length) group.complete = false
      for (const ip of result?.ips ?? []) ips.add(ip)
    }
    if (ips.size > 6) group.complete = false
    for (const ip of [...ips].slice(0, 6)) {
      const { asns } = await ris.network(ip)
      if (!asns.length) group.complete = false
      group.asns.push(...asns)
    }
    if (!group.complete) notes.push(type + ' · 網路資料不足，無法完整比較')
    group.asns = unique(group.asns)
    return group
  }

  const web = { asns: unique(routes.flatMap(r => r.asns)), complete: complete && routes.every(r => r.asns.length > 0) }
  const [nameservers, mail, txt] = await Promise.all([dependency('NS'), dependency('MX'), dns.read(name, 'TXT')])
  const groups = [web, nameservers, mail]
  const concentration = !groups.every(g => g.complete) ? 'unknown'
    : unique(groups.flatMap(g => g.asns)).length === 1 ? 'shared' : 'distributed'

  // This is a configuration review cue. A mail address alone does not establish a web origin.
  const edge = routes.filter(r => r.networks.some(n =>
    [13335, 20940, 54113, 16625].includes(n.asn) || /\b(CDN|CLOUDFLARE|FASTLY|AKAMAI|CLOUDFRONT)\b/i.test(n.holder ?? '')))
  const signals = new Set<string>()
  if (edge.length) {
    for (const r of routes) {
      if (r.asns.length && !edge.includes(r)) signals.add(isIP(r.ip) === 6 ? 'AAAA' : 'A')
    }
    if (mail.asns.some(asn => !edge.some(r => r.asns.includes(asn)))) signals.add('MX')
    for (const line of txt ?? []) {
      for (const part of line.split(/\s+/)) {
        const ip = part.replace(/^[+?~-]?ip[46]:/i, '').split('/')[0]
        if (publicIP(ip) && !edge.some(r => r.ip === ip)) signals.add('TXT')
      }
    }
  }
  const exposure = !edge.length ? 'unverified' : signals.size ? 'review'
    : !txt || !web.complete || !mail.complete ? 'unknown' : 'clear'
  return { web, nameservers, mail, concentration, exposure, records: [...signals] } as const
}

export type Health = Awaited<ReturnType<typeof checkHealth>>

const advice = {
  shared: ['網站、DNS 和信箱集中在同一個網路。請把備援 DNS 或信箱放到另一家網路。',
    'Web, DNS and mail share one network. Put backup DNS or mail on a separate network.'],
  distributed: ['三項服務分布在不同網路。請定期確認其中一家中斷時，備援仍能用。',
    'The services span multiple networks. Test that backups work during a provider outage.'],
  unknown: ['公開資料不足。請向維護人員確認網站、DNS 和信箱的備援安排。',
    'Public data is incomplete. Confirm web, DNS and mail failover with your team.'],
  unverified: ['無法確認網站前面有 CDN。請向主機商確認防護範圍。',
    'CDN coverage is unverified. Ask your host which traffic is protected.'],
  review: ['網站可能有 CDN，其他公開紀錄提到不同位址。請核對是否與原始主機共用，這項線索無法證實原始主機的位置。',
    'A CDN appears present. Check whether other public records share an address with the origin. These clues cannot identify the origin.'],
  clear: ['在查到的紀錄中未見其他位址線索。請定期核對 CDN 與原始主機設定。',
    'No other address clues appeared in the checked records. Review CDN and origin settings regularly.'],
  incomplete: ['網站可能有 CDN，部分紀錄無法核對。請維護人員確認公開紀錄是否提到原始主機。',
    'A CDN appears present but some records are unavailable. Ask your team to review public records for origin exposure.'],
}

export function recommendations(health: Pick<Health, 'concentration' | 'exposure'>, zh = true) {
  const index = zh ? 0 : 1
  return [advice[health.concentration][index], advice[health.exposure === 'unknown' ? 'incomplete' : health.exposure][index]]
}
