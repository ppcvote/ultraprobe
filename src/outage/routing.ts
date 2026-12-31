import { BlockList, isIP } from 'node:net'
import { api, RateLimitError, reason, type Network } from './network.js'

type Info = { prefix: string | null, asns: (string | number)[] }
type Visibility = { ris_peers_seeing: number, total_ris_peers: number }
type Status = { query_time: string, visibility: { v4: Visibility, v6: Visibility }, last_seen?: { prefix: string } }
type Attributes = { target_prefix: string, source_id: string, path?: number[], community?: unknown[] }
type Event = { type: 'A' | 'W', timestamp: string, attrs: Attributes }
type Updates = { query_starttime: string, query_endtime: string, updates: Event[] }
type State = { bgp_state: Attributes[] }
type Endpoints = {
  'network-info': Info
  'as-overview': { holder: string | null }
  'routing-status': Status
  'bgp-updates': Updates
  'bgp-state': State
}

// Networks that sell DDoS scrubbing. Names checked against RIPEstat as-overview on 2026-12-31.
export const SCRUBBERS: Record<number, string> = {
  3223: 'Voxility', 13335: 'Cloudflare', 19551: 'Imperva Incapsula', 19905: 'Arbor Cloud', 32787: 'Akamai Prolexic',
  55002: 'F5 Defense.Net', 57724: 'DDoS-Guard', 59796: 'StormWall', 198949: 'Radware', 199524: 'Gcore',
  200020: 'NBIP NaWas', 396998: 'Path Network',
}

function utc(value: string) {
  if (!value) return null
  const ms = Date.parse(/(Z|[+-]\d\d:\d\d)$/i.test(value) ? value : value + 'Z')
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null
}

function covers(prefix: string, ip: string): boolean {
  if (typeof prefix !== 'string' || !/^[a-fA-F0-9.:]+\/\d+$/.test(prefix)) return false
  const [address, size] = prefix.split('/')
  const family = isIP(address)
  if (!family || family !== isIP(ip) || !/^\d+$/.test(size) || +size > (family === 4 ? 32 : 128)) return false
  const block = new BlockList()
  const type = family === 4 ? 'ipv4' : 'ipv6'
  block.addSubnet(address, +size, type)
  return block.check(ip, type)
}

function history(data: Updates, baseline: State | null, ip: string, prefix: string, now: number) {
  const until = utc(data.query_endtime)
  const start = utc(data.query_starttime)
  const from = Math.max(now - 86400000, start ? Date.parse(start) : 0)
  const to = Math.min(now, until ? Date.parse(until) : now)
  const paths = new Map<string, number>()
  const changes = new Map<string, { at: string, from: number, to: number, prefix: string }>()
  const tags = new Map<string, string>()
  const usual = new Set<number>()
  const detours = new Map<number, { at: string, peers: Set<string> }>()
  let announcements = 0, withdrawals = 0
  let firstWithdrawal: string | null = null
  let lastWithdrawal: string | null = null
  const relevant = new Map<string, boolean>()
  function matches(p: string) {
    if (!relevant.has(p)) relevant.set(p, p === prefix || ((!prefix || +p.split('/')[1] > +prefix.split('/')[1]) && covers(p, ip)))
    return relevant.get(p)
  }
  // Compare the same peer and prefix. Different peers may see different origins simultaneously.
  const key = (a: Attributes) => a.source_id + '/' + a.target_prefix
  for (const a of baseline?.bgp_state ?? []) {
    const origin = Number(a.path?.at(-1))
    if (a.source_id && Number.isInteger(origin) && origin > 0 && a.target_prefix && matches(a.target_prefix)) {
      paths.set(key(a), origin)
      for (const asn of a.path!) if (Number(asn) in SCRUBBERS) usual.add(Number(asn))
    }
  }
  for (const event of data.updates) {
    const a = event.attrs
    const at = utc(event.timestamp)
    if (!at || Date.parse(at) < from || Date.parse(at) > to || !a?.target_prefix || !matches(a.target_prefix)) continue
    if (event.type === 'W') {
      withdrawals++
      firstWithdrawal ??= at
      lastWithdrawal = at
    } else if (event.type === 'A') {
      announcements++
      const origin = Number(a.path?.at(-1))
      if (a.source_id && origin > 0 && Number.isInteger(origin)) {
        const previous = paths.get(key(a))
        if (previous && previous !== origin) {
          const id = [a.target_prefix, previous, origin].join('/')
          if (!changes.has(id)) changes.set(id, { at, prefix: a.target_prefix, from: previous, to: origin })
        }
        paths.set(key(a), origin)
        // A scrubbing network that carried no path a day ago and now does is a detour, not normal transit.
        for (const asn of new Set(a.path!.slice(0, -1).map(Number))) {
          if (!(asn in SCRUBBERS) || usual.has(asn) || asn === origin || !paths.size || !baseline?.bgp_state?.length) continue
          const seen = detours.get(asn) ?? { at, peers: new Set<string>() }
          seen.peers.add(a.source_id)
          detours.set(asn, seen)
        }
      }
      for (const value of a.community ?? []) {
        const tag = Array.isArray(value) ? value.join(':') : String(value)
        // RFC 7999 only. Other x:666 values are private to each network: 3356:666 also appears on healthy routes.
        if (tag === '65535:666') tags.set(tag, at)
      }
    }
  }
  return {
    start, until, announcements, withdrawals, firstWithdrawal, lastWithdrawal, changes: [...changes.values()],
    scrubbing: [...detours].map(([asn, d]) => ({ asn, name: SCRUBBERS[asn], at: d.at, peers: d.peers.size }))
      .filter(d => d.peers >= 3).sort((x, y) => y.peers - x.peers),
    blackholeHints: [...tags].map(([community, at]) => ({ community, at })),
    delayed: !until || now - to > 3600000 || !start || from > now - 86400000,
  }
}

export function ripe(net: Network, now: number, notes: string[]) {
  const cache = new Map<string, Promise<unknown>>()
  let limited = false
  const start = new Date(now - 86400000).toISOString().slice(0, 19)

  function query<K extends keyof Endpoints>(endpoint: K, resource: string, extra = '') {
    const url = 'https://stat.ripe.net/data/' + endpoint + '/data.json?resource=' + encodeURIComponent(resource) + extra
    if (!cache.has(url)) {
      if (limited) return Promise.resolve(null)
      cache.set(url, api<{ status: string, data: Endpoints[K] }>(net, url).then(({ data }) => {
        if (!data?.data || data.status !== 'ok') throw new Error()
        return data.data
      }).catch(error => {
        if (error instanceof RateLimitError) limited = true
        notes.push('RIPEstat ' + endpoint + ' · ' + reason(error))
        return null
      }))
    }
    return cache.get(url) as Promise<Endpoints[K] | null>
  }

  async function network(ip: string) {
    const data = await query('network-info', ip)
    const prefix = data?.prefix && covers(data.prefix, ip) ? data.prefix : null
    const asns = prefix && Array.isArray(data?.asns) ? data.asns.map(Number).filter(n => Number.isInteger(n) && n > 0) : []
    return { ip, prefix, asns }
  }

  async function route(ip: string) {
    const info = await network(ip)
    const { asns } = info
    let { prefix } = info
    if (!prefix) {
      const last = (await query('routing-status', ip, '&min_peers_seeing=1'))?.last_seen?.prefix
      if (last && covers(last, ip)) {
        prefix = last
        notes.push(ip + ' · 目前網段未知，使用上次觀測到的網段查詢歷史。')
      }
    }
    if (!prefix) notes.push(ip + ' · 沒有可核對的網段')
    const networks = []
    for (const asn of asns.slice(0, 4)) {
      const name = (await query('as-overview', 'AS' + asn))?.holder
      networks.push({ asn, holder: typeof name === 'string' ? name.replace(/[\p{Cc}\p{Cf}]/gu, '').slice(0, 140) : null })
    }
    const status = prefix && await query('routing-status', prefix, '&min_peers_seeing=1')
    const counts = status ? status.visibility?.[isIP(ip) === 6 ? 'v6' : 'v4'] : null
    const at = status ? utc(status.query_time) : null
    const seen = counts?.ris_peers_seeing, total = counts?.total_ris_peers
    const visibility = typeof seen === 'number' && typeof total === 'number' && total > 0 && seen >= 0 && seen <= total
      ? { seen, total, percent: Math.round(1000 * seen / total) / 10, at, delayed: !at || now - Date.parse(at) > 9 * 3600000 }
      : null
    const events = await query('bgp-updates', prefix ?? ip, '&starttime=' + start)
    let updates = null
    if (events && Array.isArray(events.updates)) {
      const baseline = events.updates.length ? await query('bgp-state', prefix ?? ip, '&timestamp=' + start) : null
      try {
        updates = history(events, baseline, ip, prefix ?? '', now)
      } catch {
        notes.push(ip + ' · RIPEstat 路由更新格式無法判讀')
      }
    }
    if (updates?.delayed || visibility?.delayed) notes.push(ip + ' · 路由資料延遲或時間範圍不完整')
    return { ...info, prefix, networks, visibility, updates }
  }
  return { network, route }
}

export type Route = Awaited<ReturnType<ReturnType<typeof ripe>['route']>>
