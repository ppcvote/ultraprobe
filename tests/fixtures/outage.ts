import { readFileSync } from 'node:fs'
import type { Network } from '../../src/outage/network.js'

export function replay() {
  const data = JSON.parse(readFileSync(new URL('./outage.json', import.meta.url), 'utf8'))
  const requests: URL[] = [], gets: string[] = [], posts: any[] = [], dns: string[] = [], waits: number[] = []
  const net: Network = {
    now: () => Date.parse(data.now),
    async resolve(name, type) {
      dns.push(name + '/' + type)
      if (data.dnsTimeout) throw Object.assign(new Error(), { code: 'ETIMEOUT' })
      return data.dns[name]?.[type] ?? []
    },
    async local(url) {
      gets.push(url.href)
      if (!data.http) throw new Error('timeout')
      return data.http
    },
    async wait(ms) { waits.push(ms) },
    async fetch(url, init) {
      const req = new URL(url)
      requests.push(req)
      if (req.hostname === 'api.globalping.io') {
        if (req.pathname === '/v1/limits') return Response.json(data.limits)
        if (req.pathname === '/v1/measurements') {
          posts.push(JSON.parse(String(init.body)))
          return Response.json(data.created, { status: data.postStatus ?? 202 })
        }
        if (data.timeout) throw new DOMException('timeout', 'TimeoutError')
        return Response.json(data.finished)
      }
      if (req.hostname === 'stat.ripe.net') {
        if (data.ripeError) return new Response(null, { status: 429 })
        const endpoint = req.pathname.split('/')[2]
        const resource = req.searchParams.get('resource')!
        if (endpoint === 'network-info' && resource.includes(':')) {
          return Response.json({ status: 'ok', data: { prefix: '2001:db8::/32', asns: [64499] } })
        }
        return Response.json({ status: 'ok', data: data[endpoint] })
      }
      throw new Error('Unexpected network request')
    },
  }
  return { data, net, requests, gets, posts, dns, waits }
}
