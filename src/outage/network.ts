import { Resolver } from 'node:dns/promises'
import net from 'node:net'
import { setTimeout as wait } from 'node:timers/promises'
import { USER_AGENT } from '../version.js'
import { getPublic } from '../web/request.js'
import { createSsrfGuard } from '../web/ssrf.js'

const guard = createSsrfGuard(net)
export type RecordType = 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT'

export function publicName(name: string): boolean {
  return name.length <= 253 && name.includes('.') && !net.isIP(name) && !guard.isBlockedHost(name)
    && !/\.(local|internal|localhost|lan|home|corp|invalid|test|onion)$/i.test(name)
    && name.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
}

export function target(input: string): URL {
  const url = new URL(input.includes('://') ? input : 'https://' + input)
  url.hostname = url.hostname.replace(/\.$/, '')
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.port || !publicName(url.hostname)) {
    throw new Error('Use a public domain or HTTP(S) URL without credentials or custom ports.')
  }
  return new URL(url.origin)
}

export function publicIP(ip: string) {
  return net.isIP(ip) !== 0 && !guard.isBlockedAddress(ip)
}

async function resolve(name: string, type: RecordType): Promise<string[]> {
  const resolver = new Resolver({ timeout: 2500, tries: 1 })
  switch (type) {
    case 'A': return resolver.resolve4(name)
    case 'AAAA': return resolver.resolve6(name)
    case 'NS': return resolver.resolveNs(name)
    case 'MX': return (await resolver.resolveMx(name)).map(mx => mx.exchange)
    case 'TXT': return (await resolver.resolveTxt(name)).map(parts => parts.join(''))
  }
}

export const live = {
  resolve,
  wait: (ms: number) => wait(ms),
  now: () => Date.now(),
  fetch: (url: string, init: RequestInit) => fetch(url, init),
  async local(url: URL) {
    const response = await getPublic(url, {
      signal: AbortSignal.timeout(7000), blocked: 'Blocked', headers: { 'User-Agent': USER_AGENT }, headersOnly: true,
    })
    return response.status
  },
}
export type Network = typeof live

export function reason(error: unknown): string {
  if (error instanceof Error && ['TimeoutError', 'AbortError'].includes(error.name)) return '逾時'
  if (error instanceof ApiError) return error.message
  return '無法取得資料'
}
class ApiError extends Error {}
export class RateLimitError extends ApiError {}

export async function api<T>(net: Network, url: string, options: RequestInit = {}) {
  const response = await net.fetch(url, {
    ...options, redirect: 'error', signal: AbortSignal.timeout(6000),
    headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', ...options.headers },
  })
  if (response.status === 304) return { data: null, etag: null }
  if (!response.ok) {
    await response.body?.cancel()
    if (response.status === 429) throw new RateLimitError('達到用量限制 (429)')
    throw new ApiError('HTTP ' + response.status)
  }
  return { data: await response.json() as T, etag: response.headers.get('etag') }
}

export type Probe = { country: string, status: 'response' | 'failed' | 'unknown', http?: number }
const base = 'https://api.globalping.io/v1'
const countries = ['JP', 'US']
type Limits = { rateLimit: { measurements: { create: { remaining: number } } } }
type Measurement = { status: string, results: {
  probe: { country: string }, result: { status: string, statusCode: number, failureSource?: string }
}[] }

export async function globalping(net: Network, url: URL, ipVersion: number, notes: string[]): Promise<Probe[]> {
  const results = new Map<string, Probe>()
  try {
    const remaining = (await api<Limits>(net, base + '/limits')).data?.rateLimit?.measurements?.create?.remaining
    if (remaining === undefined || !Number.isInteger(remaining) || remaining < countries.length) {
      throw new ApiError('免費額度不足或無法確認')
    }
    const { data } = await api<{ id: string }>(net, base + '/measurements', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        type: 'http', target: url.hostname,
        locations: countries.map(country => ({ country, limit: 1 })),
        measurementOptions: { protocol: url.protocol === 'https:' ? 'HTTPS' : 'HTTP', ipVersion, request: { method: 'HEAD' } },
      }),
    })
    if (typeof data?.id !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(data.id)) throw new ApiError('缺少查詢編號')
    let tag: string | null = null
    for (let attempt = 0; attempt < 12; attempt++) {
      await net.wait(1000)
      const poll: { data: Measurement | null, etag: string | null } = await api<Measurement>(
        net, base + '/measurements/' + data.id, { headers: tag ? { 'If-None-Match': tag } : {} })
      if (!poll.data) continue
      tag = poll.etag
      for (const item of poll.data.results ?? []) {
        const country = item?.probe?.country
        const r = item?.result
        if (!countries.includes(country) || !r) continue
        if (r.status === 'finished' && Number.isInteger(r.statusCode) && r.statusCode >= 100 && r.statusCode < 600) {
          results.set(country, { country, status: 'response', http: r.statusCode })
        } else if (r.status === 'failed' && (!r.failureSource || r.failureSource === 'target')) {
          results.set(country, { country, status: 'failed' })
        }
      }
      if (poll.data.status === 'finished') return complete()
    }
    throw new ApiError('逾時')
  } catch (error) {
    notes.push('Globalping · ' + reason(error))
  }
  return complete()

  function complete() {
    const missing = countries.filter(country => !results.has(country))
    if (missing.length) notes.push('Globalping 略過沒有有效結果的地點 · ' + missing.join(', '))
    return [...results.values()]
  }
}
