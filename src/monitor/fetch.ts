/**
 * ultraprobe — allowlisted HTTPS GET for optional monitor feeds
 * Network stays off unless the caller passes online: true.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { USER_AGENT } from '../version.js'

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
export const ATR_INDEX_URL = 'https://agentthreatrule.org/rules/index.json'

const ALLOWED_HOSTS = new Set(['www.cisa.gov', 'agentthreatrule.org'])

export type FetchLike = (url: string, init?: {
  headers?: Record<string, string>
  signal?: AbortSignal
  redirect?: 'error' | 'follow' | 'manual'
}) => Promise<{
  ok: boolean
  status: number
  url?: string
  json: () => Promise<unknown>
  text: () => Promise<string>
}>

/** GET JSON from an allowlisted host. Refuses every other host. */
export async function fetchAllowlistedJson(url: string, fetchImpl: FetchLike = fetch as FetchLike, timeoutMs = 15_000): Promise<unknown> {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    throw new Error(`Invalid feed URL: ${url}`)
  }
  if (parsed.protocol !== 'https:') throw new Error(`Blocked protocol: ${parsed.protocol}`)
  if (!ALLOWED_HOSTS.has(parsed.hostname)) throw new Error(`Blocked host: ${parsed.hostname}`)

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetchImpl(parsed.href, {
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
      signal: controller.signal,
      redirect: 'error',
    })
    if (res.url) {
      const finalHost = new URL(res.url).hostname
      if (!ALLOWED_HOSTS.has(finalHost)) throw new Error(`Blocked redirect host: ${finalHost}`)
    }
    if (!res.ok) throw new Error(`Feed ${parsed.hostname} returned HTTP ${res.status}`)
    return await res.json()
  } finally {
    clearTimeout(timer)
  }
}
