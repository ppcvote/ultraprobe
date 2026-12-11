/**
 * ultraprobe — URL Fetcher with SSRF Protection
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { FetchResult } from '../types.js'
import { USER_AGENT } from '../version.js'
import { assertPublicHost } from './ssrf.js'

export async function fetchUrl(url: string, timeoutMs = 10_000): Promise<FetchResult> {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    throw new Error(`Invalid URL: ${url}`)
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error(`Blocked protocol: ${parsed.protocol}`)
  }

  const controller = new AbortController()
  // DNS lookups cannot be aborted, so they race against this instead.
  const timedOut = new Promise<never>((_, reject) => {
    controller.signal.addEventListener('abort', () => reject(new Error(`Timed out after ${timeoutMs}ms: ${url}`)))
  })
  timedOut.catch(() => {})  // the abort may fire while fetch, not DNS, is pending
  const timer = setTimeout(() => controller.abort(), timeoutMs)

  try {
    await Promise.race([assertPublicHost(parsed.hostname), timedOut])

    // Manual redirect handling so the SSRF guard re-runs on EVERY hop. With
    // redirect:'follow', a target under adversary control could 302 to
    // 169.254.169.254 (cloud metadata) and the initial-URL check would miss it.
    let current = parsed
    const MAX_REDIRECTS = 5
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const res = await fetch(current.href, {
        signal: controller.signal,
        headers: {
          'User-Agent': USER_AGENT,
          'Accept': 'text/html,application/xhtml+xml,*/*',
          'Accept-Language': 'en-US,en;q=0.9',
        },
        redirect: 'manual',
      })
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location')
        if (!loc) throw new Error(`Redirect with no Location from ${current.hostname}`)
        const next = new URL(loc, current.href)  // resolve relative redirects
        if (!['http:', 'https:'].includes(next.protocol)) {
          throw new Error(`Blocked redirect protocol: ${next.protocol}`)
        }
        await Promise.race([assertPublicHost(next.hostname, 'SSRF blocked on redirect'), timedOut])
        current = next
        continue
      }
      const html = await res.text()
      return { html, url: res.url || current.href, status: res.status }
    }
    throw new Error(`Too many redirects (> ${MAX_REDIRECTS})`)
  } finally {
    clearTimeout(timer)
  }
}
