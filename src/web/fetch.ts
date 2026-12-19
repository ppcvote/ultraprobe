/**
 * ultraprobe — URL Fetcher with SSRF Protection
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { FetchResult } from '../types.js'
import { USER_AGENT } from '../version.js'
import { getPublic, REDIRECT_STATUSES } from './request.js'

const MAX_REDIRECTS = 5

/**
 * GET a page. Needs Node.js. Refuses private, loopback, link-local and cloud
 * metadata addresses, on the first request and on every redirect.
 */
export async function fetchUrl(url: string, timeoutMs = 10_000): Promise<FetchResult> {
  let current: URL
  try {
    current = new URL(url)
  } catch {
    throw new Error(`Invalid URL: ${url}`)
  }

  if (!['http:', 'https:'].includes(current.protocol)) {
    throw new Error(`Blocked protocol: ${current.protocol}`)
  }

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)

  try {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const res = await getPublic(current, {
        signal: controller.signal,
        headers: {
          'User-Agent': USER_AGENT,
          'Accept': 'text/html,application/xhtml+xml,*/*',
          'Accept-Language': 'en-US,en;q=0.9',
        },
        blocked: hop === 0 ? 'SSRF blocked' : 'SSRF blocked on redirect',
      })
      if (!REDIRECT_STATUSES.has(res.status)) {
        current.hash = ''
        return { html: res.body, url: current.href, status: res.status }
      }
      if (!res.location) throw new Error(`Redirect with no Location from ${current.hostname}`)
      current = new URL(res.location, current.href)  // resolve relative redirects
      if (!['http:', 'https:'].includes(current.protocol)) {
        throw new Error(`Blocked redirect protocol: ${current.protocol}`)
      }
    }
    throw new Error(`Too many redirects (> ${MAX_REDIRECTS})`)
  } catch (err) {
    if (controller.signal.aborted) throw new Error(`Timed out after ${timeoutMs}ms: ${url}`)
    throw err
  } finally {
    clearTimeout(timer)
  }
}
