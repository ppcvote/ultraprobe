/**
 * ultraprobe — URL Fetcher with SSRF Protection
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import type { FetchResult } from '../types.js'

const BLOCKED_RANGES = [
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^0\./,
  /^::1$/,
  /^fc00:/i,
  /^fe80:/i,
  /^fd/i,
]

const BLOCKED_HOSTS = [
  '169.254.169.254',   // AWS/GCP metadata
  'metadata.google.internal',
  'metadata.azure.com',
  'localhost',
]

function isBlockedHost(hostname: string): boolean {
  if (BLOCKED_HOSTS.includes(hostname)) return true
  for (const re of BLOCKED_RANGES) {
    if (re.test(hostname)) return true
  }
  return false
}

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

  if (isBlockedHost(parsed.hostname)) {
    throw new Error(`SSRF blocked: ${parsed.hostname} is a private/metadata address`)
  }

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)

  try {
    // Manual redirect handling so the SSRF guard re-runs on EVERY hop. With
    // redirect:'follow', a target under adversary control could 302 to
    // 169.254.169.254 (cloud metadata) and the initial-URL check would miss it.
    let current = parsed
    const MAX_REDIRECTS = 5
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const res = await fetch(current.href, {
        signal: controller.signal,
        headers: {
          'User-Agent': 'UltraProbe/2.0 (https://ultralab.tw/probe)',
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
        if (isBlockedHost(next.hostname)) {
          throw new Error(`SSRF blocked on redirect: ${next.hostname} is a private/metadata address`)
        }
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
