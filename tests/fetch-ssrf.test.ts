/**
 * ultraprobe — SSRF guard: IPv6 literals, DNS resolution, redirects
 * DNS and fetch are both replaced, so nothing here touches the network.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import dns from 'node:dns/promises'
import { fetchUrl } from '../src/web/fetch.js'

/** Fake DNS zone. A host that is missing here fails like a real NXDOMAIN. */
const ZONE: Record<string, string[]> = {
  'public.example': ['93.184.215.14'],
  'public6.example': ['2606:2800:21f:cb07:6820:80da:af6b:8b2c'],
  'fda.gov': ['23.1.1.1'],
  'nat64.example': ['64:ff9b::5db8:d70e'],
  'loopback.example': ['127.0.0.1'],
  'metadata.example': ['169.254.169.254'],
  'cgnat.example': ['100.100.100.200'],
  'loopback6.example': ['::1'],
  'mapped.example': ['::ffff:10.0.0.5'],
  'linklocal6.example': ['fe80::1%eth0'],
  'nat64-loopback.example': ['64:ff9b::7f00:1'],
  'mixed.example': ['93.184.215.14', '10.0.0.5'],
  'empty.example': [],
}

let lookups: string[]
let fetched: string[]
let respond: (url: string) => Response

beforeEach(() => {
  lookups = []
  fetched = []
  respond = () => new Response('<html></html>', { status: 200 })
  mock.method(dns, 'lookup', async (host: string) => {
    lookups.push(host)
    const addresses = ZONE[host]
    if (!addresses) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: 'ENOTFOUND' })
    return addresses.map(address => ({ address, family: address.includes(':') ? 6 : 4 }))
  })
  mock.method(globalThis, 'fetch', async (url: string) => {
    fetched.push(String(url))
    return respond(String(url))
  })
})

afterEach(() => mock.restoreAll())

describe('Fetch — SSRF: IP literals', () => {
  for (const url of [
    'http://[::1]/',
    'http://[::]/',
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:169.254.169.254]/',
    'http://[::127.0.0.1]/',
    'http://[fd00::1]/',
    'http://[fc12::1]/',
    'http://[fe80::1]/',
    'http://[febf::1]/',
    'http://[64:ff9b::7f00:1]/',
    'http://[2002:7f00:1::]/',
    'http://2130706433/',
    'http://0x7f.1/',
    'http://100.100.100.200/',
  ]) {
    it(`${url} → blocked before any request`, async () => {
      await assert.rejects(() => fetchUrl(url), /SSRF blocked/)
      assert.deepEqual(fetched, [])
      assert.deepEqual(lookups, [], 'an IP literal needs no DNS lookup')
    })
  }

  it('public IPv6 literal → allowed', async () => {
    const res = await fetchUrl('http://[2606:4700:4700::1111]/')
    assert.equal(res.status, 200)
  })
})

describe('Fetch — SSRF: hostnames are judged by the addresses they resolve to', () => {
  for (const host of [
    'loopback.example', 'metadata.example', 'cgnat.example', 'loopback6.example',
    'mapped.example', 'linklocal6.example', 'nat64-loopback.example',
  ]) {
    it(`${host} (${ZONE[host]}) → blocked before any request`, async () => {
      await assert.rejects(() => fetchUrl(`https://${host}/`), /SSRF blocked/)
      assert.deepEqual(fetched, [])
    })
  }

  it('one private address among public ones → blocked', async () => {
    await assert.rejects(() => fetchUrl('https://mixed.example/'), /SSRF blocked/)
    assert.deepEqual(fetched, [])
  })

  for (const url of ['http://localhost./', 'http://app.localhost/', 'http://metadata.google.internal./']) {
    it(`${url} → blocked by name`, async () => {
      await assert.rejects(() => fetchUrl(url), /SSRF blocked/)
      assert.deepEqual(fetched, [])
    })
  }

  for (const host of ['public.example', 'public6.example', 'nat64.example']) {
    it(`${host} → allowed`, async () => {
      const res = await fetchUrl(`https://${host}/`)
      assert.equal(res.status, 200)
      assert.deepEqual(lookups, [host])
    })
  }

  it('a public domain that merely starts with "fd" → allowed', async () => {
    const res = await fetchUrl('https://fda.gov/')
    assert.equal(res.status, 200)
  })

  it('a host that does not resolve → rejected without a request', async () => {
    await assert.rejects(() => fetchUrl('https://missing.example/'), /DNS lookup failed for missing\.example/)
    await assert.rejects(() => fetchUrl('https://empty.example/'), /DNS lookup failed for empty\.example/)
    assert.deepEqual(fetched, [])
  })

  it('the timeout also covers a DNS lookup that never answers', async () => {
    mock.method(dns, 'lookup', () => new Promise(() => {}))
    await assert.rejects(() => fetchUrl('https://public.example/', 50), /Timed out after 50ms/)
    assert.deepEqual(fetched, [])
  })
})

describe('Fetch — SSRF: the guard re-runs on every redirect', () => {
  const redirectTo = (location: string) => (url: string) =>
    url === 'https://public.example/'
      ? new Response(null, { status: 302, headers: { location } })
      : new Response('<html>final</html>', { status: 200 })

  for (const location of [
    'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[fd00::1]/',
    'http://169.254.169.254/latest/meta-data/', 'http://loopback.example/',
  ]) {
    it(`public page redirecting to ${location} → blocked`, async () => {
      respond = redirectTo(location)
      await assert.rejects(() => fetchUrl('https://public.example/'), /SSRF blocked on redirect/)
      assert.deepEqual(fetched, ['https://public.example/'])
    })
  }

  it('redirect to another public host → followed, and that host is resolved too', async () => {
    respond = redirectTo('https://public6.example/home')
    const res = await fetchUrl('https://public.example/')
    assert.equal(res.html, '<html>final</html>')
    assert.deepEqual(lookups, ['public.example', 'public6.example'])
  })
})
