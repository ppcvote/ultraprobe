/**
 * ultraprobe — fetchUrl: SSRF guard and HTTP client
 * DNS is faked and connections land on a local server: no outside network.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import dns from 'node:dns/promises'
import zlib from 'node:zlib'
import { fetchUrl } from '../src/web/fetch.js'
import { fakeNetwork, type FakeNetwork, type Handler } from './fixtures/fake-network.js'

const ZONE: Record<string, string[]> = {
  'public.example': ['93.184.215.14'],
  'public6.example': ['2606:2800:21f:cb07:6820:80da:af6b:8b2c'],
  'fda.gov': ['23.1.1.1'],
  'nat64.example': ['64:ff9b::5db8:d70e'],
  'loopback.example': ['127.0.0.1'],
  'metadata.example': ['169.254.169.254'],
  'azure.example': ['168.63.129.16'],
  'cgnat.example': ['100.100.100.200'],
  'loopback6.example': ['::1'],
  'mapped.example': ['::ffff:10.0.0.5'],
  'linklocal6.example': ['fe80::1%eth0'],
  'nat64-loopback.example': ['64:ff9b::7f00:1'],
  'mixed.example': ['93.184.215.14', '10.0.0.5'],
  'empty.example': [],
}

let net: FakeNetwork

beforeEach(async () => { net = await fakeNetwork(ZONE) })
afterEach(() => net.close())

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
    'http://[fec0::1]/',
    'http://[ff02::1]/',
    'http://[64:ff9b::7f00:1]/',
    'http://[64:ff9b:1::7f00:1]/',
    'http://[2002:7f00:1::]/',
    'http://[2001:0:7f00:1::]/',
    'http://[::ffff:0:7f00:1]/',
    'http://2130706433/',
    'http://0x7f.1/',
    'http://0.0.0.0/',
    'http://100.100.100.200/',
    'http://168.63.129.16/',
    'http://172.16.0.1/',
    'http://172.31.255.255/',
    'http://192.0.0.192/',
    'http://224.0.0.1/',
    'http://255.255.255.255/',
  ]) {
    it(`${url} → blocked before any request`, async () => {
      await assert.rejects(() => fetchUrl(url), /SSRF blocked/)
      assert.deepEqual(net.reached, [])
      assert.deepEqual(net.lookups, [], 'an IP literal needs no DNS lookup')
    })
  }

  for (const url of [
    'http://[2606:4700:4700::1111]/', 'http://[2001:4860:4860::8888]/', 'http://172.15.0.1/', 'http://172.32.0.1/',
  ]) {
    it(`${url} (public) → allowed`, async () => {
      assert.equal((await fetchUrl(url)).status, 200)
    })
  }
})

describe('Fetch — SSRF: hostnames are judged by the addresses they resolve to', () => {
  for (const host of [
    'loopback.example', 'metadata.example', 'azure.example', 'cgnat.example', 'loopback6.example',
    'mapped.example', 'linklocal6.example', 'nat64-loopback.example',
  ]) {
    it(`${host} (${ZONE[host]}) → blocked before any connection`, async () => {
      await assert.rejects(() => fetchUrl(`https://${host}/`), /SSRF blocked/)
      assert.deepEqual(net.reached, [])
    })
  }

  it('one private address among public ones → blocked', async () => {
    await assert.rejects(() => fetchUrl('https://mixed.example/'), /SSRF blocked/)
    assert.deepEqual(net.reached, [])
  })

  it('the error does not reveal the internal address', async () => {
    await assert.rejects(() => fetchUrl('https://mapped.example/'), (err: Error) => !err.message.includes('10.0.0.5'))
  })

  for (const url of ['http://localhost./', 'http://app.localhost/', 'http://metadata.google.internal./']) {
    it(`${url} → blocked by name`, async () => {
      await assert.rejects(() => fetchUrl(url), /SSRF blocked/)
      assert.deepEqual(net.lookups, [])
    })
  }

  for (const host of ['public.example', 'public6.example', 'nat64.example']) {
    it(`${host} → allowed`, async () => {
      assert.equal((await fetchUrl(`https://${host}/`)).status, 200)
    })
  }

  it('a public domain that merely starts with "fd" → allowed', async () => {
    assert.equal((await fetchUrl('https://fda.gov/')).status, 200)
  })

  it('a host that does not resolve → rejected without a connection', async () => {
    await assert.rejects(() => fetchUrl('https://missing.example/'), /DNS lookup failed for missing\.example/)
    await assert.rejects(() => fetchUrl('https://empty.example/'), /DNS lookup failed for empty\.example/)
    assert.deepEqual(net.reached, [])
  })

  it('the timeout also covers a DNS lookup that never answers', async () => {
    mock.method(dns, 'lookup', () => new Promise(() => {}))
    await assert.rejects(() => fetchUrl('https://public.example/', 50), /Timed out after 50ms/)
    assert.deepEqual(net.reached, [])
  })
})

describe('Fetch — SSRF: DNS rebinding', () => {
  /** A hostile DNS server: a public answer first, loopback afterwards. */
  const rebinding = () => {
    let asked = 0
    return () => asked++ === 0 ? ['93.184.215.14'] : ['127.0.0.1']
  }

  it('the socket dials exactly the address that was checked, with no second lookup', async () => {
    await net.close()
    net = await fakeNetwork({ 'rebind.example': rebinding() })
    await fetchUrl('http://rebind.example/')
    assert.deepEqual(net.lookups, ['rebind.example'])
    assert.deepEqual(net.dialled, [['93.184.215.14']])
  })

  it('a name that turns private between two requests → the second one is blocked', async () => {
    await net.close()
    net = await fakeNetwork({ 'rebind.example': rebinding() })
    net.respond = (_url, _req, res) => res.writeHead(302, { location: 'http://rebind.example/again' }).end()
    await assert.rejects(() => fetchUrl('http://rebind.example/'), /SSRF blocked on redirect/)
    assert.deepEqual(net.reached, ['http://rebind.example/'])
  })

  it('no pooled connection is reused, since that would skip the check', async () => {
    await fetchUrl('https://public.example/')
    assert.equal(net.requests[0].agent, false)
  })

  it('TLS verification is left alone', async () => {
    await fetchUrl('https://public.example/')
    const tls = ['rejectUnauthorized', 'checkServerIdentity', 'servername', 'ca', 'host', 'hostname']
    assert.deepEqual(Object.keys(net.requests[0]).filter(key => tls.includes(key)), [])
  })
})

describe('Fetch — SSRF: the guard re-runs on every redirect', () => {
  const redirectTo = (location: string): Handler => (url, _req, res) =>
    url === 'https://public.example/' ? res.writeHead(302, { location }).end() : res.end('<html>final</html>')

  for (const location of [
    'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[fd00::1]/',
    'http://169.254.169.254/latest/meta-data/', 'http://loopback.example/',
  ]) {
    it(`public page redirecting to ${location} → blocked`, async () => {
      net.respond = redirectTo(location)
      await assert.rejects(() => fetchUrl('https://public.example/'), /SSRF blocked on redirect/)
      assert.deepEqual(net.reached, ['https://public.example/'])
    })
  }

  it('redirect to another public host → followed, and that host is resolved too', async () => {
    net.respond = redirectTo('https://public6.example/home#top')
    const res = await fetchUrl('https://public.example/')
    assert.equal(res.html, '<html>final</html>')
    assert.equal(res.url, 'https://public6.example/home')
    assert.deepEqual(net.lookups, ['public.example', 'public6.example'])
  })

  it('redirect to a non-HTTP scheme → blocked', async () => {
    net.respond = redirectTo('file:///etc/passwd')
    await assert.rejects(() => fetchUrl('https://public.example/'), /Blocked redirect protocol/)
  })

  it('redirect loop → gives up', async () => {
    net.respond = (_url, _req, res) => res.writeHead(302, { location: '/' }).end()
    await assert.rejects(() => fetchUrl('https://public.example/'), /Too many redirects/)
    assert.equal(net.reached.length, 6)
  })

  it('the timeout also covers the DNS lookup after a redirect', async () => {
    net.respond = (_url, _req, res) => {
      mock.method(dns, 'lookup', () => new Promise(() => {}))
      res.writeHead(302, { location: 'https://public6.example/' }).end()
    }
    await assert.rejects(() => fetchUrl('https://public.example/', 300), /Timed out after 300ms/)
  })
})

describe('Fetch — HTTP client behaviour', () => {
  const PAGE = '<html><title>傲創 ✓</title></html>'

  for (const [encoding, encode] of [
    ['gzip', zlib.gzipSync], ['x-gzip', zlib.gzipSync], ['br', zlib.brotliCompressSync],
    ['deflate', zlib.deflateSync], ['deflate', zlib.deflateRawSync],
    ['gzip, br', (b: Buffer) => zlib.brotliCompressSync(zlib.gzipSync(b))], ['identity', (b: Buffer) => b],
  ] as [string, (b: Buffer) => Buffer][]) {
    it(`content-encoding ${encoding} (${encode.name || 'custom'}) → decoded`, async () => {
      net.respond = (_url, _req, res) => {
        res.writeHead(200, { 'content-encoding': encoding })
        res.end(encode(Buffer.from(PAGE)))
      }
      assert.equal((await fetchUrl('https://public.example/')).html, PAGE)
    })
  }

  it('an empty compressed response and a UTF-8 BOM are handled', async () => {
    net.respond = (_url, _req, res) => res.writeHead(404, { 'content-encoding': 'gzip' }).end()
    assert.deepEqual(await fetchUrl('https://public.example/'), { html: '', url: 'https://public.example/', status: 404 })
    net.respond = (_url, _req, res) => res.end('﻿hi')
    assert.equal((await fetchUrl('https://public.example/')).html, 'hi')
  })

  it('the timeout covers a body that stalls half-way', async () => {
    net.respond = (_url, _req, res) => { res.write('<html>') }
    await assert.rejects(() => fetchUrl('https://public.example/', 300), /Timed out after 300ms/)
  })

  it('a dropped connection → an error that names the host', async () => {
    net.respond = (_url, req) => { req.socket.destroy() }
    await assert.rejects(() => fetchUrl('https://public.example/'), /Request to public\.example failed: \S+/)
  })

  it('what fetch() refused is still refused: mail and similar ports, credentials in the URL', async () => {
    await assert.rejects(() => fetchUrl('http://public.example:25/'), /Blocked port: 25/)
    await assert.rejects(() => fetchUrl('http://user:secret@public.example/'), /credentials/)
    assert.deepEqual(net.reached, [])
  })
})
