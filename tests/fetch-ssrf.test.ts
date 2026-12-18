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
import { fakeNetwork, switchProtocols, type FakeNetwork, type Handler } from './fixtures/fake-network.js'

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
  'mapped-hex.example': ['::ffff:a9fe:a9fe'],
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
    // Other spellings of loopback and the metadata address: hex, octal, short
    // and decimal IPv4, and IPv4-mapped IPv6 in hex or fully expanded form.
    'http://0x7f000001/',
    'http://0177.0.0.1/',
    'http://017700000001/',
    'http://127.1/',
    'http://2852039166/',
    'http://0xa9fea9fe/',
    'http://[::ffff:7f00:1]/',
    'http://[0:0:0:0:0:ffff:127.0.0.1]/',
    'http://[::ffff:a9fe:a9fe]/',
    // IPv4-compatible, IPv4-translated and 6to4 forms, and mixed-radix IPv4
    'http://[::7f00:1]/',
    'http://[::ffff:0:127.0.0.1]/',
    'http://[2002:7f00:1::1]/',
    'http://0x7f.0.0.1/',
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
    'mapped.example', 'mapped-hex.example', 'linklocal6.example', 'nat64-loopback.example',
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
    'http://2130706433/', 'http://0x7f.1/', 'http://[::ffff:a9fe:a9fe]/latest/meta-data/',
    'http://mapped.example/', 'http://metadata.example/',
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

  it('a redirect with raw UTF-8 in its Location → the right URL', async () => {
    net.respond = redirectTo(Buffer.from('/關於').toString('latin1'))  // the bytes as a server sends them
    const { url } = await fetchUrl('https://public.example/')
    assert.equal(url, 'https://public.example/' + encodeURIComponent('關於'))
  })

  for (const status of [300, 304]) {
    it(`${status} without a Location → returned as the page, not an error`, async () => {
      net.respond = (_url, _req, res) => res.writeHead(status).end(status === 304 ? undefined : '<html>choices</html>')
      const res = await fetchUrl('https://public.example/')
      assert.equal(res.status, status)
      assert.equal(net.reached.length, 1)
    })
  }

  it('305 Use Proxy → its Location is not followed', async () => {
    net.respond = (_url, _req, res) => res.writeHead(305, { location: 'http://public6.example/proxy' }).end('')
    const res = await fetchUrl('https://public.example/')
    assert.equal(res.status, 305)
    assert.deepEqual(net.reached, ['https://public.example/'])
  })

  it('a redirect with no Location → rejected', async () => {
    net.respond = (_url, _req, res) => res.writeHead(302).end()
    await assert.rejects(() => fetchUrl('https://public.example/'), /Redirect with no Location/)
  })

  it('a redirect to a blocked port or to credentials → blocked', async () => {
    net.respond = redirectTo('http://public.example:25/')
    await assert.rejects(() => fetchUrl('https://public.example/'), /Blocked port: 25/)
    net.respond = redirectTo('http://user:pass@public6.example/')
    await assert.rejects(() => fetchUrl('https://public.example/'), /credentials/)
    assert.deepEqual(net.reached, ['https://public.example/', 'https://public.example/'])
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
    net.respond = (_url, _req, res) => res.end('\uFEFFhi')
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

  it('101 Switching Protocols → an error, not a promise that never settles', { timeout: 5_000 }, async () => {
    net.respond = switchProtocols
    await assert.rejects(() => fetchUrl('https://public.example/'), /connection closed without a response/)
  })

  it('what fetch() refused is still refused: mail and similar ports, credentials in the URL', async () => {
    await assert.rejects(() => fetchUrl('http://public.example:25/'), /Blocked port: 25/)
    await assert.rejects(() => fetchUrl('http://user:secret@public.example/'), /credentials/)
    assert.deepEqual(net.reached, [])
  })
})

describe('Fetch — response size limits', () => {
  const MB = 1024 * 1024
  const TOO_LARGE = /Request to public\.example failed: response is larger than 32 MB/

  const send = (encoding: string, body: Buffer): Handler => (_url, _req, res) => {
    res.writeHead(200, { 'content-encoding': encoding }).end(body)
  }

  for (const [encoding, encode] of [
    ['gzip', zlib.gzipSync], ['deflate', zlib.deflateSync], ['deflate', zlib.deflateRawSync],
    ['br', (b: Buffer) => zlib.brotliCompressSync(b, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 1 } })],
  ] as [string, (b: Buffer) => Buffer][]) {
    it(`a small ${encoding} body that unpacks to 33 MB → refused`, async () => {
      const bomb = encode(Buffer.alloc(33 * MB))
      assert.ok(bomb.length < MB, 'the point is that little is sent')
      net.respond = send(encoding, bomb)
      await assert.rejects(() => fetchUrl('https://public.example/'), TOO_LARGE)
    })
  }

  it('a nested bomb is refused at the layer that grows too large', async () => {
    net.respond = send('gzip, gzip', zlib.gzipSync(zlib.gzipSync(Buffer.alloc(33 * MB))))
    await assert.rejects(() => fetchUrl('https://public.example/'), TOO_LARGE)
  })

  it('31 MB is still accepted', async () => {
    net.respond = send('gzip', zlib.gzipSync(Buffer.alloc(31 * MB, 'a')))
    assert.equal((await fetchUrl('https://public.example/')).html.length, 31 * MB)
  })

  it('an uncompressed body is cut off at the limit instead of being read to the end', async () => {
    const chunk = Buffer.alloc(MB, 'a')
    let sent = 0
    net.respond = (_url, _req, res) => {
      const push = () => {
        if (res.destroyed) return
        if (sent++ === 200) return void res.end()
        res.write(chunk, push)
      }
      push()
    }
    await assert.rejects(() => fetchUrl('https://public.example/'), TOO_LARGE)
    assert.ok(sent < 100, `the server got to send ${sent} MB`)
  })

  const layers = (n: number) => {
    let body = Buffer.from('hi')
    for (let i = 0; i < n; i++) body = zlib.gzipSync(body)
    return send(Array(n).fill('gzip').join(', '), body)
  }

  it('5 layers of compression → decoded; 6 → refused', async () => {
    net.respond = layers(5)
    assert.equal((await fetchUrl('https://public.example/')).html, 'hi')
    net.respond = layers(6)
    await assert.rejects(() => fetchUrl('https://public.example/'), /more than 5 layers of compression/)
  })
})
