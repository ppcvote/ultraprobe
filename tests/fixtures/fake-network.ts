/**
 * A fake internet for fetchUrl(): DNS answers come from `zone`, and every
 * connection the guard lets through lands on one local HTTP server. The real
 * node:http client runs, so headers, redirects and compression are exercised.
 */

import { mock } from 'node:test'
import type { AddressInfo, LookupFunction } from 'node:net'
import dns from 'node:dns/promises'
import http from 'node:http'
import https from 'node:https'

export type Handler = (url: string, req: http.IncomingMessage, res: http.ServerResponse) => void

/** Answers 101, which makes node:http drop the connection without an 'error' event. */
export const switchProtocols: Handler = (_url, req) => {
  req.socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
}

export interface FakeNetwork {
  /** Every name passed to DNS, in order. */
  lookups: string[]
  /** Every URL for which a connection was opened. */
  reached: string[]
  /** For each connection to a name: the addresses handed to the socket. */
  dialled: string[][]
  /** The options of every http(s).request call. */
  requests: https.RequestOptions[]
  respond: Handler
  /** Let the process exit even though the server is still listening. */
  unref(): void
  close(): Promise<void>
}

const entry = (address: string) => ({ address, family: address.includes(':') ? 6 : 4 })

/** `zone` maps a host to its addresses, or to a function called per lookup. */
export async function fakeNetwork(zone: Record<string, string[] | (() => string[])>): Promise<FakeNetwork> {
  const net: FakeNetwork = {
    lookups: [], reached: [], dialled: [], requests: [],
    respond: (_url, _req, res) => res.end('<html></html>'),
    unref: () => { server.unref() },
    close: async () => {
      mock.restoreAll()
      server.closeAllConnections?.()
      await new Promise(resolve => server.close(resolve))
    },
  }

  const server = http.createServer((req, res) => net.respond(String(req.headers['x-test-url']), req, res))
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo

  mock.method(dns, 'lookup', async (host: string) => {
    net.lookups.push(host)
    const answer = zone[host]
    if (!answer) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: 'ENOTFOUND' })
    return (typeof answer === 'function' ? answer() : answer).map(entry)
  })

  const realRequest = http.request
  const fakeRequest = (url: URL, options: https.RequestOptions, onResponse: (res: http.IncomingMessage) => void) => {
    net.requests.push(options)
    const guarded = options.lookup as LookupFunction
    const lookup: LookupFunction = (host, opts, done) => guarded(host, { ...opts, all: true }, (err, addresses) => {
      if (err) return done(err, '', 0)
      net.reached.push(url.href)
      net.dialled.push((addresses as unknown as { address: string }[]).map(a => a.address))
      opts.all ? done(null, [entry('127.0.0.1')]) : done(null, '127.0.0.1', 4)
    })
    const isLiteral = /^[\d.]+$|^\[/.test(url.hostname)  // node does not look these up
    if (isLiteral) net.reached.push(url.href)
    return realRequest({
      ...options, lookup, port, host: isLiteral ? '127.0.0.1' : url.hostname, path: url.pathname + url.search,
      headers: { ...options.headers, 'x-test-url': url.href },
    }, onResponse)
  }
  mock.method(http, 'request', fakeRequest as typeof http.request)
  mock.method(https, 'request', fakeRequest as typeof https.request)
  return net
}
