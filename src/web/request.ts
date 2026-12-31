/**
 * ultraprobe — One HTTP GET that can only reach public addresses
 *
 * fetch() resolves a hostname itself when it connects, so checking the name
 * beforehand leaves a gap: the DNS answer can change in between (rebinding).
 * node:http(s) accepts a `lookup` function, so here the addresses that are
 * checked are the same ones the socket dials. TLS still verifies the
 * certificate against the hostname.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { IncomingMessage } from 'node:http'
import type { LookupFunction } from 'node:net'
import { createSsrfGuard } from './ssrf.js'

/**
 * Node.js modules are loaded on first use. The package has one entry point, and
 * a static import here would break browser and edge builds that only use the
 * prompt scanner. Keep the exact form below: webpack and Vite look for the
 * comments, esbuild for an `await import()` directly inside `try`.
 */
async function loadNode() {
  try {
    const dns = await import(/* webpackIgnore: true */ /* @vite-ignore */ 'node:dns/promises')
    const http = await import(/* webpackIgnore: true */ /* @vite-ignore */ 'node:http')
    const https = await import(/* webpackIgnore: true */ /* @vite-ignore */ 'node:https')
    const net = await import(/* webpackIgnore: true */ /* @vite-ignore */ 'node:net')
    const zlib = await import(/* webpackIgnore: true */ /* @vite-ignore */ 'node:zlib')
    return {
      dns: dns.default, http: http.default, https: https.default, zlib: zlib.default,
      guard: createSsrfGuard(net.default),
    }
  } catch (err) {
    throw new Error(`fetchUrl needs Node.js: ${messageOf(err)}`)
  }
}

let nodeModules: ReturnType<typeof loadNode> | undefined

/** Ports that fetch() refuses (WHATWG "bad ports"): mail, IRC, X11 and so on. */
const BAD_PORTS = new Set([
  1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109,
  110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530,
  531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190,
  5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080,
])

/**
 * Unpacking is synchronous, so the timeout cannot interrupt it. These limits
 * keep a few hundred bytes from a hostile site from filling the memory.
 */
const MAX_BODY_MB = 32
const MAX_BODY = MAX_BODY_MB * 1024 * 1024
const MAX_CODINGS = 5

function messageOf(err: unknown): string {
  // When every address of a host fails, Node reports an AggregateError with no message.
  const { message, code } = err as { message?: string; code?: string }
  if (code === 'ERR_BUFFER_TOO_LARGE') return `response is larger than ${MAX_BODY_MB} MB`
  return message || code || String(err)
}

/** An error whose text is already meant for the user. */
class RequestError extends Error {}

/**
 * Statuses that redirect (RFC 9110 15.4). 300 has no single target, 304 answers a
 * conditional request and 305/306 are deprecated: they are returned as they are.
 */
export const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])

export interface GetOptions {
  /** Stop the single GET as soon as the server responds. */
  headersOnly?: boolean
  headers: Record<string, string>
  signal: AbortSignal
  /** Start of the error message when the target is off limits. */
  blocked: string
}

export interface GetResult {
  status: number
  location: string | undefined
  /** Decoded body; empty for a redirect. */
  body: string
}

export interface GetBytesResult {
  status: number
  location: string | undefined
  /** Raw decoded body; empty for a redirect. */
  body: Buffer
}

export async function getPublic(url: URL, options: GetOptions): Promise<GetResult> {
  const res = await getPublicBytes(url, options)
  return { status: res.status, location: res.location, body: new TextDecoder().decode(res.body) }
}

/** Same SSRF-safe GET as `getPublic`, returning the body as bytes (tarballs, wheels). */
export async function getPublicBytes(url: URL, { headers, signal, blocked, headersOnly }: GetOptions): Promise<GetBytesResult> {
  const { dns, http, https, zlib, guard } = await (nodeModules ??= loadNode())
  const { hostname } = url

  if (guard.isBlockedHost(hostname)) throw new Error(`${blocked}: ${hostname} is a private/metadata address`)
  if (BAD_PORTS.has(Number(url.port))) throw new Error(`Blocked port: ${url.port}`)
  if (url.username || url.password) throw new Error(`URLs with credentials are not supported: ${hostname}`)

  async function resolvePublic(host: string, hints: number | undefined) {
    const answers = await dns.lookup(host, { all: true, hints }).catch((err: unknown) => {
      throw new RequestError(`DNS lookup failed for ${hostname}: ${messageOf(err)}`)
    })
    if (answers.length === 0) throw new RequestError(`DNS lookup failed for ${hostname}: no addresses`)
    // The address itself is left out: callers may show this message to strangers.
    if (answers.some(answer => guard.isBlockedAddress(answer.address))) {
      throw new RequestError(`${blocked}: ${hostname} resolves to a private/metadata address`)
    }
    return answers
  }

  const lookup: LookupFunction = (host, options, done) => {
    resolvePublic(host, options.hints).then(
      answers => options.all ? done(null, answers) : done(null, answers[0].address, answers[0].family),
      err => done(err, '', 0),
    )
  }

  try {
    const res = await new Promise<IncomingMessage>((resolve, reject) => {
      // agent: false opens a new connection. A pooled one would skip `lookup`.
      const options = { headers: { ...headers, 'Accept-Encoding': 'gzip, deflate, br' }, signal, agent: false, lookup }
      const { request } = url.protocol === 'https:' ? https : http
      request(url, options, resolve)
        .on('error', reject)
        // A 101 reply closes the connection without an 'error' or a response.
        .on('close', () => reject(new Error('connection closed without a response')))
        .end()
    })
    const status = res.statusCode ?? 0
    const { location, 'content-encoding': encoding = '' } = res.headers

    if (headersOnly || REDIRECT_STATUSES.has(status)) {
      res.destroy()
      // Node reads headers as Latin-1; a Location may hold raw UTF-8.
      return { status, location: location && Buffer.from(location, 'latin1').toString('utf8'), body: Buffer.alloc(0) }
    }

    const codings = encoding.toLowerCase().split(',').map(c => c.trim()).reverse()
    if (codings.length > MAX_CODINGS) {
      res.destroy()
      throw new Error(`response has more than ${MAX_CODINGS} layers of compression`)
    }

    const chunks: Buffer[] = []
    let received = 0
    for await (const chunk of res) {
      received += chunk.length
      // Leaving the loop by throwing also closes the connection.
      if (received > MAX_BODY) throw Object.assign(new Error(), { code: 'ERR_BUFFER_TOO_LARGE' })
      chunks.push(chunk)
    }
    let body: Buffer = Buffer.concat(chunks)

    const limit = { maxOutputLength: MAX_BODY }
    // Z_SYNC_FLUSH: accept a stream that was cut short, as browsers do.
    const lenient = { ...limit, finishFlush: zlib.constants.Z_SYNC_FLUSH }
    for (const coding of codings) {
      if (body.length === 0) break
      if (coding === 'gzip' || coding === 'x-gzip') body = zlib.gunzipSync(body, lenient)
      else if (coding === 'br') body = zlib.brotliDecompressSync(body, limit)
      else if (coding === 'deflate') {
        // Some servers send raw deflate without the zlib header (low nibble 8).
        body = (body[0] & 0x0f) === 8 ? zlib.inflateSync(body, lenient) : zlib.inflateRawSync(body, lenient)
      }
    }
    return { status, location, body }
  } catch (err) {
    if (err instanceof RequestError) throw new Error(err.message)
    throw new Error(`Request to ${hostname} failed: ${messageOf(err)}`)
  }
}
