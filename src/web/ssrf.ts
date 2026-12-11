/**
 * ultraprobe — SSRF guard: which hosts a URL scan may connect to
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import dns from 'node:dns/promises'
import { BlockList, isIP } from 'node:net'

const BLOCKED_HOSTS = new Set([
  'localhost',
  'metadata.google.internal',
  'metadata.azure.com',
])

const BLOCKED_V4 = new BlockList()
for (const [network, prefix] of [
  ['0.0.0.0', 8],       // "this network"; 0.0.0.0 reaches localhost on many systems
  ['10.0.0.0', 8],      // private
  ['100.64.0.0', 10],   // carrier-grade NAT, also some cloud metadata services
  ['127.0.0.0', 8],     // loopback
  ['169.254.0.0', 16],  // link-local, cloud metadata
  ['172.16.0.0', 12],   // private
  ['192.0.0.0', 24],    // IETF protocol assignments
  ['192.168.0.0', 16],  // private
  ['224.0.0.0', 4],     // multicast
  ['240.0.0.0', 4],     // reserved, broadcast
] as const) BLOCKED_V4.addSubnet(network, prefix, 'ipv4')
// 198.18.0.0/15 (benchmarking) is left out on purpose: local proxies that use
// "fake IP" DNS answer every public hostname from that range.

const BLOCKED_V6 = new BlockList()
for (const [network, prefix] of [
  ['::', 96],           // unspecified, loopback (::1), IPv4-compatible
  ['64:ff9b:1::', 48],  // local-use NAT64
  ['fc00::', 7],        // unique local
  ['fe80::', 10],       // link-local
  ['fec0::', 10],       // site-local (deprecated)
  ['ff00::', 8],        // multicast
] as const) BLOCKED_V6.addSubnet(network, prefix, 'ipv6')

/** The eight 16-bit groups of an IPv6 address. */
function ipv6Groups(address: string): number[] {
  // The URL parser gives one canonical form: lowercase hex, no dotted tail.
  const canonical = new URL(`http://[${address}]/`).hostname.slice(1, -1)
  const [head, tail] = canonical.split('::').map(part => part ? part.split(':') : [])
  const groups = tail ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail] : head
  return groups.map(group => parseInt(group, 16))
}

/** The IPv4 address that an IPv6 address would actually reach, if it wraps one. */
function embeddedIPv4(groups: number[]): string | null {
  const dotted = (hi: number, lo: number) => [hi >> 8, hi & 255, lo >> 8, lo & 255].join('.')
  const startsWith = (...prefix: number[]) => prefix.every((group, i) => groups[i] === group)

  if (startsWith(0, 0, 0, 0, 0, 0xffff)) return dotted(groups[6], groups[7])       // ::ffff:a.b.c.d
  if (startsWith(0x64, 0xff9b, 0, 0, 0, 0)) return dotted(groups[6], groups[7])    // NAT64
  if (startsWith(0x2002)) return dotted(groups[1], groups[2])                      // 6to4
  return null
}

function isBlockedAddress(address: string): boolean {
  if (isIP(address) === 4) return BLOCKED_V4.check(address, 'ipv4')
  const bare = address.split('%')[0]  // drop a zone id such as fe80::1%eth0
  const v4 = embeddedIPv4(ipv6Groups(bare))
  return v4 !== null ? BLOCKED_V4.check(v4, 'ipv4') : BLOCKED_V6.check(bare, 'ipv6')
}

async function resolveAll(host: string): Promise<string[]> {
  let addresses: string[]
  try {
    addresses = (await dns.lookup(host, { all: true })).map(entry => entry.address)
  } catch (err) {
    throw new Error(`DNS lookup failed for ${host}: ${err instanceof Error ? err.message : String(err)}`)
  }
  if (addresses.length === 0) throw new Error(`DNS lookup failed for ${host}: no addresses`)
  return addresses
}

/**
 * Throws unless every address behind `hostname` (as found in `URL.hostname`)
 * is public. Call it before each request, redirects included.
 *
 * Known limit: fetch() resolves the name again when it connects, so a server
 * that changes its DNS answer between the two lookups (DNS rebinding) is not
 * stopped here. Services that scan URLs supplied by strangers should also
 * restrict egress at the network level.
 */
export async function assertPublicHost(hostname: string, context = 'SSRF blocked'): Promise<void> {
  // IPv6 hostnames come bracketed ("[::1]"); names may carry a trailing dot.
  const host = hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '')

  if (BLOCKED_HOSTS.has(host) || host.endsWith('.localhost')) {
    throw new Error(`${context}: ${hostname} is a private/metadata address`)
  }
  if (isIP(host)) {
    if (isBlockedAddress(host)) throw new Error(`${context}: ${hostname} is a private/metadata address`)
    return
  }
  const blocked = (await resolveAll(host)).find(isBlockedAddress)
  if (blocked) {
    throw new Error(`${context}: ${hostname} resolves to ${blocked}, a private/metadata address`)
  }
}
