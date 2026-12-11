/**
 * ultraprobe — SSRF guard: which hosts and addresses a URL scan may connect to
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

const BLOCKED_HOSTS = new Set([
  'localhost',
  'metadata.google.internal',
  'metadata.azure.com',
])

const BLOCKED_V4 = [
  ['0.0.0.0', 8],         // "this network"; 0.0.0.0 reaches localhost on many systems
  ['10.0.0.0', 8],        // private
  ['100.64.0.0', 10],     // carrier-grade NAT, also some cloud metadata services
  ['127.0.0.0', 8],       // loopback
  ['168.63.129.16', 32],  // Azure platform services
  ['169.254.0.0', 16],    // link-local, cloud metadata
  ['172.16.0.0', 12],     // private
  ['192.0.0.0', 24],      // IETF protocol assignments
  ['192.168.0.0', 16],    // private
  ['224.0.0.0', 4],       // multicast
  ['240.0.0.0', 4],       // reserved, broadcast
] as const
// 198.18.0.0/15 (benchmarking) is left out on purpose: local proxies that use
// "fake IP" DNS answer every public hostname from that range.

const BLOCKED_V6 = [
  ['::', 96],             // unspecified, loopback (::1), IPv4-compatible
  ['::ffff:0:0:0', 96],   // IPv4-translated
  ['64:ff9b:1::', 48],    // local-use NAT64
  ['2001::', 32],         // Teredo
  ['fc00::', 7],          // unique local
  ['fe80::', 10],         // link-local
  ['fec0::', 10],         // site-local (deprecated)
  ['ff00::', 8],          // multicast
] as const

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

export interface SsrfGuard {
  /** Is this IP address private, local, or otherwise off limits? */
  isBlockedAddress(address: string): boolean
  /** Same question for `URL.hostname`, without DNS: literals and known names. */
  isBlockedHost(hostname: string): boolean
}

/** `node:net` is passed in so that this file can be bundled for any platform. */
export function createSsrfGuard({ BlockList, isIP }: typeof import('node:net')): SsrfGuard {
  const v4List = new BlockList()
  const v6List = new BlockList()
  for (const [network, prefix] of BLOCKED_V4) v4List.addSubnet(network, prefix, 'ipv4')
  for (const [network, prefix] of BLOCKED_V6) v6List.addSubnet(network, prefix, 'ipv6')

  function isBlockedAddress(address: string): boolean {
    if (isIP(address) === 4) return v4List.check(address, 'ipv4')
    const bare = address.split('%')[0]  // drop a zone id such as fe80::1%eth0
    const v4 = embeddedIPv4(ipv6Groups(bare))
    return v4 !== null ? v4List.check(v4, 'ipv4') : v6List.check(bare, 'ipv6')
  }

  function isBlockedHost(hostname: string): boolean {
    // IPv6 hostnames come bracketed ("[::1]"); names may carry a trailing dot.
    const host = hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '')
    if (isIP(host)) return isBlockedAddress(host)
    return BLOCKED_HOSTS.has(host) || host.endsWith('.localhost')
  }

  return { isBlockedAddress, isBlockedHost }
}
