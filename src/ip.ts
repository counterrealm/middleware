import { CDN_EDGE_RANGES } from './cdn-ranges.js'
import type { HeaderReader } from './crypto.js'

// ------------------------------------------------------------------ parsing

/** 4 bytes for IPv4, 16 for IPv6. IPv4-mapped IPv6 is returned as IPv4. */
export type IpBytes = Uint8Array

function parseV4(text: string): IpBytes | null {
  const parts = text.split('.')
  if (parts.length !== 4) return null
  const out = new Uint8Array(4)
  for (let i = 0; i < 4; i++) {
    const part = parts[i]!
    // No leading zeros: some parsers read them as octal, so the value is ambiguous.
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null
    const value = Number(part)
    if (value > 255) return null
    out[i] = value
  }
  return out
}

function parseV6(text: string): IpBytes | null {
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(text)) return null
  const halves = text.split('::')
  if (halves.length > 2) return null
  const groupsOf = (part: string, allowV4Tail: boolean): number[] | null => {
    if (part === '') return []
    const pieces = part.split(':')
    const out: number[] = []
    for (let i = 0; i < pieces.length; i++) {
      const piece = pieces[i]!
      if (piece.includes('.')) {
        if (!allowV4Tail || i !== pieces.length - 1) return null
        const v4 = parseV4(piece)
        if (!v4) return null
        out.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!)
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(piece)) return null
        out.push(parseInt(piece, 16))
      }
    }
    return out
  }
  const compressed = halves.length === 2
  const head = groupsOf(halves[0]!, !compressed)
  const tail = compressed ? groupsOf(halves[1]!, true) : []
  if (!head || !tail) return null
  const count = head.length + tail.length
  if (compressed ? count > 7 : count !== 8) return null
  const groups = [...head, ...new Array<number>(8 - count).fill(0), ...tail]
  const out = new Uint8Array(16)
  for (let i = 0; i < 8; i++) {
    out[i * 2] = groups[i]! >> 8
    out[i * 2 + 1] = groups[i]! & 0xff
  }
  return out
}

/**
 * Parses an address as it appears in a socket or a forwarding header:
 * `1.2.3.4`, `1.2.3.4:443`, `2001:db8::1`, `[2001:db8::1]`, `[2001:db8::1]:443`,
 * `fe80::1%eth0`, `::ffff:1.2.3.4`. Null for anything else.
 */
export function parseIp(value: string | null | undefined): IpBytes | null {
  let text = (value ?? '').trim()
  if (text.length < 2 || text.length > 64) return null
  let bracketed = false
  if (text.startsWith('[')) {
    const match = /^\[([^\]]+)\](?::\d{1,5})?$/.exec(text)
    if (!match) return null
    text = match[1]!
    bracketed = true
  }
  if (!text.includes(':')) return bracketed ? null : parseV4(text)
  if (!bracketed && text.includes('.') && text.indexOf(':') === text.lastIndexOf(':')) {
    const match = /^([\d.]+):\d{1,5}$/.exec(text)
    return match ? parseV4(match[1]!) : null
  }
  const zone = text.indexOf('%')
  if (zone >= 0) {
    if (!/^%[\w.-]{1,32}$/.test(text.slice(zone))) return null
    text = text.slice(0, zone)
  }
  const v6 = parseV6(text)
  if (!v6) return null
  let mapped = v6[10] === 0xff && v6[11] === 0xff
  for (let i = 0; mapped && i < 10; i++) mapped = v6[i] === 0
  return mapped ? v6.slice(12) : v6
}

function formatV6(bytes: IpBytes): string {
  const groups: number[] = []
  for (let i = 0; i < 16; i += 2) groups.push((bytes[i]! << 8) | bytes[i + 1]!)
  // RFC 5952: compress the longest run of two or more zero groups, the first on a tie.
  let bestStart = -1
  let bestLength = 1
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++
      continue
    }
    let end = i
    while (end < 8 && groups[end] === 0) end++
    if (end - i > bestLength) {
      bestStart = i
      bestLength = end - i
    }
    i = end
  }
  const hex = (from: number, to: number) => groups.slice(from, to).map((g) => g.toString(16)).join(':')
  return bestStart < 0 ? hex(0, 8) : `${hex(0, bestStart)}::${hex(bestStart + bestLength, 8)}`
}

/**
 * The string an address is known by everywhere: in the quarantine table, the
 * velocity tracker, hive hashes and everything sent upstream. IPv4 is the
 * address itself. IPv6 is the /64 network in canonical compressed form with a
 * `/64` suffix (`2001:db8:1::/64`), because one subscriber owns a whole /64.
 */
export function ipKey(bytes: IpBytes): string {
  if (bytes.length === 4) return bytes.join('.')
  const network = new Uint8Array(16)
  network.set(bytes.subarray(0, 8))
  return `${formatV6(network)}/64`
}

/**
 * Normalises an address reported by the control plane (`quarantined_ips`,
 * `released_ips`) to a local key. A bare address or a /32 for IPv4; a bare
 * address or any prefix of /64 or longer for IPv6. Broader ranges are refused:
 * the middleware contains single subscribers, not networks.
 */
export function parseRemoteAddress(ref: string): IpBytes | null {
  const slash = ref.indexOf('/')
  if (slash < 0) return parseIp(ref)
  const prefix = ref.slice(slash + 1)
  if (!/^\d{1,3}$/.test(prefix)) return null
  const bits = Number(prefix)
  const hadColon = ref.includes(':')
  const bytes = parseIp(ref.slice(0, slash))
  if (!bytes) return null
  if (bytes.length === 4) return (hadColon ? bits === 128 : bits === 32) ? bytes : null
  return bits >= 64 && bits <= 128 ? bytes : null
}

// ------------------------------------------------------------ classification

/**
 * Loopback, private, link-local, carrier-grade NAT and unspecified addresses.
 * They usually mean "our own proxy" or "many people at once", so they are never
 * quarantined: doing so could lock out every user together.
 */
export function isSharedAddress(bytes: IpBytes): boolean {
  if (bytes.length === 4) {
    const [a, b] = [bytes[0]!, bytes[1]!]
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    )
  }
  if ((bytes[0]! & 0xfe) === 0xfc) return true // fc00::/7 unique local
  if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0x80) return true // fe80::/10 link-local
  // ::/64 holds the loopback and unspecified addresses, and quarantine works per /64.
  for (let i = 0; i < 8; i++) if (bytes[i] !== 0) return false
  return true
}

/** `isSharedAddress` for a key or address in text form; unparseable counts as shared. */
export function isShared(ip: string): boolean {
  const bytes = parseRemoteAddress(ip)
  return !bytes || isSharedAddress(bytes)
}

// --------------------------------------------------------------------- CIDRs

interface Cidr {
  bytes: IpBytes
  bits: number
}

function parseCidr(text: string): Cidr | null {
  const trimmed = text.trim()
  const slash = trimmed.indexOf('/')
  const address = slash < 0 ? trimmed : trimmed.slice(0, slash)
  // A CIDR names a network, so the forms a header may carry (ports, brackets, zones) are refused.
  if (!/^[0-9a-fA-F:.]+$/.test(address)) return null
  const bytes = address.includes(':') ? parseV6(address) : parseV4(address)
  if (!bytes) return null
  const width = bytes.length * 8
  if (slash < 0) return { bytes, bits: width }
  const prefix = trimmed.slice(slash + 1)
  if (!/^\d{1,3}$/.test(prefix) || Number(prefix) > width) return null
  return { bytes, bits: Number(prefix) }
}

function prefixEqual(a: IpBytes, b: IpBytes, bits: number): boolean {
  const whole = bits >> 3
  for (let i = 0; i < whole; i++) if (a[i] !== b[i]) return false
  const rest = bits & 7
  if (rest === 0) return true
  const mask = (0xff << (8 - rest)) & 0xff
  return (a[whole]! & mask) === (b[whole]! & mask)
}

/** A list of networks with a zero-dependency matcher. */
export class CidrSet {
  private readonly v4: Cidr[] = []
  private readonly v6: Cidr[] = []

  /** `invalid` lists the entries that are not CIDRs; they are left out of the set. */
  static parse(entries: readonly unknown[]): { set: CidrSet; invalid: string[] } {
    const set = new CidrSet()
    const invalid: string[] = []
    for (const entry of entries) {
      const cidr = typeof entry === 'string' ? parseCidr(entry) : null
      if (!cidr) invalid.push(String(entry).slice(0, 64))
      else (cidr.bytes.length === 4 ? set.v4 : set.v6).push(cidr)
    }
    return { set, invalid }
  }

  /** True when the address lies inside one of the networks. */
  contains(bytes: IpBytes): boolean {
    for (const cidr of bytes.length === 4 ? this.v4 : this.v6) {
      if (prefixEqual(cidr.bytes, bytes, cidr.bits)) return true
    }
    return false
  }

  /**
   * True when quarantining this address would also hit one of the networks.
   * IPv6 is quarantined per /64, so a /128 proxy inside that /64 counts.
   */
  overlapsKey(bytes: IpBytes): boolean {
    if (bytes.length === 4) return this.contains(bytes)
    for (const cidr of this.v6) if (prefixEqual(cidr.bytes, bytes, Math.min(cidr.bits, 64))) return true
    return false
  }
}

let cloudflareRanges: CidrSet | undefined
let cdnRanges: CidrSet | undefined

function cloudflare(): CidrSet {
  return (cloudflareRanges ??= CidrSet.parse(CDN_EDGE_RANGES.cloudflare.split(' ')).set)
}

/** Inside the embedded Cloudflare, Fastly or CloudFront edge ranges. */
export function isCdnEdge(bytes: IpBytes): boolean {
  cdnRanges ??= CidrSet.parse(Object.values(CDN_EDGE_RANGES).join(' ').split(' ')).set
  return cdnRanges.overlapsKey(bytes)
}

// ---------------------------------------------------------------- resolution

export type IpSource = 'socket' | 'cloudflare' | 'fly' | 'vercel'

export interface IpConfig {
  /** Explicit `ipSource`. Null when the operator set none. */
  source: IpSource | null
  /** `trustedProxies` given as a hop count. */
  proxyHops: number | null
  /** `trustedProxies` given as CIDRs. */
  proxyCidrs: CidrSet | null
  /** The operator's configuration could not be understood: nothing is verified. */
  invalid: boolean
  /** `trustedProxies: 0`: nothing sits in front, forwarding headers are only claims. */
  directlyExposed: boolean
}

export type Unverified = 'unconfigured' | 'unresolved'

export interface ClientAddress {
  /** False when no operator-declared source vouches for an address on this request. */
  verified: boolean
  /** '' when unverified. */
  key: string
  bytes: IpBytes | null
  /** Why the address is unverified. */
  reason?: Unverified
  /**
   * The address is the socket peer in socket mode. Such a peer is never
   * quarantined on a request that carries forwarding headers: it is probably
   * a proxy the operator did not declare.
   */
  socketGuard: boolean
}

/**
 * Any of these on a request means something in front of us is (or claims to be) a proxy.
 * Every header this file reads an address from is in the list.
 */
export const FORWARDING_HEADERS = [
  'x-forwarded-for',
  'forwarded',
  'x-real-ip',
  'cf-connecting-ip',
  'fly-client-ip',
  'true-client-ip',
  'x-vercel-forwarded-for',
  'via',
] as const

export function hasForwardingHeader(headers: HeaderReader): boolean {
  for (const name of FORWARDING_HEADERS) if (headers.get(name) !== null) return true
  return false
}

const unverified = (reason: Unverified): ClientAddress => ({
  verified: false,
  key: '',
  bytes: null,
  reason,
  socketGuard: false,
})

const verified = (bytes: IpBytes, socketGuard = false): ClientAddress => ({
  verified: true,
  key: ipKey(bytes),
  bytes,
  socketGuard,
})

function forwardedFor(headers: HeaderReader, name: string): string[] {
  const value = headers.get(name)
  return value ? value.split(',') : []
}

/**
 * Decides which address counts as the client, and whether that can be relied
 * on. Every mode reads exactly one source and never falls back to another:
 * a fallback is how a client gets to choose its own address.
 *
 * @param peerIp socket address of the direct peer; undefined on runtimes that expose none
 */
export function resolveClient(headers: HeaderReader, peerIp: string | undefined, config: IpConfig): ClientAddress {
  if (config.invalid) return unverified('unresolved')
  const peer = parseIp(peerIp)
  const fromHeader = (value: string | null | undefined) => {
    const bytes = parseIp(value)
    return bytes ? verified(bytes) : unverified('unresolved')
  }

  switch (config.source) {
    case 'socket':
      return peer ? verified(peer, !config.directlyExposed) : unverified('unresolved')
    case 'cloudflare':
      // Reached directly, the origin would see a peer that is not Cloudflare: the header is then forged.
      if (peer && !isSharedAddress(peer) && !cloudflare().contains(peer)) return unverified('unresolved')
      return fromHeader(headers.get('cf-connecting-ip'))
    case 'fly':
      if (peer && !isSharedAddress(peer)) return unverified('unresolved')
      return fromHeader(headers.get('fly-client-ip'))
    case 'vercel':
      if (peer && !isSharedAddress(peer)) return unverified('unresolved')
      return fromHeader(forwardedFor(headers, 'x-vercel-forwarded-for').at(-1))
    case null:
      break
  }

  if (config.proxyHops !== null) {
    if (config.proxyHops === 0) return peer ? verified(peer) : unverified('unresolved')
    const hops = forwardedFor(headers, 'x-forwarded-for')
    // Fewer entries than declared proxies: something is off, so nothing is guessed.
    return hops.length < config.proxyHops ? unverified('unresolved') : fromHeader(hops[hops.length - config.proxyHops])
  }

  if (config.proxyCidrs) {
    if (peer && !config.proxyCidrs.contains(peer)) return verified(peer)
    const hops = forwardedFor(headers, 'x-forwarded-for')
    for (let i = hops.length - 1; i >= 0; i--) {
      const bytes = parseIp(hops[i])
      if (!bytes) return unverified('unresolved')
      if (!config.proxyCidrs.contains(bytes)) return verified(bytes)
    }
    return unverified('unresolved')
  }

  // Nothing declared. A socket peer is still a fact; a header is only a claim.
  return peer ? verified(peer, true) : unverified('unconfigured')
}
