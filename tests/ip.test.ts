import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  CidrSet,
  hasForwardingHeader,
  ipKey,
  isCdnEdge,
  isShared,
  isSharedAddress,
  parseIp,
  parseRemoteAddress,
  resolveClient,
  type IpConfig,
} from '../src/ip.js'
import { CDN_EDGE_RANGES } from '../src/cdn-ranges.js'
import { QuarantineTable } from '../src/state.js'

const config = (partial: Partial<IpConfig> = {}): IpConfig => ({
  source: null,
  proxyHops: null,
  proxyCidrs: null,
  invalid: false,
  directlyExposed: false,
  ...partial,
})
const cidrs = (...entries: string[]) => CidrSet.parse(entries).set
const resolve = (headers: Record<string, string>, peer: string | undefined, partial: Partial<IpConfig> = {}) =>
  resolveClient(new Headers(headers), peer, config(partial))
/** The key when verified, otherwise the reason. */
const who = (...args: Parameters<typeof resolve>) => {
  const client = resolve(...args)
  return client.verified ? client.key : client.reason
}
const key = (text: string) => {
  const bytes = parseIp(text)
  return bytes && ipKey(bytes)
}

test('every spelling of an address parses to one key, and IPv6 is keyed by /64', () => {
  // IPv4: bare, with a port, and IPv4-mapped IPv6 are the same address.
  for (const text of ['198.51.100.7', ' 198.51.100.7 ', '198.51.100.7:443', '::ffff:198.51.100.7', '::FFFF:c633:6407', '[::ffff:198.51.100.7]:8080']) {
    assert.equal(key(text), '198.51.100.7', text)
  }
  // IPv6: case, leading zeros, compression, brackets, ports, zone ids and the host part all collapse.
  const spellings = [
    '2001:db8:1:2::1', '2001:DB8:1:2::1', '2001:0db8:0001:0002:0000:0000:0000:0001', '2001:db8:1:2:0:0:0:1',
    '[2001:db8:1:2::1]', '[2001:db8:1:2::1]:443', '2001:db8:1:2::1%eth0', '2001:db8:1:2:ffff:ffff:ffff:ffff',
    '2001:db8:1:2:aaaa:bbbb:cccc:dddd', '2001:db8:1:2::',
  ]
  for (const text of spellings) assert.equal(key(text), '2001:db8:1:2::/64', text)
  assert.equal(key('2001:db8:1:3::1'), '2001:db8:1:3::/64')
  // RFC 5952: longest zero run, first on a tie, never a single group.
  assert.equal(key('2001:0:0:1::5'), '2001:0:0:1::/64')
  assert.equal(key('2001:db8:0:1::5'), '2001:db8:0:1::/64')
  assert.equal(key('2001:db8::5'), '2001:db8::/64')
  assert.equal(key('::1'), '::/64')

  for (const junk of [
    '', 'x', 'unknown', '1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4', '1.2.3.4:', '1.2.3.4:99999x', '[1.2.3.4]',
    ':::', '1::2::3', '2001:db8', '2001:db8:1:2:3:4:5:6:7', 'g::1', '[::1', '::1]', '2001:db8::1%', '1.2.3.4, 5.6.7.8',
    '12345::', '::ffff:1.2.3', 'a'.repeat(80),
  ]) {
    assert.equal(parseIp(junk), null, JSON.stringify(junk))
  }
  assert.equal(parseIp(null), null)
  assert.equal(parseIp(undefined), null)

  // What the control plane reports is normalised to the same keys.
  const remote = (ref: string) => {
    const bytes = parseRemoteAddress(ref)
    return bytes && ipKey(bytes)
  }
  assert.equal(remote('198.51.100.7'), '198.51.100.7')
  assert.equal(remote('198.51.100.7/32'), '198.51.100.7')
  assert.equal(remote('::ffff:198.51.100.7'), '198.51.100.7')
  assert.equal(remote('2001:0DB8:1:2:9::1'), '2001:db8:1:2::/64')
  assert.equal(remote('2001:db8:1:2::/64'), '2001:db8:1:2::/64')
  assert.equal(remote('2001:db8:1:2:8000::/65'), '2001:db8:1:2::/64')
  assert.equal(remote('2001:db8:1:2::9/128'), '2001:db8:1:2::/64')
  // Anything broader than one subscriber is refused, not rounded.
  for (const broad of ['198.51.100.0/24', '198.51.100.7/31', '0.0.0.0/0', '2001:db8:1::/48', '2001:db8:1:2::/63', '::/0', '2001:db8::/x', '2001:db8::/129']) {
    assert.equal(remote(broad), null, broad)
  }
})

test('shared and CDN addresses are recognised; CIDR lists validate their entries', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.1.1', '100.64.0.1', '100.127.255.255', '0.0.0.0', '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', '::ffff:10.0.0.1']) {
    assert.equal(isSharedAddress(parseIp(ip)!), true, ip)
  }
  for (const ip of ['8.8.8.8', '172.15.0.1', '172.32.0.1', '100.63.0.1', '100.128.0.1', '192.167.1.1', '2001:db8::1', 'fec0::1', '2606:4700::1']) {
    assert.equal(isSharedAddress(parseIp(ip)!), false, ip)
  }
  assert.equal(isShared('not an address'), true)
  assert.equal(isShared('198.51.100.1'), false)

  // Every embedded CDN list must carry both IPv4 and IPv6 ranges, and every entry must match isCdnEdge.
  for (const [provider, list] of Object.entries(CDN_EDGE_RANGES)) {
    const cidrs = list.split(' ')
    const v4 = cidrs.filter((c) => !c.includes(':'))
    const v6 = cidrs.filter((c) => c.includes(':'))
    assert.ok(v4.length > 0, `${provider} must include IPv4 ranges`)
    assert.ok(v6.length > 0, `${provider} must include IPv6 ranges`)
    for (const cidr of cidrs) {
      const base = parseIp(cidr.slice(0, cidr.indexOf('/')))
      assert.ok(base, cidr)
      assert.equal(isCdnEdge(base), true, cidr)
    }
  }
  for (const ip of ['173.245.48.1', '172.71.0.5', '2606:4700::1111', '151.101.1.1']) assert.equal(isCdnEdge(parseIp(ip)!), true, ip)
  for (const ip of ['198.51.100.1', '203.0.113.9', '8.8.8.8', '2001:db8::1', '127.0.0.1']) assert.equal(isCdnEdge(parseIp(ip)!), false, ip)

  const { set, invalid } = CidrSet.parse(['10.0.0.0/8', '192.0.2.4', '2001:db8:aa::/48', '2001:db8:bb::1', 'nope', '10.0.0.0/33', '[::1]/128', '1.2.3.4:80', 7])
  assert.deepEqual(invalid, ['nope', '10.0.0.0/33', '[::1]/128', '1.2.3.4:80', '7'])
  assert.equal(set.contains(parseIp('10.200.1.1')!), true)
  assert.equal(set.contains(parseIp('11.0.0.1')!), false)
  assert.equal(set.contains(parseIp('192.0.2.4')!), true)
  assert.equal(set.contains(parseIp('192.0.2.5')!), false)
  assert.equal(set.contains(parseIp('2001:db8:aa:ffff::1')!), true)
  assert.equal(set.contains(parseIp('2001:db8:ab::1')!), false)
  // IPv6 is quarantined per /64, so a /128 proxy protects the /64 it sits in.
  assert.equal(set.contains(parseIp('2001:db8:bb::2')!), false)
  assert.equal(set.overlapsKey(parseIp('2001:db8:bb::2')!), true)
  assert.equal(set.overlapsKey(parseIp('2001:db8:bc::2')!), false)
})

test('with no socket peer and nothing configured, no header is believed', () => {
  const everything = {
    'x-forwarded-for': '203.0.113.9',
    'x-real-ip': '203.0.113.9',
    'cf-connecting-ip': '203.0.113.9',
    'fly-client-ip': '203.0.113.9',
    'true-client-ip': '203.0.113.9',
    'x-vercel-forwarded-for': '203.0.113.9',
    forwarded: 'for=203.0.113.9',
  }
  const client = resolve(everything, undefined)
  assert.deepEqual(client, { verified: false, key: '', bytes: null, reason: 'unconfigured', socketGuard: false })
  assert.equal(who({}, undefined), 'unconfigured')
  // With a peer and nothing configured, the peer is the client and headers stay claims.
  const node = resolve(everything, '198.51.100.20')
  assert.equal(node.verified && node.key, '198.51.100.20')
  assert.equal(node.socketGuard, true)
})

test('each address mode reads one source and never falls back to another header', () => {
  const spoof = { 'fly-client-ip': '203.0.113.66', 'cf-connecting-ip': '203.0.113.67', 'x-real-ip': '203.0.113.68', 'true-client-ip': '203.0.113.69' }

  // socket: headers are never read.
  assert.equal(who({ ...spoof, 'x-forwarded-for': '203.0.113.70' }, '198.51.100.20', { source: 'socket' }), '198.51.100.20')
  assert.equal(who(spoof, undefined, { source: 'socket' }), 'unresolved')

  // fly: Fly-Client-IP only. Without it there is no address, whatever else is present.
  assert.equal(who({ 'fly-client-ip': '203.0.113.5', 'x-forwarded-for': '203.0.113.70' }, undefined, { source: 'fly' }), '203.0.113.5')
  assert.equal(who({ 'cf-connecting-ip': '203.0.113.67', 'x-forwarded-for': '203.0.113.70' }, undefined, { source: 'fly' }), 'unresolved')
  assert.equal(who({ 'fly-client-ip': 'not-an-ip', 'x-forwarded-for': '203.0.113.70' }, undefined, { source: 'fly' }), 'unresolved')
  assert.equal(who({ 'fly-client-ip': '[2001:db8::42]:443' }, '172.16.0.5', { source: 'fly' }), '2001:db8::/64')
  // Reached directly from the internet, the header is whatever the client typed.
  assert.equal(who({ 'fly-client-ip': '203.0.113.5' }, '198.51.100.20', { source: 'fly' }), 'unresolved')

  // cloudflare: CF-Connecting-IP only, and only from a Cloudflare or private peer.
  assert.equal(who({ ...spoof }, undefined, { source: 'cloudflare' }), '203.0.113.67')
  assert.equal(who({ 'cf-connecting-ip': '203.0.113.67' }, '173.245.48.9', { source: 'cloudflare' }), '203.0.113.67')
  assert.equal(who({ 'cf-connecting-ip': '203.0.113.67' }, '10.0.0.3', { source: 'cloudflare' }), '203.0.113.67')
  assert.equal(who({ 'cf-connecting-ip': '203.0.113.67' }, '198.51.100.20', { source: 'cloudflare' }), 'unresolved')
  assert.equal(who({ 'fly-client-ip': '203.0.113.66', 'x-forwarded-for': '203.0.113.70' }, undefined, { source: 'cloudflare' }), 'unresolved')

  // vercel: the right-most entry of X-Vercel-Forwarded-For, which the platform appends.
  assert.equal(who({ 'x-vercel-forwarded-for': '203.0.113.99, 198.51.100.7', 'x-forwarded-for': '203.0.113.70' }, undefined, { source: 'vercel' }), '198.51.100.7')
  assert.equal(who({ 'x-forwarded-for': '203.0.113.70' }, undefined, { source: 'vercel' }), 'unresolved')
  assert.equal(who({ 'x-vercel-forwarded-for': '198.51.100.7' }, '198.51.100.20', { source: 'vercel' }), 'unresolved')

  // trustedProxies: n counts from the right; entries the client prepended are never reached.
  const xff = (value: string) => ({ ...spoof, 'x-forwarded-for': value })
  assert.equal(who(xff('203.0.113.99, 198.51.100.7'), undefined, { proxyHops: 1 }), '198.51.100.7')
  assert.equal(who(xff('203.0.113.99, 198.51.100.7, 10.0.0.2'), undefined, { proxyHops: 2 }), '198.51.100.7')
  assert.equal(who(xff('198.51.100.7'), undefined, { proxyHops: 2 }), 'unresolved')
  assert.equal(who(spoof, undefined, { proxyHops: 1 }), 'unresolved')
  assert.equal(who(xff('198.51.100.7, garbage'), undefined, { proxyHops: 1 }), 'unresolved')
  // 0: the socket peer is the client. On a runtime without one that cannot be honoured.
  assert.equal(who(xff('203.0.113.99'), '198.51.100.20', { proxyHops: 0, directlyExposed: true }), '198.51.100.20')
  assert.equal(who(xff('203.0.113.99'), undefined, { proxyHops: 0, directlyExposed: true }), 'unresolved')

  // trustedProxies: CIDRs. Walk back from the peer through listed hops only.
  const proxies = { proxyCidrs: cidrs('10.0.0.0/8', '192.0.2.0/24', '2001:db8:ffff::/48') }
  assert.equal(who(xff('203.0.113.99, 198.51.100.7, 192.0.2.10'), '10.0.0.2', proxies), '198.51.100.7')
  assert.equal(who(xff('198.51.100.7, 2001:db8:ffff::5'), '10.0.0.2', proxies), '198.51.100.7')
  // A peer outside the list is the client, and its headers are ignored.
  assert.equal(who(xff('203.0.113.99'), '198.51.100.20', proxies), '198.51.100.20')
  // Only proxies in the chain, an unparseable hop, or no header: nothing is guessed.
  assert.equal(who(xff('10.0.0.9, 192.0.2.10'), '10.0.0.2', proxies), 'unresolved')
  assert.equal(who(xff('198.51.100.7, unknown, 192.0.2.10'), '10.0.0.2', proxies), 'unresolved')
  assert.equal(who(spoof, '10.0.0.2', proxies), 'unresolved')
  // No peer (fetch runtime): start at the right-most entry.
  assert.equal(who(xff('203.0.113.99, 198.51.100.7, 192.0.2.10'), undefined, proxies), '198.51.100.7')

  // A configuration that could not be understood verifies nothing, peer included.
  assert.equal(who(xff('198.51.100.7'), '198.51.100.20', { invalid: true, proxyHops: 1 }), 'unresolved')
})

test('a peer that relays forwarding headers is flagged so it is never quarantined in socket mode', () => {
  for (const name of ['x-forwarded-for', 'forwarded', 'x-real-ip', 'cf-connecting-ip', 'fly-client-ip', 'true-client-ip', 'x-vercel-forwarded-for', 'via']) {
    assert.equal(hasForwardingHeader(new Headers({ [name]: 'x' })), true, name)
  }
  assert.equal(hasForwardingHeader(new Headers({ 'user-agent': 'x', host: 'a' })), false)

  // Default and explicit socket mode carry the guard; trustedProxies: 0 lifts it.
  assert.equal(resolve({}, '198.51.100.20').socketGuard, true)
  assert.equal(resolve({}, '198.51.100.20', { source: 'socket' }).socketGuard, true)
  assert.equal(resolve({}, '198.51.100.20', { source: 'socket', proxyHops: 0, directlyExposed: true }).socketGuard, false)
  assert.equal(resolve({}, '198.51.100.20', { proxyHops: 0, directlyExposed: true }).socketGuard, false)
  // Header modes name the client, not the peer, so there is nothing to guard.
  assert.equal(resolve({ 'cf-connecting-ip': '203.0.113.5' }, '173.245.48.9', { source: 'cloudflare' }).socketGuard, false)
})

test('the quarantine table evicts expired entries first, then the least recently matched', () => {
  const now = Date.now()
  const table = new QuarantineTable(4)
  assert.equal(table.set('active', now + 60_000), true)
  table.set('expired', now - 1)
  table.set('idle-1', now + 60_000)
  table.set('idle-2', now + 60_000)
  assert.equal(table.size, 4)

  // Full. The expired entry goes first, and nothing live is lost.
  table.set('new-1', now + 60_000)
  assert.equal(table.evictions, 0)
  assert.deepEqual(['active', 'idle-1', 'idle-2', 'new-1'].map((k) => table.has(k)), [true, true, true, true])

  // "active" keeps matching requests; a flood of new entries pushes out the idle ones instead.
  for (let i = 0; i < 3; i++) {
    assert.equal(table.has('active'), true)
    table.set(`flood-${i}`, now + 60_000)
  }
  assert.equal(table.has('active'), true)
  assert.equal(table.size, 4)
  assert.equal(table.evictions, 3)
  assert.equal(table.has('idle-1'), false)

  // Re-adding never shortens an entry, and reports that it was already there.
  const long = new QuarantineTable(4)
  long.set('k', now + 600_000)
  assert.equal(long.set('k', now + 1000), false)
  long.set('gone', now - 5)
  assert.equal(long.has('gone'), false)
  assert.equal(long.set('gone', now + 1000), true)
  assert.equal(long.delete('k'), true)
  assert.equal(long.has('k'), false)

  // The default holds 50,000 addresses.
  const full = new QuarantineTable()
  for (let i = 0; i < 50_000; i++) full.set(`k${i}`, now + 60_000)
  assert.equal(full.size, 50_000)
  assert.equal(full.evictions, 0)
  assert.equal(full.has('k0'), true)
  full.set('one-more', now + 60_000)
  assert.equal(full.size, 50_000)
  assert.equal(full.evictions, 1)
  // k0 was just matched, so the entry evicted was the oldest idle one.
  assert.equal(full.has('k0'), true)
  assert.equal(full.has('k1'), false)
})
