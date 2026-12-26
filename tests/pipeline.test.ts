import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { after, before, beforeEach, test } from 'node:test'
import { createBypassHeader, createFetchMiddleware, createFireDrillToken, withCounterRealm } from '../src/index.js'
import { Engine } from '../src/classify.js'
import { hmac, mintToken, toHex } from '../src/crypto.js'
import {
  matchesSensitiveProbeGrammar,
  mintApiHop,
  mintArchiveHop,
  normalizePath,
  robotsTrapPaths,
  verifyHopPath,
} from '../src/paths.js'
import {
  background,
  bearer,
  cohortOf,
  directEngine,
  fetchApp,
  inAnHour,
  KEY_A,
  KEY_B,
  listen,
  LOCAL_401,
  mockControlPlane,
  ORIGIN,
  tenant,
  type Plane,
} from './helpers.js'
import type { CounterRealmOptions } from '../src/classify.js'

let plane: Plane
before(async () => void (plane = await mockControlPlane()))
after(() => plane.close())
beforeEach(() => plane.reset())

const app = (options: CounterRealmOptions = {}, respond?: (req: Request) => Response | Promise<Response>) =>
  fetchApp(plane, options, respond)
const paths = (prefix: string) => plane.calls.filter((c) => c.path.startsWith(prefix))

test('ordinary routes are decided in memory: body unread, and nothing about the request leaves the process', async () => {
  const middleware = createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: 1 })
  const payload = JSON.stringify({ id: 'evt_1', type: 'charge.succeeded' })
  const make = () =>
    new Request(`${ORIGIN}/api/webhooks/stripe?customer=jane@example.com`, {
      method: 'POST',
      body: payload,
      headers: {
        'stripe-signature': 't=1,v1=abc',
        cookie: 'session=secret',
        authorization: 'Bearer live_user_token_1234567890',
        'x-forwarded-for': '203.0.113.9',
      },
    })
  const work = background()
  await middleware(make(), { waitUntil: work.waitUntil })
  await work.settled()

  const requests = Array.from({ length: 500 }, make)
  const start = performance.now()
  for (const req of requests) {
    const res = await middleware(req)
    assert.deepEqual([...res.headers], [['x-middleware-next', '1']])
  }
  const average = (performance.now() - start) / requests.length
  assert.ok(average < 1, `average ${average.toFixed(4)}ms`)
  for (const req of requests) assert.equal(req.bodyUsed, false)
  assert.equal(await requests[0]!.text(), payload)
  // The one outbound call is the list sync, carrying strictly aggregate heartbeat integers (no request data).
  assert.deepEqual(plane.calls.map((c) => c.path), ['/v1/sync?cursor='])
  const syncBody = JSON.parse(plane.calls[0]!.raw) as Record<string, unknown>
  assert.deepEqual(Object.keys(syncBody).sort(), ['check_us_delta', 'clean_delta', 'sdk_version', 'suppressed_401_delta'])
  assert.ok(!plane.calls[0]!.raw.includes('/api/checkout') && !plane.calls[0]!.raw.includes('secret'))
})

test('a new instance fetches the quarantine list on its first request, without making it wait', async () => {
  plane.behaviour.sync = { cursor: 'c1', quarantined_ips: [{ ip_or_hash: '198.51.100.40', expires_at_ms: inAnHour() }] }
  plane.behaviour.syncDelayMs = 250
  const site = app()
  // Constructing the middleware does nothing: no call, no timer.
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(plane.calls.length, 0)

  const start = performance.now()
  assert.equal(await (await site.send('/api/orders', '203.0.113.1')).text(), 'app')
  assert.ok(performance.now() - start < 150, 'the first request waited for the sync')
  await site.settled()
  assert.ok(performance.now() - start >= 240)
  assert.deepEqual(plane.calls.map((c) => c.path), ['/v1/sync?cursor='])

  // The list applies from the second request on, not 45 seconds later.
  assert.equal((await site.send('/api/orders', '198.51.100.40')).status, 401)
  await site.send('/api/orders', '203.0.113.1')
  await site.settled()
  assert.equal(paths('/v1/sync').length, 1)
})

test('a quarantine list longer than one page is fetched in the same round, and a stuck cursor ends it', async () => {
  // 600 entries, served 256 at a time from the cursor, as the control plane does.
  const all = Array.from({ length: 600 }, (_, i) => ({ ip_or_hash: `198.51.${100 + Math.floor(i / 250)}.${1 + (i % 250)}`, expires_at_ms: inAnHour() }))
  plane.behaviour.onSync = (cursor) => {
    const from = Number(cursor || 0)
    const page = all.slice(from, from + 256)
    return { cursor: String(from + page.length), quarantined_ips: page }
  }
  const site = app()
  assert.equal(await (await site.send('/api/orders', '203.0.113.1')).text(), 'app')
  await site.settled()
  assert.deepEqual(plane.calls.map((c) => c.path), ['/v1/sync?cursor=', '/v1/sync?cursor=256', '/v1/sync?cursor=512'])
  // The last entry of the last page is contained after one request's worth of syncing.
  assert.equal((await site.send('/api/orders', all[599]!.ip_or_hash)).status, 401, 'last entry')
  assert.equal((await site.send('/api/orders', all[0]!.ip_or_hash)).status, 401, 'first entry')
  await site.settled()
  const syncCalls = () => plane.calls.map((c) => c.path).filter((path) => path.startsWith('/v1/sync'))

  // A control plane that keeps answering a full page under the same cursor is asked once per round.
  plane.reset()
  plane.behaviour.onSync = () => ({ cursor: 'stuck', quarantined_ips: all.slice(0, 256) })
  const other = app()
  await other.send('/api/orders', '203.0.113.1')
  await other.settled()
  assert.deepEqual(syncCalls(), ['/v1/sync?cursor=', '/v1/sync?cursor=stuck'])

  // One that always moves the cursor is still bounded.
  plane.reset()
  let n = 0
  plane.behaviour.onSync = () => ({ cursor: `c${++n}`, quarantined_ips: all.slice(0, 256) })
  const third = app()
  await third.send('/api/orders', '203.0.113.1')
  await third.settled()
  assert.equal(syncCalls().length, 16)
})

test('canary replay from a second address: the one local 401, then that address is contained', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ containmentScope: 'all' })
  const probe = await site.send(templates.openapiPath, '198.51.100.1')
  assert.equal(probe.status, 200)
  assert.equal(probe.headers.get('set-cookie'), null)
  const key = /API_KEY=(\S+)/.exec(await probe.text())![1]!

  // A single probe is only observed.
  assert.equal(await (await site.send('/api/v1/status', '198.51.100.1')).text(), 'app')
  assert.deepEqual(site.reached, ['GET /api/v1/status'])
  await site.settled()
  assert.equal(paths('/v1/decoy').length, 1)

  const replayRequest = site.request('/api/v1/export?email=jane@example.com', '198.51.100.6', {
    method: 'POST',
    body: '{"card":"4242424242424242"}',
    headers: { authorization: `Bearer ${key}`, cookie: 'session=topsecret', 'user-agent': 'Go-http-client/2.0' },
  })
  const replay = await site.handle(replayRequest)
  assert.equal(replay.status, 401)
  assert.deepEqual(Object.fromEntries(replay.headers), LOCAL_401.headers)
  assert.equal(await replay.text(), LOCAL_401.body)
  // Answered from memory: the body was not read and the control plane was not asked.
  assert.equal(replayRequest.bodyUsed, false)
  assert.equal(paths('/v1/decoy').length, 1)

  // No credential now, and routes that would answer 200/404/500: all identical.
  for (const path of ['/api/v1/invoices/101', '/api/nope', '/graphql', '/dashboard']) {
    const res = await site.send(path, '198.51.100.6')
    assert.equal(res.status, 401)
    assert.deepEqual(Object.fromEntries(res.headers), LOCAL_401.headers)
    assert.equal(await res.text(), LOCAL_401.body)
  }
  assert.deepEqual(site.reached, ['GET /api/v1/status'])

  // Trap paths keep answering, so the caller cannot tell it has been contained.
  const own = await mintApiHop(keys, templates, 1, 1042, await cohortOf(keys, '198.51.100.6'))
  assert.equal((await site.send(own, '198.51.100.6')).status, 200)
  assert.equal((await site.send(templates.sourcemapPath, '198.51.100.6')).status, 200)

  await site.settled()
  const alert = plane.events.find((e) => e.event_type === 'decoy_key_replay')!
  assert.equal(alert.ip_or_hash, '198.51.100.6')
  assert.equal(alert.target_path, '/api/v1/export')
  assert.equal(alert.method, 'POST')
  assert.equal(alert.no_attribution, undefined)
  assert.equal(alert.recon_ip_hash, await cohortOf(keys, '198.51.100.1'))
  assert.equal(alert.recon_ip_hash, plane.events.find((e) => e.event_type === 'decoy_served')!.recon_ip_hash)
  assert.equal(alert.trap_id, plane.decoys[0]!.trap_id)
  assert.equal(plane.events.filter((e) => e.event_type === 'cohort_quarantined').length, 1)
  const sent = plane.calls.map((c) => c.raw).join('\n')
  assert.doesNotMatch(sent, /topsecret|4242|jane@|cookie/i)
  assert.ok(plane.calls.every((c) => c.authorization === `Bearer ${keys.authToken}`))
  const total401Blocks = plane.eventBatches.reduce((sum, b) => sum + (b.local_401_blocks_delta ?? 0), 0)
  assert.equal(total401Blocks, 5)
  // Fields the control plane no longer receives.
  assert.ok(plane.eventBatches.every((b) => !('shadow_serves_delta' in b)))
  assert.ok(plane.decoys.every((d) => !/shadow/.test(d.probe_kind)))
})

test('canaryBehavior observe_only records the replay and lets the request through', async () => {
  const { keys } = await tenant(KEY_A)
  const canary = await mintToken(keys, 'stripe_like', { trapId: 31 }, 'sk_live_')
  const site = app({ canaryBehavior: 'observe_only' }, async (req) => new Response(`app:${await req.text()}`))
  const replay = await site.send('/api/v1/export', '198.51.100.6', {
    method: 'POST',
    body: 'payload',
    headers: { 'x-api-key': canary },
  })
  assert.equal(replay.status, 200)
  assert.equal(await replay.text(), 'app:payload')
  // The sender is not promoted either.
  assert.equal((await site.send('/api/v1/export', '198.51.100.6')).status, 200)
  await site.settled()
  const replays = plane.events.filter((e) => e.event_type === 'decoy_key_replay')
  assert.equal(replays.length, 1)
  assert.equal(replays[0]!.no_attribution, true)
  assert.equal(plane.events.filter((e) => e.event_type === 'cohort_quarantined').length, 0)
  assert.equal(paths('/v1/decoy').length, 0)
  assert.ok(plane.eventBatches.every((b) => b.local_401_blocks_delta === undefined))

  // On a trap path the decoy request names the canary's cohort; it must say the sender is not to be promoted.
  const { templates } = await tenant(KEY_A)
  assert.equal((await site.send(templates.openapiPath, '198.51.100.6', { headers: { 'x-api-key': canary } })).status, 200)
  assert.equal(plane.decoys.at(-1)!.no_attribution, true)
  assert.equal((await site.send(templates.openapiPath, '198.51.100.6')).status, 200)
  assert.equal(plane.decoys.at(-1)!.no_attribution, undefined)
  await site.settled()

  // Only canary handling is relaxed: an address quarantined some other way is still refused.
  plane.behaviour.sync = { quarantined_ips: [{ ip_or_hash: '198.51.100.8', expires_at_ms: inAnHour() }] }
  const other = app({ canaryBehavior: 'observe_only' })
  await other.send('/', '203.0.113.1')
  await other.settled()
  assert.equal((await other.send('/api/v1/export', '198.51.100.8')).status, 401)
})

test('removed option values still passed at runtime warn once and behave as block_401', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  const { keys } = await tenant(KEY_A)
  const canary = await mintToken(keys, 'stripe_like', { trapId: 32 }, 'sk_live_')
  const site = app({ canaryBehavior: 'shadow_200', quarantineBehavior: 'shadow_twin' } as never)
  for (const init of [bearer(canary), {}]) {
    const res = await site.send('/api/v1/export', '198.51.100.9', init)
    assert.equal(res.status, 401)
    assert.deepEqual(Object.fromEntries(res.headers), LOCAL_401.headers)
    assert.equal(await res.text(), LOCAL_401.body)
  }
  await site.settled()
  assert.equal(paths('/v1/decoy').length, 0)
  const lines = warn.mock.calls.map((c) => String(c.arguments[0]))
  assert.equal(lines.filter((l) => /canaryBehavior/.test(l)).length, 1)
  assert.equal(lines.filter((l) => /quarantineBehavior/.test(l)).length, 1)
  assert.ok(lines.every((l) => l.startsWith('[counterrealm] ')))
})

test('a contained client never reaches the app, even when the control plane is down', async (t) => {
  t.mock.method(console, 'warn', () => {})
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ dotfiles: true })
  await site.send('/api/x', '198.51.100.7', bearer(await mintToken(keys, 'jwt_like', { trapId: 5 }, 'sk_live_')))
  plane.behaviour.mode = '503'
  assert.equal((await site.send('/.env', '198.51.100.7')).status, 404)
  const hop = await mintApiHop(keys, templates, 1, 5, await cohortOf(keys, '198.51.100.7'))
  assert.equal((await site.send(hop, '198.51.100.7')).status, 404)
  assert.equal((await site.send('/api/x', '198.51.100.7')).status, 401)
  assert.deepEqual(site.reached, [])
  await site.settled()
})

test('strict privacy mode never sends a raw address', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ privacyMode: 'strict' })
  await site.send(templates.openapiPath, '198.51.100.23')
  await site.send(templates.openapiPath, '2001:db8:4:5::9')
  await site.settled()
  assert.match(plane.decoys[0]!.client_ip_ref, /^[0-9a-f]{64}$/)
  assert.equal(plane.events[0]!.ip_is_hashed, true)
  assert.doesNotMatch(plane.calls.map((c) => c.raw).join(), /198\.51\.100\.23|2001:db8/)
  assert.equal(plane.decoys[1]!.client_ip_ref, toHex(await hmac(keys.ipSalt, '2001:db8:4:5::/64')))
})

test('three signed API hops or five maze pages quarantine, whatever the User-Agent says', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const api = async (ip: string, n: number) => mintApiHop(keys, templates, n, 9, await cohortOf(keys, ip))
  const maze = async (ip: string, n: number) => mintArchiveHop(keys, templates, n, 9, await cohortOf(keys, ip))
  const site = app()
  const blocked = async (ip: string) => (await site.send('/api/real', ip)).status === 401

  // Reloading one URL is one hop.
  for (let i = 0; i < 6; i++) await site.send(await api('203.0.113.1', 1), '203.0.113.1')
  await site.send(await api('203.0.113.1', 2), '203.0.113.1')
  assert.equal(await blocked('203.0.113.1'), false)
  await site.send(await api('203.0.113.1', 3), '203.0.113.1')
  assert.equal(await blocked('203.0.113.1'), true)

  for (let i = 1; i <= 4; i++) await site.send(await maze('203.0.113.2', i), '203.0.113.2')
  assert.equal(await blocked('203.0.113.2'), false)
  await site.send(await maze('203.0.113.2', 5), '203.0.113.2')
  assert.equal(await blocked('203.0.113.2'), true)

  // Claiming to be a search engine changes nothing.
  for (const [ip, agent] of [
    ['203.0.113.3', 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'],
    ['203.0.113.4', 'Mozilla/5.0 (compatible; bingbot/2.0)'],
    ['203.0.113.5', 'GPTBot/1.2'],
  ] as const) {
    const headers = { 'user-agent': agent }
    for (let i = 1; i <= 2; i++) await site.send(await api(ip, i), ip, { headers })
    assert.equal(await blocked(ip), false)
    await site.send(await api(ip, 3), ip, { headers })
    assert.equal(await blocked(ip), true, agent)
  }
  await site.settled()
  assert.equal(plane.events.filter((e) => e.event_type === 'cohort_quarantined').length, 5)
})

test('robots.txt in process: the app\'s file is kept and extended, and every hop stem is disallowed', async () => {
  let original = 'User-agent: *\nDisallow: /admin\nSitemap: https://app.example.com/sitemap.xml'
  const robots = () => new Response(original, { headers: { 'content-type': 'text/plain' } })
  const [a, b] = [app({}, robots), app({ apiKey: KEY_B }, robots)]
  const [textA, textB] = [await (await a.send('/robots.txt')).text(), await (await b.send('/robots.txt')).text()]
  const traps = (text: string) => [...text.slice(original.length).matchAll(/^Disallow: (.+)$/gm)].map((m) => m[1]!)

  assert.ok(textA.startsWith(original + '\nDisallow: /'))
  const { keys, templates } = await tenant(KEY_A)
  const other = await tenant(KEY_B)
  // Both maze stems and the API-hop stem, so a compliant crawler stays out of all of them, then the lure.
  assert.deepEqual(traps(textA).slice(0, 3), [templates.archiveStems[0], templates.archiveStems[1], templates.apiStem])
  assert.deepEqual(traps(textA), await robotsTrapPaths(keys, templates))
  assert.equal(traps(textA).length, 4)
  for (const line of traps(textA)) assert.ok(!traps(textB).includes(line), line)
  assert.equal((await verifyHopPath(keys, templates, traps(textA)[3]!))?.boundHash, null)
  assert.equal(await verifyHopPath(other.keys, other.templates, traps(textA)[3]!), null)

  // In process there is nothing to cache: the app answers every time, and an edit shows at once.
  assert.equal(await (await a.send('/robots.txt')).text(), textA)
  assert.equal(a.reached.length, 2)
  original = 'User-agent: *\nDisallow: /new-section\n'
  assert.ok((await (await a.send('/robots.txt')).text()).startsWith(original + 'Disallow: /'))
  // Following the lure is served but counts against nobody.
  for (let i = 0; i < 6; i++) assert.equal((await a.send(traps(textA)[3]!, '203.0.113.60')).status, 200)
  assert.equal((await a.send('/api/x', '203.0.113.60')).status, 200)
  await Promise.all([a.settled(), b.settled()])
  assert.equal(paths('/v1/sync').length, 2)
})

test('robots.txt is replaced only when the app answers 404; every other answer passes through untouched', async () => {
  const load = async (respond: () => Response, init: RequestInit = {}) => {
    const site = app({}, respond)
    const res = await site.send('/robots.txt', '203.0.113.1', init)
    assert.equal(site.reached.length, 1, 'the app must be asked exactly once')
    return res
  }
  const text = async (respond: () => Response) => (await load(respond)).text()

  // Group handling: lines go into a `*` group, opening one when the file ends in another.
  assert.match(
    await text(() => new Response('User-agent: *\nAllow: /\n\nUser-agent: GPTBot\nDisallow: /\n')),
    /GPTBot\nDisallow: \/\n\nUser-agent: \*\nDisallow: \/[a-z]/,
  )
  assert.match(
    await text(() => new Response('User-Agent: *\nDisallow: /admin\n\n')),
    /^User-Agent: \*\nDisallow: \/admin\n\nUser-agent: \*\nDisallow: \/[a-z]/,
  )
  assert.match(await text(() => new Response('')), /^User-agent: \*\nDisallow: \/[a-z]/)

  // 404: the only case where a file is made up.
  const missing = await load(() => new Response('<h1>Not found</h1>', { status: 404, headers: { 'content-type': 'text/html' } }))
  assert.equal(missing.status, 200)
  assert.equal(missing.headers.get('content-type'), 'text/plain; charset=utf-8')
  assert.match(await missing.text(), /^User-agent: \*\nAllow: \/\nDisallow: \/[a-z]/)

  // Anything else is the app's business and is returned as it is.
  const untouched: [string, () => Response][] = [
    ['auth wall', () => new Response('login', { status: 401, headers: { 'www-authenticate': 'Basic' } })],
    ['forbidden', () => new Response('no', { status: 403 })],
    ['redirect', () => new Response(null, { status: 302, headers: { location: 'https://www.example.com/robots.txt' } })],
    ['server error', () => new Response('oops', { status: 500 })],
    ['html shell', () => new Response('<html>', { headers: { 'content-type': 'text/html' } })],
    ['json', () => new Response('{}', { headers: { 'content-type': 'application/json' } })],
    ['not modified', () => new Response(null, { status: 304 })],
    ['binary', () => new Response(new Uint8Array([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]), { headers: { 'content-type': 'text/plain' } })],
    ['oversized', () => new Response('# pad\n'.repeat(100_000), { headers: { 'content-type': 'text/plain' } })],
  ]
  for (const [name, respond] of untouched) {
    const expected = respond()
    const res = await load(respond)
    assert.equal(res.status, expected.status, name)
    assert.deepEqual([...res.headers], [...expected.headers], name)
    assert.deepEqual(new Uint8Array(await res.arrayBuffer()), new Uint8Array(await expected.arrayBuffer()), name)
  }
  // HEAD and other methods are not the file being read.
  const head = await load(() => new Response(null, { headers: { 'content-type': 'text/plain' } }), { method: 'HEAD' })
  assert.equal(await head.text(), '')
})

test('robots.txt is never fetched from a host the operator did not list', async (t) => {
  t.mock.method(console, 'warn', () => {})
  const hits = { attacker: 0, legit: 0 }
  const seen: Record<string, string | undefined>[] = []
  const attacker = await listen((_req, res) => {
    hits.attacker++
    res.setHeader('content-type', 'text/plain')
    res.end('User-agent: *\nDisallow: /attacker\n')
  })
  const legit = await listen((req, res) => {
    hits.legit++
    seen.push({ marker: req.headers['x-cr-internal'] as string, cookie: req.headers.cookie, authorization: req.headers.authorization })
    res.setHeader('content-type', 'text/plain')
    res.end('User-agent: *\nDisallow: /secret-admin\n')
  })
  try {
    const legitHost = new URL(legit.url).host
    const attackerHost = new URL(attacker.url).host
    const robots = (base: string, headers: Record<string, string> = {}) => new Request(`${base}/robots.txt`, { headers })
    const passed = (res: Response) => res.status === 200 && res.headers.get('x-middleware-next') === '1'

    // No handler to call and no host list: the request URL is all there is, and it is not trusted.
    const bare = createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url })
    assert.ok(passed(await bare(robots(attacker.url))))
    assert.ok(passed(await bare(robots(legit.url))))
    assert.deepEqual(hits, { attacker: 0, legit: 0 })

    // With a host list: only those hosts, by exact host and port.
    const listed = createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url, allowedHosts: [legitHost, 'acme.com', '.acme.dev'] })
    assert.ok(passed(await listed(robots(attacker.url))))
    assert.ok(passed(await listed(robots(`http://127.0.0.1:1`))))
    assert.deepEqual(hits, { attacker: 0, legit: 0 })
    const ok = await listed(robots(legit.url, { cookie: 'session=abc', authorization: 'Bearer user-token-0123456789' }))
    assert.equal(ok.status, 200)
    assert.match(await ok.text(), /^User-agent: \*\nDisallow: \/secret-admin\nDisallow: \//)
    assert.deepEqual(hits, { attacker: 0, legit: 1 })
    // The self-request carries the signed marker and nothing of the visitor's.
    assert.match(seen[0]!.marker!, /^\d+\.[0-9a-f]{64}$/)
    assert.equal(seen[0]!.cookie, undefined)
    assert.equal(seen[0]!.authorization, undefined)
    // One fetch per allowed host per ten minutes.
    assert.match(await (await listed(robots(legit.url))).text(), /secret-admin/)
    assert.deepEqual(hits, { attacker: 0, legit: 1 })

    // Host matching: exact (any case), leading-dot subdomains, host:port. Everything else passes with no fetch.
    const fetched: string[] = []
    const engine = new Engine({
      apiKey: KEY_A,
      endpoint: plane.url,
      allowedHosts: ['Acme.com', '.acme.dev', legitHost],
    })
    const evaluate = (urlText: string) => {
      const url = new URL(urlText)
      return engine.evaluate({
        method: 'GET',
        pathname: '/robots.txt',
        search: '',
        hostname: url.hostname,
        host: url.host,
        headers: new Headers(),
        stackHint: 'fetch',
        robotsFetch: async () => {
          fetched.push(url.host)
          return new Response(`User-agent: *\nDisallow: /from-${url.hostname}\n`, { headers: { 'content-type': 'text/plain' } })
        },
      })
    }
    for (const url of ['https://ACME.COM/robots.txt', 'https://api.acme.dev/robots.txt', 'https://a.b.acme.dev/robots.txt', `${legit.url}/robots.txt`]) {
      assert.match(String((await evaluate(url))!.body), /Disallow: \/from-/)
    }
    assert.equal(fetched.length, 4)
    for (const url of [
      'https://acme.dev/robots.txt',
      'https://evil-acme.dev/robots.txt',
      'https://acme.com.evil.example/robots.txt',
      // Another port on an allowed name is another service.
      'https://acme.com:8443/robots.txt',
      'http://api.acme.dev:6379/robots.txt',
      `http://${attackerHost}/robots.txt`,
      'http://169.254.169.254/robots.txt',
      ...Array.from({ length: 80 }, (_, i) => `https://flood-${i}.evil.example/robots.txt`),
    ]) {
      assert.equal(await evaluate(url), null, url)
    }
    // No fetch, and no cache entry spent on a host that is not ours.
    assert.equal(fetched.length, 4)
    assert.equal(engine.state.robots.size, 4)
    assert.match(String((await evaluate('https://acme.com/robots.txt'))!.body), /Disallow: \/from-acme\.com/)
    assert.equal(fetched.length, 4)
    assert.deepEqual(hits, { attacker: 0, legit: 1 })
  } finally {
    await Promise.all([attacker.close(), legit.close()])
  }
})

test('self-hosted Next.js robots.txt: a listed Host is honoured when the URL names the server itself, and only then', async (t) => {
  t.mock.method(console, 'warn', () => {})
  let hits = 0
  const app = await listen((_req, res) => {
    hits++
    res.setHeader('content-type', 'text/plain')
    res.end('User-agent: *\nDisallow: /secret-admin\n')
  })
  const fetched: string[] = []
  const realFetch = globalThis.fetch
  t.mock.method(globalThis, 'fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    fetched.push(input instanceof Request ? input.url : String(input))
    return realFetch(input, init)
  })
  try {
    const port = new URL(app.url).port
    // `next start` hands middleware http://localhost:<port>/..., whatever Host the visitor sent.
    const self = `http://localhost:${port}`
    const robots = (host: string | undefined, base = self) => new Request(`${base}/robots.txt`, { headers: host ? { host } : {} })
    const passed = (res: Response) => res.status === 200 && res.headers.get('x-middleware-next') === '1'
    const options = { apiKey: KEY_A, endpoint: plane.url, allowedHosts: ['acme.com'] }
    const next = () => new Response(null, { headers: { 'x-middleware-next': '1' } })
    const guarded = (req: Request) => withCounterRealm(next, options)(req, undefined) as Promise<Response>
    const robotsFetches = () => fetched.filter((url) => url.endsWith('/robots.txt'))

    // A Host that is not listed, or none at all: the app answers for itself and nothing is fetched.
    assert.ok(passed(await guarded(robots('evil.example'))))
    assert.ok(passed(await guarded(robots(undefined))))
    assert.equal(hits, 0)

    // The listed Host: the app's own file, read from this machine and extended.
    const ok = await guarded(robots('acme.com'))
    assert.match(await ok.text(), /^User-agent: \*\nDisallow: \/secret-admin\nDisallow: \//)
    assert.equal(hits, 1)
    assert.deepEqual(robotsFetches(), [`${self}/robots.txt`])

    // A listed Host never unlocks an origin that is not this machine.
    assert.ok(passed(await guarded(robots('acme.com', 'http://internal.example:8080'))))
    assert.ok(passed(await guarded(robots('acme.com', 'http://10.0.0.5:8080'))))
    assert.deepEqual(robotsFetches(), [`${self}/robots.txt`])

    // Other fetch runtimes build the URL from the Host header, so there the URL alone decides.
    const generic = createFetchMiddleware(options)
    assert.ok(passed(await generic(robots('acme.com'))))
    assert.equal(hits, 1)
    assert.deepEqual(robotsFetches(), [`${self}/robots.txt`])
  } finally {
    await app.close()
  }
})

test('a robots.txt self-request never starts another one', async (t) => {
  t.mock.method(console, 'warn', () => {})
  let hits = 0
  let instances: ((req: Request) => Promise<Response>)[] = []
  // Two deployments of one site holding different keys (mid-rotation, or a preview next to
  // production): neither can verify the other's marker, and each request lands on the other.
  const server = await listen(async (req, res) => {
    hits++
    // A hard stop, so a broken guard fails the test instead of looping.
    if (hits > 8) return void res.writeHead(508).end('loop')
    const headers = new Headers(req.headers as Record<string, string>)
    const reply = await instances[hits % 2]!(new Request(`http://${req.headers.host}${req.url}`, { headers }))
    if (!reply.headers.has('x-middleware-next')) {
      return void res.writeHead(reply.status, { 'content-type': 'text/plain' }).end(await reply.text())
    }
    res.setHeader('content-type', 'text/plain')
    res.end('User-agent: *\nDisallow: /private\n')
  })
  try {
    const allowedHosts = [new URL(server.url).host]
    instances = [
      createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url, allowedHosts }),
      createFetchMiddleware({ apiKey: KEY_B, endpoint: plane.url, allowedHosts }),
    ]
    const res = await fetch(`${server.url}/robots.txt`, { signal: AbortSignal.timeout(5000) })
    assert.equal(res.status, 200)
    assert.match(await res.text(), /^User-agent: \*\nDisallow: \/private\nDisallow: /)
    assert.equal(hits, 2)

    // A marker made up by a client is not believed, and it starts nothing either.
    hits = 0
    const fresh = createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url, allowedHosts })
    const forged = `${Math.floor(Date.now() / 1000)}.${'ab'.repeat(32)}`
    const reply = await fresh(new Request(`${server.url}/robots.txt`, { headers: { 'x-cr-internal': forged } }))
    assert.equal(reply.headers.get('x-middleware-next'), '1')
    assert.equal(hits, 0)

    // Same key on both sides: the marker verifies and the inner request goes straight to the app.
    hits = 0
    instances = [
      createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url, allowedHosts }),
      createFetchMiddleware({ apiKey: KEY_A, endpoint: plane.url, allowedHosts }),
    ]
    const again = await fetch(`${server.url}/robots.txt`, { signal: AbortSignal.timeout(5000) })
    assert.match(await again.text(), /^User-agent: \*\nDisallow: \/private\nDisallow: /)
    assert.equal(hits, 2)
  } finally {
    await server.close()
  }
})

test('a stalled, trickling, failing or absent control plane fails open at about 400ms', async (t) => {
  t.mock.method(console, 'warn', () => {})
  const missing = () => new Response('app 404', { status: 404 })
  for (const mode of ['stall', 'trickle'] as const) {
    const site = app({ dotfiles: true }, missing)
    await site.send('/', '203.0.113.50')
    await site.settled()
    plane.behaviour.mode = mode
    const start = performance.now()
    const probe = site.send('/.env').then(async (res) => ({ body: await res.text(), ms: performance.now() - start }))
    const real = await site.send('/api/orders', '203.0.113.50')
    assert.equal(await real.text(), 'app 404')
    assert.ok(performance.now() - start < 100, 'a real request waited for the probe')
    const { body, ms } = await probe
    assert.equal(body, 'app 404')
    assert.ok(ms > 350 && ms < 700, `${mode} took ${ms.toFixed(0)}ms`)
    plane.behaviour.mode = 'ok'
  }
  plane.behaviour.mode = '503'
  const { keys, templates } = await tenant(KEY_A)
  for (const endpoint of [plane.url, 'http://127.0.0.1:1']) {
    const site = app({ endpoint, dotfiles: true }, missing)
    assert.equal(await (await site.send('/.env')).text(), 'app 404')
    // A signed URL is ours whatever happens, so it never falls through to the app.
    const signed = await site.send(await mintApiHop(keys, templates, 1, 3, null))
    assert.equal(signed.status, 404)
    assert.equal(await signed.text(), 'Not Found')
    await site.settled()
  }
  assert.ok(plane.events.every((e) => e.event_type === 'probe_observed'))
})

test('withCounterRealm composes with an auth handler, and the fire drill does not quarantine', async () => {
  const seen: unknown[] = []
  const clerk = async (req: Request, event: { waitUntil(p: Promise<unknown>): void }) => {
    seen.push([req, event])
    return new Response(null, { headers: { 'x-middleware-next': '1', 'x-clerk-auth-status': 'signed-in' } })
  }
  const work = background()
  const handler = withCounterRealm(clerk, { apiKey: KEY_A, endpoint: plane.url, trustedProxies: 1, containmentScope: 'all' })
  const event = { waitUntil: work.waitUntil }
  const request = (path: string, token?: string) =>
    new Request(ORIGIN + path, {
      headers: { 'x-forwarded-for': '203.0.113.77', ...(token && { authorization: `Bearer ${token}` }) },
    })

  const normal = request('/dashboard')
  const res = await handler(normal, event)
  assert.equal(res.headers.get('x-clerk-auth-status'), 'signed-in')
  assert.deepEqual(seen, [[normal, event]])

  const drill = await handler(request('/api/__counterrealm_verify', await createFireDrillToken(KEY_A)), event)
  assert.equal(drill.status, 401)
  assert.equal(drill.headers.get('content-type'), 'application/json; charset=utf-8')
  assert.equal(drill.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await drill.json(), { error: 'unauthorized', verified: true })
  assert.equal((await handler(request('/dashboard'), event)).headers.get('x-clerk-auth-status'), 'signed-in')
  await work.settled()
  assert.deepEqual(plane.events.map((e) => e.event_type), ['verify_drill'])

  // Without a valid drill token the endpoint is invisible.
  await handler(request('/api/__counterrealm_verify', await createFireDrillToken(KEY_B)), event)
  assert.equal(seen.length, 3)
})

test('drill markers: both signers are accepted, a tampered one is not, and a drill is never held against the address', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const canary = await mintToken(keys, 'stripe_like', { trapId: 61 }, 'sk_live_')
  const { hkdfSync } = await import('node:crypto')
  const kAuth = Buffer.from(hkdfSync('sha256', KEY_A, 'counterrealm-v1', 'K_auth', 32))
  const kPathMac = Buffer.from(hkdfSync('sha256', KEY_A, 'counterrealm-v1', 'K_path_mac', 32))
  const kDrill = createHmac('sha256', kAuth).update('counterrealm-drill-v1').digest()
  const now = Math.floor(Date.now() / 1000)
  const marker = (key: Buffer, ts = now) => `${ts}.${createHmac('sha256', key).update(`drill:${ts}`).digest('hex')}`
  const site = app()

  const cases: [string, string, string][] = [
    ['control plane (K_drill)', '203.0.113.81', marker(kDrill)],
    ['operator (K_path_mac)', '203.0.113.82', marker(kPathMac)],
  ]
  for (const [name, ip, value] of cases) {
    const headers = { authorization: `Bearer ${canary}`, 'x-counterrealm-drill': value }
    // On the verify endpoint a real canary plus a marker is a drill.
    const verify = await site.send('/api/__counterrealm_verify', ip, { headers })
    assert.deepEqual(await verify.json(), { error: 'unauthorized', verified: true }, name)
    // Anywhere else the credential is refused as usual, but the drill's address stays clean.
    const replay = await site.send('/api/v1/export', ip, { headers })
    assert.equal(replay.status, 401, name)
    assert.equal(await replay.text(), LOCAL_401.body)
    assert.equal(await (await site.send('/api/v1/export', ip)).text(), 'app', name)
    // The same goes for trap paths: served, flagged, not counted.
    assert.equal((await site.send(templates.openapiPath, ip, { headers: { 'x-counterrealm-drill': value } })).status, 200)
  }
  await site.settled()
  assert.equal(plane.events.filter((e) => e.event_type === 'verify_drill').length, 2)
  assert.equal(plane.events.filter((e) => e.event_type === 'cohort_quarantined').length, 0)
  for (const event of plane.events.filter((e) => e.event_type !== 'verify_drill')) assert.equal(event.no_attribution, true)
  assert.equal(plane.decoys.length, 2)
  assert.ok(plane.decoys.every((d) => d.no_attribution === true))

  // Tampered, expired, signed with the wrong key: an ordinary replay, with the ordinary consequence.
  const good = marker(kDrill)
  const bad: [string, string, string][] = [
    ['tampered', '203.0.113.83', good.slice(0, -1) + (good.endsWith('0') ? '1' : '0')],
    ['expired', '203.0.113.84', marker(kDrill, now - 301)],
    ['signed with K_auth', '203.0.113.85', marker(kAuth)],
  ]
  for (const [name, ip, value] of bad) {
    const headers = { authorization: `Bearer ${canary}`, 'x-counterrealm-drill': value }
    const verify = await site.send('/api/__counterrealm_verify', ip, { headers })
    assert.equal(await verify.text(), LOCAL_401.body, name)
    assert.equal((await site.send('/api/v1/export', ip)).status, 401, name)
  }
  await site.settled()
})

test('signed bypass works for its own path only', async () => {
  const site = app({ dotfiles: true })
  const headers = { 'x-counterrealm-bypass': await createBypassHeader(KEY_A, '/.env') }
  assert.equal(await (await site.send('/.env', '203.0.113.5', { headers })).text(), 'app')
  assert.notEqual(await (await site.send('/.git/config', '203.0.113.5', { headers })).text(), 'app')
  const wrong = { 'x-counterrealm-bypass': await createBypassHeader(KEY_B, '/.env') }
  assert.notEqual(await (await site.send('/.env', '203.0.113.5', { headers: wrong })).text(), 'app')
  await site.settled()
})

test('sync applies raw and hashed quarantines and digests, refuses unsafe entries, and ignores probe patterns', async () => {
  const site = directEngine(plane, { trustedProxies: 1 })
  const { keys } = await site.engine.context()!
  const expires_at_ms = inAnHour()
  const lure = `0x${'ab'.repeat(32)}`
  plane.behaviour.sync = {
    cursor: 'cur_1',
    quarantined_ips: [
      { ip_or_hash: '198.51.100.40', expires_at_ms },
      { ip_or_hash: toHex(await hmac(keys.ipSalt, '198.51.100.41')), expires_at_ms },
      { ip_or_hash: '198.51.100.42', expires_at_ms: Date.now() - 1 },
      { ip_or_hash: '127.0.0.1', expires_at_ms },
      { ip_or_hash: '10.1.2.3', expires_at_ms },
      { ip_or_hash: '198.51.100.0/24', expires_at_ms },
      { ip_or_hash: 'not-an-address', expires_at_ms },
      { ip_or_hash: 5, expires_at_ms },
      { ip_or_hash: '198.51.100.45' },
      null,
    ],
    revoked_token_sha256: [createHash('sha256').update(lure).digest('hex')],
    extra_probe_patterns: ['/.mcp/servers.json', '/*', '/', '/api/*', 7],
  }
  await site.engine.sync()
  const from = (ip: string, extra: Record<string, string> = {}) => ({ headers: { 'x-forwarded-for': ip, ...extra } })
  assert.equal(await site.status('/api/a', from('198.51.100.40')), 401)
  assert.equal(await site.status('/api/a', from('198.51.100.41')), 401)
  assert.equal(await site.status('/api/a', from('198.51.100.42')), 'pass')
  assert.equal(await site.status('/api/a', from('127.0.0.1')), 'pass')
  assert.equal(await site.status('/api/a', from('10.1.2.3')), 'pass')
  assert.equal(await site.status('/api/a', from('198.51.100.7')), 'pass')
  assert.equal(await site.status('/api/a', from('198.51.100.45')), 'pass')
  assert.equal(site.engine.state.quarantined.size, 2)
  // Which paths are traps is decided by the package and the tenant key; a synced pattern adds none.
  for (const path of ['/.mcp/servers.json', '/anything', '/', '/api/a']) {
    assert.equal(await site.status(path, from('198.51.100.43')), 'pass', path)
  }
  assert.equal(await site.status('/api/a', from('198.51.100.44', { authorization: `Bearer ${lure}` })), 401)
  await site.settled()
  assert.equal(plane.decoys.length, 0)
  // The cursor is carried into the next sync.
  assert.ok(paths('/v1/sync').some((c) => c.path === '/v1/sync?cursor=cur_1'))
})

test('released_ips from sync lifts a quarantine, however the entry was written', async () => {
  const site = directEngine(plane, { trustedProxies: 1 })
  const { keys } = await site.engine.context()!
  const expires_at_ms = inAnHour()
  const hashed = toHex(await hmac(keys.ipSalt, '198.51.100.51'))
  plane.behaviour.sync = {
    cursor: 'c1',
    quarantined_ips: [
      { ip_or_hash: '198.51.100.50', expires_at_ms },
      { ip_or_hash: hashed, expires_at_ms },
      { ip_or_hash: '2001:db8:9:9::1', expires_at_ms },
      { ip_or_hash: '198.51.100.52', expires_at_ms },
    ],
  }
  await site.engine.sync()
  const from = (ip: string, extra: Record<string, string> = {}) => ({ headers: { 'x-forwarded-for': ip, ...extra } })
  // One more, quarantined locally by a replay.
  const canary = await mintToken(keys, 'stripe_like', { trapId: 71 }, 'sk_live_')
  assert.equal(await site.status('/api/a', from('198.51.100.53', { authorization: `Bearer ${canary}` })), 401)
  const all = ['198.51.100.50', '198.51.100.51', '2001:db8:9:9:abcd::2', '198.51.100.52', '198.51.100.53']
  for (const ip of all) assert.equal(await site.status('/api/a', from(ip)), 401, ip)
  // Let the engine's own first sync finish, so it cannot land after the release below.
  await site.settled()

  plane.behaviour.sync = {
    cursor: 'c2',
    released_ips: ['198.51.100.50', hashed, '2001:0DB8:9:9:0:0:0:ffff', '198.51.100.53', '198.51.100.0/24', 'junk', 7, null],
  }
  await site.engine.sync()
  for (const ip of ['198.51.100.50', '198.51.100.51', '2001:db8:9:9:abcd::2', '198.51.100.53']) {
    assert.equal(await site.status('/api/a', from(ip)), 'pass', ip)
  }
  // Not named, so still in.
  assert.equal(await site.status('/api/a', from('198.51.100.52')), 401)
  await site.settled()
})

test('probe grammar catches the listed files, in any encoding, and leaves real routes alone', () => {
  const probes = [
    '/.env', '/.env.production', '/app/.env', '/%2eenv', '//.env', '/.git/config', '/.git/HEAD', '/.cursor/mcp.json',
    '/.cursor/rules', '/mcp.json', '/.claude/settings.json', '/.windsurf/rules', '/foundry.toml', '/hardhat.config.ts',
    '/docker-compose.yml', '/wp-config.php', '/dump.sql', '/db.sql.gz', '/site.bak', '/debug/vars', '/actuator/env',
    '/.aws/credentials', '/terraform.tfstate', '/.npmrc', '/static/../.env', '/a/./b/../../.git/config', '\\.env',
    '/x/..%2f.env',
  ]
  for (const path of probes) assert.ok(matchesSensitiveProbeGrammar(path), path)
  const real = [
    '/', '/api/env', '/environment', '/docs/example.sql', '/blog/.environment', '/api/git/config', '/actuator/health',
    '/.well-known/security.txt', '/%E0%A4%A', '/_next/static/x.js', '/.mcp/servers.json', '/backups/a.tar',
  ]
  for (const path of real) assert.equal(matchesSensitiveProbeGrammar(path), null, path)

  // The loose files of a checkout, in any spelling a scanner tries...
  const checkout = [
    '/.git/config', '/.git/HEAD', '/.git/description', '/.git/index', '/.git/packed-refs', '/.git/info/exclude',
    '/.git/logs/HEAD', '/.git/refs/heads/main', '/.git/refs/heads/release-2.x', '/.git/refs/remotes/origin/HEAD',
    '/.git/logs/refs/heads/main', '/.git/logs/refs/remotes/origin/HEAD',
    '/.GIT/Packed-Refs', '/.git/LOGS/head', '/app/.git/index', '/%2egit/packed-refs', '/.git/refs%2fheads%2fmaster',
    '/.git//info//exclude', '\\.git\\logs\\HEAD', '/static/../.git/index', '/.git/objects/../packed-refs',
    '/.git/./refs/heads/./trunk', '/x/..%2f.git/description',
  ]
  for (const path of checkout) assert.equal(matchesSensitiveProbeGrammar(path), 'git_config', path)
  // ...and nothing else under .git: objects, hooks, directories and files a checkout only sometimes has.
  const notServed = [
    '/.git', '/.git/', '/.git/objects/', '/.git/objects/4b/825dc642cb6eb9a060e54bf8d69288fbee4904',
    '/.git/objects/info/packs', '/.git/objects/pack/pack-0a1b2c.pack', '/.git/objects/pack/pack-0a1b2c.idx',
    '/.git/hooks/pre-commit', '/.git/hooks/post-update.sample', '/.git/hooks/', '/.git/refs/', '/.git/refs/heads/',
    '/.git/refs/heads/feature/login', '/.git/refs/tags/v1.0.0', '/.git/refs/remotes/origin/main', '/.git/refs/stash',
    '/.git/logs/', '/.git/logs/refs/heads/feature/login', '/.git/logs/refs/remotes/origin/main', '/.git/info/refs',
    '/.git/ORIG_HEAD', '/.git/FETCH_HEAD', '/.git/COMMIT_EDITMSG', '/.git/index.lock', '/.git/config.bak',
    '/.git/config/', '/.git/refs/heads/.hidden', '/.git/refs/heads/a b', '/.git/packed-refs.old', '/.gitignore',
    '/.git/info/exclude/x', '/.git/objects/config', '/repo.git/config',
  ]
  for (const path of notServed) assert.equal(matchesSensitiveProbeGrammar(path), null, path)

  for (const [raw, clean] of [
    ['/a/b/../c', '/a/c'], ['/a/./b', '/a/b'], ['/../../etc', '/etc'], ['/a//b', '/a/b'], ['/a\\b', '/a/b'],
    ['/a/%2e%2e/b', '/b'], ['/a/..%2Fb', '/b'], ['/a/b/..', '/a'], ['/a/..', '/'], ['/.', '/'], ['/plain', '/plain'],
    ['/a/...', '/a/...'], ['/a/.b', '/a/.b'],
  ] as const) {
    assert.equal(normalizePath(raw), clean, raw)
  }
})

test('a .git checkout: the files the renderer answers go to it as git_config; objects, hooks and a branch it does not have are the app\'s', async () => {
  const { keys } = await tenant(KEY_A)
  const appPage = '<!doctype html><title>Not found</title>'
  const site = app({ dotfiles: true }, () => new Response(appPage, { status: 404, headers: { 'content-type': 'text/html; charset=utf-8' } }))
  // What the renderer does: this checkout has one branch, and any loose file it does not have is a 404.
  const fileOf = (path: string) => decodeURIComponent(path).replace(/\/{2,}/g, '/').toLowerCase().split('/.git/').pop()!
  plane.behaviour.onDecoy = (request) => {
    const file = fileOf(request.path)
    return /^(?:logs\/)?refs\/heads\//.test(file) && !file.endsWith('/main')
      ? { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' }, body: 'Not Found\n' }
      : { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' }, body: `file ${file}\n` }
  }
  const ip = '198.51.100.120'

  const answered = [
    '/.git/config', '/.git/HEAD', '/.git/description', '/.git/info/exclude', '/.git/packed-refs', '/.git/index',
    '/.git/logs/HEAD', '/.git/refs/heads/main', '/.git/refs/remotes/origin/HEAD', '/.git/logs/refs/heads/main',
    '/.git/logs/refs/remotes/origin/HEAD',
    // The same files as scanners spell them.
    '/.GIT/Packed-Refs', '/app/.git/index', '/.git/refs/%68eads/main', '//.git//info//exclude',
  ]
  for (const path of answered) {
    const res = await site.send(path, ip)
    assert.equal(res.status, 200, path)
    assert.equal(await res.text(), `file ${fileOf(path)}\n`, path)
    const sent = plane.decoys.at(-1)!
    assert.equal(sent.probe_kind, 'git_config', path)
    assert.equal(sent.path, path)
    assert.equal(sent.hop_depth, 0)
  }
  assert.equal(plane.decoys.length, answered.length)
  assert.deepEqual(site.reached, [])

  // Objects, hooks and everything else under .git: the control plane is never asked, the app answers.
  const left = [
    '/.git/objects/4b/825dc642cb6eb9a060e54bf8d69288fbee4904', '/.git/objects/info/packs', '/.git/objects/pack/pack-0a1b2c.pack',
    '/.git/hooks/pre-commit', '/.git/hooks/post-update.sample', '/.git/', '/.git/refs/heads/', '/.git/refs/tags/v1.0.0',
    '/.git/refs/remotes/origin/main', '/.git/refs/heads/feature/login', '/.git/logs/refs/heads/feature/login',
    '/.git/ORIG_HEAD', '/.git/FETCH_HEAD', '/.git/COMMIT_EDITMSG', '/.git/index.lock', '/.git/info/refs',
  ]
  for (const path of left) {
    const res = await site.send(path, ip)
    assert.deepEqual([res.status, await res.text(), res.headers.get('content-type')], [404, appPage, 'text/html; charset=utf-8'], path)
  }
  assert.equal(plane.decoys.length, answered.length, 'the control plane was asked about a path it does not serve')
  assert.deepEqual(site.reached, left.map((path) => `GET ${path}`))

  // A branch this checkout does not have: only the renderer knows that, so it is asked, and its
  // "no such file" becomes the app's own page, the same one every other missing file gets.
  site.reached.length = 0
  for (const path of ['/.git/refs/heads/develop', '/.git/logs/refs/heads/develop']) {
    const res = await site.send(path, ip)
    assert.deepEqual([res.status, await res.text(), res.headers.get('content-type')], [404, appPage, 'text/html; charset=utf-8'], path)
    assert.equal(res.headers.get('cache-control'), null)
    assert.equal(plane.decoys.at(-1)!.path, path)
  }
  assert.deepEqual(site.reached, ['GET /.git/refs/heads/develop', 'GET /.git/logs/refs/heads/develop'])
  // A caller presenting a canary is never handed to the app, here as anywhere else.
  const canary = await mintToken(keys, 'stripe_like', { trapId: 61 }, 'sk_live_')
  const refused = await site.send('/.git/refs/heads/develop', '198.51.100.121', bearer(canary))
  assert.deepEqual([refused.status, await refused.text()], [404, 'Not Found'])
  assert.equal(site.reached.length, 2)
  // A signed path keeps the renderer's own 404: the app has nothing at a path only this tenant's key can produce.
  const { templates } = await tenant(KEY_A)
  plane.behaviour.onDecoy = () => ({ status: 404, headers: { 'content-type': 'application/json' }, body: '{"error":"no_such_route"}' })
  const undocumented = await site.send(`${templates.miragePath}/unknown`, ip)
  assert.deepEqual([undocumented.status, await undocumented.text()], [404, '{"error":"no_such_route"}'])
  assert.equal(site.reached.length, 2)

  await site.settled()
  const typesFor = (path: string) => plane.events.filter((e) => e.target_path === path).map((e) => e.event_type)
  assert.deepEqual(typesFor('/.git/packed-refs'), ['decoy_served'])
  assert.deepEqual(typesFor('/.git/logs/refs/heads/develop'), ['probe_observed'])
  assert.ok(plane.events.every((e) => !e.target_path.startsWith('/.git/objects') && !e.target_path.startsWith('/.git/hooks')))
})

test('without an API key everything passes, with one warning', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  delete process.env.COUNTERREALM_API_KEY
  const middleware = createFetchMiddleware()
  for (const path of ['/', '/.env', '/robots.txt']) {
    assert.equal((await middleware(new Request(ORIGIN + path))).headers.get('x-middleware-next'), '1')
  }
  assert.equal(warn.mock.callCount(), 1)
  assert.match(String(warn.mock.calls[0]!.arguments[0]), /COUNTERREALM_API_KEY not set/)
  assert.equal(plane.calls.length, 0)
})

test('default containment: a quarantined address is refused on API routes and writes while pages stay reachable, and containmentScope all refuses every route', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  const shared = '198.51.100.140'
  plane.behaviour.sync = { quarantined_ips: [{ ip_or_hash: shared, expires_at_ms: inAnHour() }] }
  const started = async (options: CounterRealmOptions = {}) => {
    const site = app(options)
    await site.send('/', '203.0.113.1')
    await site.settled()
    site.reached.length = 0
    return site
  }

  // Nothing configured about containment: people who share the address can still read the site.
  const site = await started()
  for (const [method, path] of [['GET', '/'], ['GET', '/pricing'], ['HEAD', '/pricing']] as const) {
    assert.equal((await site.send(path, shared, { method })).status, 200, `${method} ${path}`)
  }
  assert.deepEqual(site.reached, ['GET /', 'GET /pricing', 'HEAD /pricing'])
  for (const [method, path] of [['GET', '/api/v1/orders'], ['GET', '/graphql'], ['POST', '/'], ['POST', '/pricing'], ['DELETE', '/account']] as const) {
    const res = await site.send(path, shared, { method })
    assert.equal(res.status, 401, `${method} ${path}`)
    assert.deepEqual(Object.fromEntries(res.headers), LOCAL_401.headers)
    assert.equal(await res.text(), LOCAL_401.body)
  }
  assert.equal(site.reached.length, 3)

  // "all": the same address is refused on every route.
  const strict = await started({ containmentScope: 'all' })
  for (const [method, path] of [['GET', '/'], ['GET', '/pricing'], ['HEAD', '/pricing'], ['GET', '/api/v1/orders'], ['POST', '/pricing']] as const) {
    assert.equal((await strict.send(path, shared, { method })).status, 401, `${method} ${path}`)
  }
  assert.deepEqual(strict.reached, [])

  // A value that is neither behaves as the default and says so once.
  const typo = await started({ containmentScope: 'everything' } as never)
  assert.equal((await typo.send('/pricing', shared)).status, 200)
  assert.equal((await typo.send('/api/v1/orders', shared)).status, 401)
  assert.equal(warn.mock.calls.filter((c) => /containmentScope/.test(String(c.arguments[0]))).length, 1)
  await Promise.all([site.settled(), strict.settled(), typo.settled()])
})

test('quarantineBehavior observe_only lets a quarantined address through and notes it once, while a canary credential from it is still refused', async (t) => {
  t.mock.method(console, 'warn', () => {})
  const { keys } = await tenant(KEY_A)
  const canary = await mintToken(keys, 'stripe_like', { trapId: 33 }, 'sk_live_')
  const [shared, other] = ['198.51.100.141', '198.51.100.142']
  plane.behaviour.sync = { quarantined_ips: [shared, other].map((ip_or_hash) => ({ ip_or_hash, expires_at_ms: inAnHour() })) }
  const site = app({ quarantineBehavior: 'observe_only', dotfiles: true }, (req) => new Response(`app:${req.method}`))
  await site.send('/', '203.0.113.1')
  await site.settled()

  // Routes that would have answered 401 reach the app, however often the address asks.
  for (let i = 0; i < 20; i++) assert.equal(await (await site.send('/api/v1/orders', shared)).text(), 'app:GET')
  assert.equal(await (await site.send('/api/v1/orders', shared, { method: 'POST', body: '{}' })).text(), 'app:POST')
  // A page outside the scope would not have been refused anyway, so there is nothing to note.
  assert.equal(await (await site.send('/pricing', other)).text(), 'app:GET')

  // A canary credential is refused whatever this option says, and the address still passes afterwards.
  const replay = await site.send('/api/v1/orders', shared, bearer(canary))
  assert.equal(replay.status, 401)
  assert.deepEqual(Object.fromEntries(replay.headers), LOCAL_401.headers)
  assert.equal(await replay.text(), LOCAL_401.body)
  assert.equal(await (await site.send('/api/v1/orders', shared)).text(), 'app:GET')
  // Trap paths behave as before.
  assert.equal((await site.send('/.env', shared)).status, 200)
  await site.settled()

  // One note for the address, and only the canary refusal counts as a block.
  const notes = plane.events.filter((e) => e.event_type === 'containment_rollup')
  assert.deepEqual(notes.map((e) => [e.ip_or_hash, e.method, e.target_path]), [[shared, 'GET', '/api/v1/orders']])
  assert.equal(plane.eventBatches.reduce((sum, b) => sum + (b.local_401_blocks_delta ?? 0), 0), 1)

  // An address that is only watched is not failed closed either: with the control plane down, its probe reaches the app.
  plane.behaviour.mode = '503'
  assert.equal(await (await site.send('/.env', shared)).text(), 'app:GET')
  await site.settled()
})

test('containmentScope api_only blocks APIs, Server Actions and mutations while passing safe HTML routes', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ containmentScope: 'api_only', apiPathPrefixes: ['/v2/billing'] })
  const ip = '198.51.100.88'
  const canary = await mintToken(keys, 'stripe_like', { trapId: 12 }, 'sk_live_')

  // Quarantine the address via canary replay.
  assert.equal((await site.send('/api/v1/export', ip, bearer(canary))).status, 401)
  // A canary is refused on any route, whatever the scope.
  assert.equal((await site.send('/pricing', '198.51.100.89', bearer(canary))).status, 401)
  assert.deepEqual(site.reached, [])

  // Safe GET / HEAD / OPTIONS page & static routes pass through.
  for (const [method, path] of [
    ['GET', '/pricing'],
    ['HEAD', '/pricing'],
    ['OPTIONS', '/pricing'],
    ['GET', '/api-docs'],
    ['GET', '/assets/app.js'],
  ] as const) {
    const res = await site.send(path, ip, { method })
    assert.equal(res.status, 200, `${method} ${path} should pass`)
  }
  assert.equal(site.reached.length, 5)

  // API routes, custom apiPathPrefixes, Next.js Server Actions and mutations get the local 401.
  const blocked: [string, string, Record<string, string>?][] = [
    ['GET', '/api/v1/users'],
    ['GET', '/api'],
    ['GET', '/graphql'],
    ['GET', '/trpc/user.list'],
    ['GET', '/rpc/v1/call'],
    ['GET', '/v2/billing/invoices'],
    ['GET', '/pricing', { 'next-action': 'abc123' }],
    ['POST', '/pricing', { 'next-action': 'abc123' }],
    ['POST', '/pricing'],
    ['PUT', '/pricing'],
    ['PATCH', '/pricing'],
    ['DELETE', '/pricing'],
  ]
  for (const [method, path, headers] of blocked) {
    const res = await site.send(path, ip, { method, ...(headers && { headers }) })
    assert.equal(res.status, 401, `${method} ${path} should be 401`)
    assert.equal(await res.text(), LOCAL_401.body)
  }
  assert.equal(site.reached.length, 5)

  // Traps still return decoys.
  assert.equal((await site.send(templates.openapiPath, ip)).status, 200)
  assert.equal((await site.send(await mintApiHop(keys, templates, 1, 12, await cohortOf(keys, ip)), ip)).status, 200)
  await site.settled()
})

test('dot segments, escapes and backslashes do not move an API route out of api_only containment', async () => {
  const peer = '198.51.100.120'
  plane.behaviour.sync = { quarantined_ips: [{ ip_or_hash: peer, expires_at_ms: inAnHour() }] }
  // trustedProxies: 0: a directly exposed Node server, where the path arrives exactly as the client wrote it.
  const site = directEngine(plane, { containmentScope: 'api_only', apiPathPrefixes: ['/v2/billing'], trustedProxies: 0 })
  await site.engine.sync()
  const api = [
    '/api/users', '/x/../api/users', '/./api/users', '/static/../api/users', '/a/b/../../api/users',
    '/static/%2e%2e/api/users', '/static/..%2fapi/users', '/static/%2E%2E%2Fapi/users', '//api/users', '/\\api\\users',
    '/static/..\\api/users', '/%61pi/users', '/x/../graphql', '/x/../trpc/user.list', '/x/../v2/billing/invoices',
    '/x/..//api', '/API/users', '/x/../Api/users',
  ]
  for (const path of api) assert.equal(await site.status(path, { peer }), 401, path)
  // Pages stay reachable under the same spellings, and so does everyone else.
  for (const path of ['/pricing', '/static/../pricing', '/apiary', '/docs/api', '/v2/billingx', '/x/../docs/api']) {
    assert.equal(await site.status(path, { peer }), 'pass', path)
  }
  for (const path of api) assert.equal(await site.status(path, { peer: '198.51.100.121' }), 'pass', path)
  await site.settled()
})

test('mode passthrough: probes, robots.txt and canary replays go to the app, with zero outbound calls', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const canary = await mintToken(keys, 'stripe_like', { trapId: 21 }, 'sk_live_')
  const site = app({ mode: 'passthrough' }, (req) => {
    const path = new URL(req.url).pathname
    if (path === '/robots.txt') return new Response('User-agent: *\nDisallow: /internal\n')
    return new Response(`upstream:${path}`, { headers: { 'content-type': 'text/html' } })
  })

  const envRes = await site.send('/.env', '198.51.100.11')
  assert.equal(envRes.status, 200)
  assert.equal(await envRes.text(), 'upstream:/.env')
  assert.equal(envRes.headers.get('x-sourcemap'), null)

  const robotsRes = await site.send('/robots.txt', '198.51.100.11')
  assert.equal(await robotsRes.text(), 'User-agent: *\nDisallow: /internal\n')

  const replayRes = await site.send('/api/v1/export', '198.51.100.12', bearer(canary))
  assert.equal(replayRes.status, 200)
  assert.equal(await replayRes.text(), 'upstream:/api/v1/export')

  const hopRes = await site.send(await mintApiHop(keys, templates, 1, 21, null), '198.51.100.12')
  assert.equal(hopRes.status, 200)
  assert.match(await hopRes.text(), /^upstream:/)

  await site.settled()
  assert.equal(plane.calls.length, 0)
  assert.equal(site.reached.length, 4)
})

test('mode observe_only: serves decoys and records telemetry without quarantining or refusing anything', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const site = app({ mode: 'observe_only' }, (req) => {
    const path = new URL(req.url).pathname
    if (path === '/robots.txt') return new Response('User-agent: *\nDisallow: /admin\n')
    return new Response(`app:${path}`, { headers: { 'content-type': 'text/html' } })
  })

  const probe = await site.send(templates.openapiPath, '198.51.100.31')
  assert.equal(probe.status, 200)
  const key = /API_KEY=(\S+)/.exec(await probe.text())![1]!

  const robotsText = await (await site.send('/robots.txt', '198.51.100.31')).text()
  assert.match(robotsText, /^User-agent: \*\nDisallow: \/admin\nDisallow: \//)

  // A canary replay is recorded and passes through: no 401, no quarantine.
  const replay = await site.send('/api/v1/export', '198.51.100.32', {
    method: 'POST',
    headers: { authorization: `Bearer ${key}` },
  })
  assert.equal(replay.status, 200)
  assert.equal(await replay.text(), 'app:/api/v1/export')
  // Hooks are off by default in this mode.
  assert.equal(replay.headers.get('x-sourcemap'), null)
  assert.equal(await (await site.send('/api/v1/invoices', '198.51.100.32')).text(), 'app:/api/v1/invoices')

  // Velocity is observed but quarantines nobody.
  const cohort = await cohortOf(keys, '198.51.100.33')
  for (let i = 1; i <= 4; i++) {
    assert.equal((await site.send(await mintApiHop(keys, templates, i, 33, cohort), '198.51.100.33')).status, 200)
  }
  assert.equal((await site.send('/api/v1/users', '198.51.100.33')).status, 200)

  const drill = await site.send('/api/__counterrealm_verify', '198.51.100.34', bearer(await createFireDrillToken(KEY_A)))
  assert.equal(drill.status, 401)
  assert.deepEqual(await drill.json(), { error: 'unauthorized', verified: true })

  await site.settled()
  const types = plane.events.map((e) => e.event_type)
  assert.ok(types.includes('decoy_served'))
  assert.ok(types.includes('decoy_key_replay'))
  assert.ok(types.includes('verify_drill'))
  assert.ok(!types.includes('cohort_quarantined'))
  assert.equal(plane.events.find((e) => e.event_type === 'decoy_key_replay')!.ip_or_hash, '198.51.100.32')
  assert.ok(plane.eventBatches.every((b) => b.local_401_blocks_delta === undefined))
})

test('quarantined_ips returned by /v1/decoy and /v1/events apply at once', async () => {
  const { templates } = await tenant(KEY_A)
  const site = app()
  plane.behaviour.decoyQuarantinedIps = [{ ip_or_hash: '198.51.100.90', expires_at_ms: inAnHour() }]
  assert.equal((await site.send(templates.openapiPath, '198.51.100.91')).status, 200)
  // No sync in between.
  assert.equal((await site.send('/api/v1/orders', '198.51.100.90')).status, 401)
  assert.deepEqual(site.reached, [])

  plane.behaviour.decoyQuarantinedIps = []
  plane.behaviour.eventsQuarantinedIps = [{ ip_or_hash: '198.51.100.92', expires_at_ms: inAnHour() }]
  await site.send(templates.openapiPath, '198.51.100.93')
  await site.settled()
  assert.equal((await site.send('/api/v1/orders', '198.51.100.92')).status, 401)
  assert.deepEqual(site.reached, [])
  await site.settled()
})

test('hiveImmunity: an address on the cross-tenant list is refused on the first request', async () => {
  const { templates } = await tenant(KEY_A)
  const epochKey = Buffer.alloc(32, 0x42)
  const hiveHash = (ip: string) => createHmac('sha256', epochKey).update(ip).digest().toString('base64url').slice(0, 16)
  const listed = '198.51.100.200'
  plane.behaviour.sync = {
    cursor: 'hive_cur_1',
    hive_epoch_key: epochKey.toString('base64url'),
    // IPv6 is listed by its /64 key, like everywhere else.
    hive_hashes: [hiveHash(listed), hiveHash('2001:db8:77:1::/64'), hiveHash('127.0.0.1'), hiveHash('173.245.48.10')],
  }
  const site = app({ hiveImmunity: true })
  const first = await site.send('/api/v1/users', listed)
  assert.equal(first.status, 401)
  assert.equal(await first.text(), LOCAL_401.body)
  assert.deepEqual(site.reached, [])
  assert.ok(plane.calls.some((c) => c.path === '/v1/sync?cursor=&hive=1'))
  assert.equal((await site.send('/api/v1/users', '2001:db8:77:1:5::9')).status, 401)

  // Everyone else goes straight to the app, with no further sync; loopback and CDN edges cannot be listed.
  const before = paths('/v1/sync').length
  for (const ip of ['203.0.113.200', '127.0.0.1', '173.245.48.10', '2001:db8:77:2::1']) {
    assert.equal(await (await site.send('/api/v1/users', ip)).text(), 'app', ip)
  }
  assert.equal(paths('/v1/sync').length, before)
  // Traps still answer for a listed address.
  assert.equal((await site.send(templates.openapiPath, listed)).status, 200)
  await site.settled()
  assert.equal(paths('/v1/decoy').length, 1)

  // Without the option the list is neither requested nor used.
  const off = app()
  assert.equal(await (await off.send('/api/v1/users', listed)).text(), 'app')
  await off.settled()
  assert.equal(plane.calls.at(-1)!.path, '/v1/sync?cursor=')
})

test('0.1.3 clean-traffic heartbeat: accumulates in RAM, delivers on POST /v1/sync, and restores deltas on failure', async () => {
  const { engine, run, settled } = directEngine(plane, { trustedProxies: 0 })

  // First clean request triggers initial sync (sdk_version heartbeat), then records itself in pending counters.
  assert.equal(await run('/api/orders', { peer: '198.51.100.10' }), null)
  await settled()
  assert.equal(paths('/v1/sync').length, 1)
  const firstSync = JSON.parse(paths('/v1/sync')[0]!.raw) as Record<string, unknown>
  assert.equal(firstSync.sdk_version, '0.1.3')
  assert.equal(firstSync.suppressed_401_delta, 0)

  // Next 24 clean requests make zero synchronous or background outbound calls within the 30s interval.
  const callsBefore = plane.calls.length
  for (let i = 0; i < 24; i++) {
    assert.equal(await run(`/api/items/${i}`, { peer: '198.51.100.10' }), null)
  }
  await settled()
  assert.equal(plane.calls.length, callsBefore)
  assert.equal(engine.state.pendingCleanRequests, 25)
  assert.ok(engine.state.pendingCheckUs >= 25)

  // A failing /v1/sync must restore snapshotted deltas without dropping counts.
  plane.behaviour.mode = '401'
  await engine.sync()
  assert.equal(engine.state.pendingCleanRequests, 25)
  assert.ok(engine.state.pendingCheckUs >= 25)

  // Once the control plane recovers, the next sync delivers the exact accumulated count and zeroes pending.
  plane.behaviour.mode = 'ok'
  const syncsBefore = paths('/v1/sync').length
  await engine.sync()
  assert.equal(paths('/v1/sync').length, syncsBefore + 1)
  const recovered = JSON.parse(paths('/v1/sync').at(-1)!.raw) as Record<string, unknown>
  assert.equal(recovered.clean_delta, 25)
  assert.ok(typeof recovered.check_us_delta === 'number' && recovered.check_us_delta >= 25)
  assert.equal(recovered.suppressed_401_delta, 0)
  assert.equal(recovered.sdk_version, '0.1.3')
  assert.equal(engine.state.pendingCleanRequests, 0)
  assert.equal(engine.state.pendingCheckUs, 0)
})

test('0.1.3 clean-traffic heartbeat: waitUntil triggers at 30s or 5,000 clean requests without stampeding', async () => {
  plane.behaviour.syncDelayMs = 80
  const { engine, run, settled } = directEngine(plane, { trustedProxies: 0 })

  assert.equal(await run('/api/health', { peer: '198.51.100.11' }), null)
  await settled()
  const syncsAfterFirst = paths('/v1/sync').length

  // Simulate 30s elapsed and fire 10 concurrent clean requests: syncInFlight must allow exactly 1 sync.
  engine.state.lastSyncMs = Date.now() - 31_000
  await Promise.all(Array.from({ length: 10 }, () => run('/api/health', { peer: '198.51.100.11' })))
  await settled()
  assert.equal(paths('/v1/sync').length, syncsAfterFirst + 1)

  // Simulate reaching the 5,000-request volume threshold within 30s: triggers immediately via waitUntil.
  engine.state.lastSyncMs = Date.now()
  engine.state.pendingCleanRequests = 4_999
  engine.state.pendingCheckUs = 200_000
  assert.equal(await run('/api/health', { peer: '198.51.100.11' }), null)
  await settled()
  assert.equal(paths('/v1/sync').length, syncsAfterFirst + 2)
  const volumeSync = JSON.parse(paths('/v1/sync').at(-1)!.raw) as Record<string, unknown>
  assert.equal(volumeSync.clean_delta, 5_000)
})

test('0.1.3 clean-traffic heartbeat: paginated multi-page sync only sends clean_delta on page 0', async () => {
  const all = Array.from({ length: 300 }, (_, i) => ({ ip_or_hash: `198.51.101.${1 + (i % 250)}`, expires_at_ms: inAnHour() }))
  plane.behaviour.onSync = (cursor) => {
    const from = Number(cursor || 0)
    const slice = all.slice(from, from + 256)
    return { cursor: String(from + slice.length), quarantined_ips: slice }
  }
  const { engine } = directEngine(plane, { trustedProxies: 0 })
  engine.state.pendingCleanRequests = 42
  engine.state.pendingCheckUs = 2100
  await engine.sync()

  const syncPayloads = paths('/v1/sync').map((c) => JSON.parse(c.raw) as Record<string, unknown>)
  assert.equal(syncPayloads.length, 2)
  assert.equal(syncPayloads[0]!.clean_delta, 42)
  assert.equal(syncPayloads[1]!.clean_delta, 0)
})
