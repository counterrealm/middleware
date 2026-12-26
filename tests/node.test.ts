import assert from 'node:assert/strict'
import { createHmac, hkdfSync } from 'node:crypto'
import { createRequire } from 'node:module'
import { request, type IncomingMessage, type ServerResponse } from 'node:http'
import { gunzipSync, gzipSync } from 'node:zlib'
import { test } from 'node:test'
import { createNodeMiddleware } from '../src/index.js'
import type { CounterRealmOptions } from '../src/classify.js'
import { mintToken } from '../src/crypto.js'
import { deriveDrillTrapPath } from '../src/paths.js'
import { inAnHour, KEY_A, listen, LOCAL_401, mockControlPlane, readBody, tenant } from './helpers.js'

/** This machine's loopback is the "proxy" in these tests: the test client connects from it. */
const LOOPBACK_PROXY = ['127.0.0.1/32']

/** A raw request: no URL normalisation, no decompression, any Host header, exactly the path given. */
function raw(base: string, path: string, headers: Record<string, string> = {}, method = 'GET') {
  return new Promise<{ status: number; headers: IncomingMessage['headers']; body: string; bytes: Buffer }>((resolve, reject) => {
    const url = new URL(base)
    const req = request({ host: url.hostname, port: url.port, path, method, headers, timeout: 5000 }, (res) => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => chunks.push(chunk))
      res.on('error', reject)
      res.on('end', () => {
        const bytes = Buffer.concat(chunks)
        resolve({ status: res.statusCode!, headers: res.headers, body: bytes.toString('utf8'), bytes })
      })
    })
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', reject)
    req.end()
  })
}

test('node adapter: request stream untouched, decoys, the one local 401, containment, robots.txt in process', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  const plane = await mockControlPlane()
  const { templates } = await tenant(KEY_A)
  const middleware = createNodeMiddleware({
    apiKey: KEY_A,
    endpoint: plane.url,
    trustedProxies: LOOPBACK_PROXY,
    preemptiveHooks: false,
  })
  const reached: string[] = []
  const server = await listen((req, res) => {
    res.setHeader('x-powered-by', 'Express')
    middleware(req, res, async () => {
      assert.equal(req.listenerCount('data'), 0)
      assert.equal(req.readableDidRead, false)
      reached.push(req.url!)
      if (req.url === '/robots.txt') return void res.end('User-agent: *\nDisallow: /admin\n')
      res.end(await readBody(req))
    })
  })
  const send = (path: string, ip: string, init: RequestInit = {}) =>
    fetch(server.url + path, { ...init, headers: { 'x-forwarded-for': ip, ...(init.headers as object) } })
  try {
    const payload = 'x'.repeat(300_000)
    assert.equal(await (await send('/api/webhooks/stripe', '203.0.113.1', { method: 'POST', body: payload })).text(), payload)
    // Only the list sync has gone out, carrying strictly aggregate heartbeat integers (no customer data).
    assert.deepEqual(plane.calls.map((c) => c.path), ['/v1/sync?cursor='])
    const syncBody = JSON.parse(plane.calls[0]!.raw) as Record<string, unknown>
    assert.deepEqual(Object.keys(syncBody).sort(), ['check_us_delta', 'clean_delta', 'sdk_version', 'suppressed_401_delta'])
    assert.ok(!plane.calls[0]!.raw.includes('/api/webhooks/stripe') && !plane.calls[0]!.raw.includes('203.0.113.1'))

    const probe = await send(templates.openapiPath, '198.51.100.1')
    assert.equal(probe.headers.get('x-powered-by'), 'Express')
    const key = /API_KEY=(\S+)/.exec(await probe.text())![1]!
    const head = await send(templates.openapiPath, '198.51.100.1', { method: 'HEAD' })
    assert.equal(head.status, 200)
    assert.equal(await head.text(), '')

    const decoysBefore = plane.decoys.length
    const replay = await send('/api/export', '198.51.100.6', { method: 'POST', body: payload, headers: { 'x-api-key': key } })
    assert.equal(replay.status, 401)
    assert.equal(replay.headers.get('www-authenticate'), LOCAL_401.headers['www-authenticate'])
    assert.equal(replay.headers.get('content-type'), LOCAL_401.headers['content-type'])
    assert.equal(await replay.text(), LOCAL_401.body)
    const followUp = await send('/api/export', '198.51.100.6')
    assert.equal(followUp.status, 401)
    assert.equal(await followUp.text(), LOCAL_401.body)
    assert.equal(plane.decoys.length, decoysBefore)
    assert.deepEqual(reached, ['/api/webhooks/stripe'])
    // The proxy itself and other clients behind it are unaffected.
    assert.equal((await send('/api/export', '198.51.100.7')).status, 200)
    // A request the proxy made itself (no X-Forwarded-For) has no client to name: served, and said once.
    assert.equal((await fetch(`${server.url}/api/export`)).status, 200)
    assert.equal(warn.mock.calls.filter((c) => /no verifiable client address/.test(String(c.arguments[0]))).length, 1)

    const robots = await send('/robots.txt', '203.0.113.1')
    assert.match(await robots.text(), /^User-agent: \*\nDisallow: \/admin\nDisallow: \//)
    assert.equal(robots.headers.get('x-powered-by'), 'Express')
    assert.deepEqual(reached.slice(-1), ['/robots.txt'])
    await plane.idle()
    assert.equal(warn.mock.callCount(), 1)
  } finally {
    await Promise.all([server.close(), plane.close()])
  }
})

test('node adapter: robots.txt comes from the app in process, whatever the Host header says', async () => {
  const plane = await mockControlPlane()
  const { templates } = await tenant(KEY_A)
  let lured = 0
  const attacker = await listen((_req, res) => {
    lured++
    res.end('User-agent: *\nDisallow: /attacker\n')
  })
  const middleware = createNodeMiddleware({ apiKey: KEY_A, endpoint: plane.url })
  let hits = 0
  let variant = 'plain'
  const big = '# padding line\n'.repeat(60_000)
  const zipped = gzipSync('User-agent: *\nDisallow: /zipped\n')
  const app = (res: ServerResponse) => {
    switch (variant) {
      case 'plain':
        res.setHeader('Content-Type', 'text/plain')
        res.setHeader('ETag', '"v1"')
        return void res.end('User-agent: *\nDisallow: /admin\n')
      case 'writeHead':
        res.writeHead(200, 'Fine', { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': 33, 'X-App': '1' })
        return void res.end('User-agent: *\nDisallow: /admin\n\n\n')
      case 'chunks':
        res.setHeader('Content-Type', 'text/plain')
        res.write('User-agent: *\n')
        res.write(Buffer.from('Disallow: /a\n'))
        return void setTimeout(() => res.end('Disallow: /b\n'), 10)
      case 'missing':
        res.writeHead(404, { 'Content-Type': 'text/html', 'X-Error-Page': '1' })
        return void res.end('<h1>Not found</h1>')
      case 'redirect':
        res.writeHead(301, { Location: 'https://www.example.com/robots.txt' })
        return void res.end()
      case 'auth':
        res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="staging"', 'Content-Type': 'text/plain' })
        return void res.end('login')
      case 'error':
        res.statusCode = 500
        return void res.end('boom')
      case 'html':
        res.setHeader('Content-Type', 'text/html')
        return void res.end('<!doctype html><div id="root"></div>')
      case 'gzip':
        res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Encoding': 'gzip' })
        return void res.end(zipped)
      case 'mislabelled':
        // Compressed bytes without the header that says so.
        res.setHeader('Content-Type', 'text/plain')
        return void res.end(zipped)
      case 'big':
        res.setHeader('Content-Type', 'text/plain')
        for (let i = 0; i < 4; i++) res.write(big.slice((i * big.length) / 4, ((i + 1) * big.length) / 4))
        return void res.end()
      case 'flushed':
        res.setHeader('Content-Type', 'text/plain')
        res.flushHeaders()
        return void res.end('User-agent: *\nDisallow: /early\n')
    }
  }
  const server = await listen((req, res) => {
    middleware(req, res, () => {
      hits++
      // A hard stop, so a middleware that re-entered itself would fail the test instead of looping.
      if (hits > 40) return void res.writeHead(508).end('loop')
      app(res)
    })
  })
  try {
    const get = async (name: string, headers: Record<string, string> = {}) => {
      variant = name
      const before = hits
      const res = await raw(server.url, '/robots.txt', headers)
      assert.equal(hits, before + 1, `${name}: the app must be asked exactly once`)
      return res
    }

    // The app's own file, extended. No request left the process for it.
    const plain = await get('plain')
    assert.equal(plain.status, 200)
    assert.match(plain.body, /^User-agent: \*\nDisallow: \/admin\nDisallow: \//)
    assert.ok(plain.body.includes(`Disallow: ${templates.archiveStems[1]}\n`) && plain.body.includes(`Disallow: ${templates.apiStem}\n`))
    assert.equal(plain.headers['content-length'], String(Buffer.byteLength(plain.body)))
    // The app's validator described the app's bytes, not these.
    assert.equal(plain.headers.etag, undefined)

    // A forged Host (or an absolute request target) steers nothing: there is no URL to build.
    const attackerHost = new URL(attacker.url).host
    const forgedHosts: Record<string, string>[] = [{ host: attackerHost }, { host: '169.254.169.254' }, { host: attackerHost, 'x-forwarded-host': attackerHost }]
    for (const headers of forgedHosts) {
      const forged = await get('plain', headers)
      assert.match(forged.body, /^User-agent: \*\nDisallow: \/admin\nDisallow: \//)
    }
    variant = 'plain'
    const absolute = await raw(server.url, `http://${attackerHost}/robots.txt`)
    assert.match(absolute.body, /^User-agent: \*\nDisallow: \/admin\nDisallow: \//)
    // A request that claims to be the middleware's own does not get special treatment, and starts nothing.
    const marked = await get('plain', { 'x-cr-internal': `${Math.floor(Date.now() / 1000)}.${'ab'.repeat(32)}` })
    assert.match(marked.body, /^User-agent: \*\nDisallow: \/admin\nDisallow: \//)
    assert.equal(lured, 0)

    // However the handler writes it.
    const viaWriteHead = await get('writeHead')
    assert.equal(viaWriteHead.status, 200)
    assert.match(viaWriteHead.body, /^User-agent: \*\nDisallow: \/admin\n\n\nUser-agent: \*\nDisallow: \//)
    assert.equal(viaWriteHead.headers['x-app'], '1')
    assert.equal(viaWriteHead.headers['content-length'], String(Buffer.byteLength(viaWriteHead.body)))
    const chunked = await get('chunks')
    assert.match(chunked.body, /^User-agent: \*\nDisallow: \/a\nDisallow: \/b\nDisallow: \//)

    // 404: the one case where a file is made up. Nothing of the error page survives.
    const missing = await get('missing')
    assert.equal(missing.status, 200)
    assert.equal(missing.headers['content-type'], 'text/plain; charset=utf-8')
    assert.equal(missing.headers['x-error-page'], undefined)
    assert.match(missing.body, /^User-agent: \*\nAllow: \/\nDisallow: \//)

    // Everything else is the app's answer, byte for byte.
    const redirect = await get('redirect')
    assert.deepEqual([redirect.status, redirect.headers.location, redirect.body], [301, 'https://www.example.com/robots.txt', ''])
    const auth = await get('auth')
    assert.deepEqual([auth.status, auth.headers['www-authenticate'], auth.body], [401, 'Basic realm="staging"', 'login'])
    const error = await get('error')
    assert.deepEqual([error.status, error.body], [500, 'boom'])
    const html = await get('html')
    assert.deepEqual([html.status, html.body], [200, '<!doctype html><div id="root"></div>'])
    const early = await get('flushed')
    assert.deepEqual([early.status, early.body], [200, 'User-agent: *\nDisallow: /early\n'])
    const large = await get('big')
    assert.equal(large.status, 200)
    assert.equal(large.body, big)
    for (const name of ['gzip', 'mislabelled']) {
      const res = await get(name)
      assert.equal(res.status, 200, name)
      assert.deepEqual(res.bytes, zipped, name)
    }
    assert.equal((await get('gzip')).headers['content-encoding'], 'gzip')

    // HEAD is answered by the app alone.
    const headOnly = await raw(server.url, '/robots.txt', {}, 'HEAD')
    assert.equal(headOnly.status, 200)
    assert.equal(lured, 0)
    await plane.idle()
    assert.ok(plane.calls.every((c) => c.path.startsWith('/v1/sync')), 'robots.txt must not cause a control-plane round trip')
  } finally {
    await Promise.all([server.close(), attacker.close(), plane.close()])
  }
})

test('node adapter: behind a real proxy chain the client is found, a forged header is not, and the proxy is never contained', async (t) => {
  const plane = await mockControlPlane()
  t.after(() => plane.close())
  for (const trustedProxies of [LOOPBACK_PROXY, 1] as CounterRealmOptions['trustedProxies'][]) {
    plane.reset()
    const middleware = createNodeMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies })
    const reached: string[] = []
    const origin = await listen((req, res) => {
      middleware(req, res, () => {
        reached.push(String(req.headers['x-forwarded-for']))
        res.end('origin')
      })
    })
    // A reverse proxy as deployed in front of an app: it keeps what the client sent in
    // X-Forwarded-For and appends the peer it saw. The peer is supplied by the test,
    // because every connection here comes from loopback.
    const proxy = await listen(async (req, res) => {
      const { 'x-test-peer': peer, host: _host, connection: _connection, ...headers } = req.headers
      const prior = req.headers['x-forwarded-for']
      const upstream = await fetch(origin.url + req.url, {
        method: req.method,
        headers: { ...(headers as Record<string, string>), 'x-forwarded-for': prior ? `${prior}, ${peer}` : String(peer) },
      })
      res.writeHead(upstream.status, { 'content-type': upstream.headers.get('content-type') ?? 'text/plain' })
      res.end(await upstream.text())
    })
    const { templates } = await tenant(KEY_A)
    try {
      const victim = '203.0.113.70'
      const attacker = '198.51.100.99'
      const via = (peer: string, headers: Record<string, string> = {}) =>
        fetch(`${proxy.url}/api/v1/export`, { headers: { 'x-test-peer': peer, ...headers } })

      const probe = await fetch(`${proxy.url}${templates.openapiPath}`, { headers: { 'x-test-peer': '198.51.100.1' } })
      const canary = /API_KEY=(\S+)/.exec(await probe.text())![1]!

      // The attacker replays the canary, claiming in every header to be the victim.
      const forged = { 'x-forwarded-for': victim, 'fly-client-ip': victim, 'cf-connecting-ip': victim, 'x-real-ip': victim }
      const replay = await via(attacker, { ...forged, authorization: `Bearer ${canary}` })
      assert.equal(replay.status, 401)
      assert.equal(await replay.text(), LOCAL_401.body)
      // The victim is served; the attacker is contained, with or without the forged headers.
      assert.equal(await (await via(victim)).text(), 'origin')
      assert.equal((await via(attacker)).status, 401)
      assert.equal((await via(attacker, forged)).status, 401)
      // The proxy's own address is never in the table: other clients keep arriving through it.
      assert.equal(await (await via('203.0.113.71')).text(), 'origin')
      assert.equal(await (await via('2001:db8:40::7')).text(), 'origin')
      assert.deepEqual(reached, [victim, '203.0.113.71', '2001:db8:40::7'])

      await plane.idle()
      const alert = plane.events.find((e) => e.event_type === 'decoy_key_replay')!
      assert.equal(alert.ip_or_hash, attacker)
      assert.equal(alert.no_attribution, undefined)
      assert.deepEqual(plane.events.filter((e) => e.event_type === 'cohort_quarantined').map((e) => e.ip_or_hash), [attacker])
      assert.equal(plane.decoys[0]!.client_ip_ref, '198.51.100.1')
    } finally {
      await Promise.all([proxy.close(), origin.close()])
    }
  }
})

test('node adapter: a path with dot segments reaches api_only containment exactly as the client sent it', async () => {
  const plane = await mockControlPlane()
  plane.behaviour.sync = { quarantined_ips: [{ ip_or_hash: '198.51.100.120', expires_at_ms: inAnHour() }] }
  const middleware = createNodeMiddleware({
    apiKey: KEY_A,
    endpoint: plane.url,
    trustedProxies: LOOPBACK_PROXY,
    containmentScope: 'api_only',
  })
  const reached: string[] = []
  const server = await listen((req, res) => {
    middleware(req, res, () => {
      reached.push(req.url!)
      res.end('app')
    })
  })
  try {
    const from = (ip: string) => ({ 'x-forwarded-for': ip })
    await raw(server.url, '/', from('203.0.113.1'))
    await plane.idle()
    reached.length = 0

    const api = ['/api/users', '/x/../api/users', '/./api/users', '/static/%2e%2e/api/users', '/static/..%2fapi/users', '//api/users', '/a/b/../../graphql?query=1']
    for (const path of api) {
      const res = await raw(server.url, path, from('198.51.100.120'))
      assert.deepEqual([res.status, res.body], [401, LOCAL_401.body], path)
    }
    assert.deepEqual(reached, [])
    // Pages stay open to the contained address, and the API to everyone else.
    for (const path of ['/pricing', '/static/../pricing']) assert.equal((await raw(server.url, path, from('198.51.100.120'))).body, 'app', path)
    for (const path of api) assert.equal((await raw(server.url, path, from('203.0.113.2'))).body, 'app', path)
    // The app receives the path untouched.
    assert.deepEqual(reached.slice(0, 2), ['/pricing', '/static/../pricing'])
    await plane.idle()
  } finally {
    await Promise.all([server.close(), plane.close()])
  }
})

test('node adapter: hooks only on 200 HTML/JSON, the app\'s Link kept, bodies never touched; trap bodies previewed on mirage only', async (t) => {
  t.mock.method(console, 'warn', () => {})
  const plane = await mockControlPlane()
  const { templates } = await tenant(KEY_A)
  const hookLink = `<${templates.openapiPath}>; rel="describedby"`
  const middleware = createNodeMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: LOOPBACK_PROXY })
  const reached: string[] = []
  const server = await listen((req, res) => {
    middleware(req, res, async () => {
      assert.equal(req.listenerCount('data'), 0)
      assert.equal(req.readableDidRead, false)
      reached.push(`${req.method} ${req.url}`)
      if (req.url === '/dashboard') {
        res.setHeader('Content-Type', 'text/html; charset=utf-8')
        res.setHeader('Link', '</app.css>; rel="preload"')
        return void res.end('<html>ok</html>')
      }
      if (req.url === '/api/health') {
        res.writeHead(200, { 'Content-Type': 'application/json', Link: '</docs>; rel="help"' })
        return void res.end('{"ok":true}')
      }
      if (req.url === '/multi-link') {
        res.setHeader('Content-Type', 'text/html')
        res.setHeader('Link', ['</a.css>; rel="preload"', '</b.js>; rel="modulepreload"'])
        return void res.end('<html>multi</html>')
      }
      if (req.url === '/custom-map') {
        res.writeHead(200, { 'Content-Type': 'text/html', 'X-SourceMap': '/existing.js.map' })
        return void res.end('<html>custom</html>')
      }
      const status = /^\/status\/(\d+)$/.exec(req.url!)
      if (status) {
        res.writeHead(Number(status[1]), { 'Content-Type': 'text/html', Link: '</err.css>; rel="preload"', Location: '/login' })
        return void res.end('<html>status</html>')
      }
      if (req.url === '/implicit-404') {
        res.statusCode = 404
        res.setHeader('Content-Type', 'application/json')
        return void res.end('{"error":"not found"}')
      }
      if (req.url === '/logo.png') {
        res.writeHead(200, { 'Content-Type': 'image/png' })
        return void res.end('PNG')
      }
      if (req.url === '/api/webhooks/stripe') {
        res.setHeader('Content-Type', 'application/json')
        return void res.end(await readBody(req))
      }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end('{"origin":true}')
    })
  })
  const send = (path: string, ip: string, init: RequestInit = {}) =>
    fetch(server.url + path, { ...init, redirect: 'manual', headers: { 'x-forwarded-for': ip, ...(init.headers as object) } })

  try {
    // 200 HTML (setHeader + end): X-SourceMap added, Link appended to the app's own.
    const htmlRes = await send('/dashboard', '203.0.113.10')
    assert.equal(htmlRes.status, 200)
    assert.equal(htmlRes.headers.get('x-sourcemap'), templates.sourcemapPath)
    assert.equal(htmlRes.headers.get('link'), `</app.css>; rel="preload", ${hookLink}`)
    assert.equal(await htmlRes.text(), '<html>ok</html>')

    // 200 JSON (writeHead with explicit headers), and an app that sets several Link values.
    const jsonRes = await send('/api/health', '203.0.113.10')
    assert.equal(jsonRes.headers.get('x-sourcemap'), templates.sourcemapPath)
    assert.equal(jsonRes.headers.get('link'), `</docs>; rel="help", ${hookLink}`)
    const multi = await send('/multi-link', '203.0.113.10')
    assert.equal(multi.headers.get('link'), `</a.css>; rel="preload", </b.js>; rel="modulepreload", ${hookLink}`)

    // An existing X-SourceMap is the app's and stays.
    const customMapRes = await send('/custom-map', '203.0.113.10')
    assert.equal(customMapRes.headers.get('x-sourcemap'), '/existing.js.map')
    assert.equal(customMapRes.headers.get('link'), hookLink)

    // Anything but a 200 is left exactly as the app sent it.
    for (const status of [201, 301, 302, 401, 403, 404, 500, 503]) {
      const res = await send(`/status/${status}`, '203.0.113.10')
      assert.equal(res.status, status)
      assert.equal(res.headers.get('x-sourcemap'), null, String(status))
      assert.equal(res.headers.get('link'), '</err.css>; rel="preload"', String(status))
    }
    const implicit = await send('/implicit-404', '203.0.113.10')
    assert.deepEqual([implicit.status, implicit.headers.get('x-sourcemap'), implicit.headers.get('link')], [404, null, null])
    const img = await send('/logo.png', '203.0.113.10')
    assert.deepEqual([img.headers.get('x-sourcemap'), img.headers.get('link')], [null, null])

    // Webhooks: no hooks, body delivered whole, nothing sent anywhere.
    const webhookBody = JSON.stringify({ event: 'invoice.paid', raw: 'y'.repeat(50_000) })
    const wh = await send('/api/webhooks/stripe', '203.0.113.10', { method: 'POST', body: webhookBody })
    assert.equal(wh.headers.get('x-sourcemap'), null)
    assert.equal(await wh.text(), webhookBody)
    assert.ok(plane.calls.every((c) => c.path.startsWith('/v1/sync')))

    // A mirage endpoint POST: at most 2,048 bytes of body and the caller's custom headers go upstream.
    const largeBody = JSON.stringify({ query: "1' OR '1'='1", pad: 'z'.repeat(4000) })
    const mirageRes = await send(`${templates.miragePath}/run`, '198.51.100.50', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-tenant-org': 'org_shadow', cookie: 'session=must_never_be_sent' },
      body: largeBody,
    })
    assert.equal(mirageRes.status, 200)
    const mirageDecoy = plane.decoys.at(-1)!
    assert.equal(mirageDecoy.probe_kind, 'mirage_endpoint')
    assert.equal(mirageDecoy.decoy_body_preview, largeBody.slice(0, 2048))
    assert.equal(mirageDecoy.probe_headers?.['x-tenant-org'], 'org_shadow')
    assert.equal(mirageDecoy.probe_headers?.cookie, undefined)
    assert.ok(!plane.calls.some((c) => c.raw.includes('must_never_be_sent')))

    // A canary replayed against an ordinary route: the local 401, body unread, no decoy round trip,
    // and it stays that way when the control plane is down.
    const probe = await send(templates.openapiPath, '198.51.100.51')
    const key = /API_KEY=(\S+)/.exec(await probe.text())![1]!
    const [reachedBefore, decoysBefore] = [reached.length, plane.decoys.length]
    const replay = await send('/api/v1/export', '198.51.100.52', {
      method: 'POST',
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      body: '{"format":"csv"}',
    })
    assert.equal(replay.status, 401)
    assert.equal(replay.headers.get('www-authenticate'), 'Bearer error="invalid_token"')
    assert.equal(replay.headers.get('content-type'), 'application/json')
    assert.equal(await replay.text(), LOCAL_401.body)
    assert.equal((await send('/api/v1/invoices', '198.51.100.52')).status, 401)
    plane.behaviour.mode = '503'
    assert.equal((await send('/api/v1/invoices', '198.51.100.52')).status, 401)
    assert.equal((await send('/api/v1/export', '198.51.100.53', { headers: { authorization: `Bearer ${key}` } })).status, 401)
    assert.equal(reached.length, reachedBefore)
    assert.equal(plane.decoys.length, decoysBefore)
    await plane.idle()
    assert.ok(!plane.calls.some((c) => c.raw.includes('"format"')))
  } finally {
    await Promise.all([server.close(), plane.close()])
  }
})

test('node adapter: a binary decoy arrives byte for byte with its Content-Length, HEAD sends the headers alone, and a malformed one goes to the app', async (t) => {
  const plane = await mockControlPlane()
  t.after(() => plane.close())
  const sql = '-- PostgreSQL database dump\n\nCOPY public.accounts (id, email) FROM stdin;\n1\tops@acme.dev\n\\.\n'
  const gz = gzipSync(sql)
  const index = Buffer.concat([Buffer.from('DIRC'), Buffer.from(Uint8Array.from({ length: 256 }, (_, i) => i)), Buffer.from([0xff, 0xfe, 0x80, 0x00])])
  let binary: unknown = gz.toString('base64')
  plane.behaviour.onDecoy = (request) => {
    if (request.path === '/db.sql.gz') return { status: 200, headers: { 'content-type': 'application/x-gzip' }, body: sql, body_b64: binary }
    if (request.path === '/.git/index') return { status: 200, headers: { 'content-type': 'application/octet-stream' }, body: '', body_b64: index.toString('base64') }
    return null
  }
  const middleware = createNodeMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: 0, dotfiles: true })
  const server = await listen((req, res) => middleware(req, res, () => void res.writeHead(404, { 'content-type': 'text/html' }).end('<h1>app 404</h1>')))
  t.after(() => server.close())

  const got = await raw(server.url, '/db.sql.gz')
  assert.equal(got.status, 200)
  assert.ok(got.bytes.equals(gz), 'the bytes changed on the way')
  assert.deepEqual([got.bytes[0], got.bytes[1]], [0x1f, 0x8b])
  assert.throws(() => new TextDecoder('utf-8', { fatal: true }).decode(got.bytes))
  assert.equal(gunzipSync(got.bytes).toString(), sql)
  assert.equal(got.headers['content-length'], String(gz.byteLength))
  assert.equal(got.headers['content-type'], 'application/x-gzip')
  assert.equal(got.headers['content-encoding'], undefined)
  assert.equal(got.headers['transfer-encoding'], undefined)
  assert.equal(got.headers['x-sourcemap'], undefined)
  assert.equal(got.headers.link, undefined)

  // HEAD: the length of the bytes that GET sends, and no body.
  const head = await raw(server.url, '/db.sql.gz', {}, 'HEAD')
  assert.equal(head.status, 200)
  assert.equal(head.bytes.byteLength, 0)
  assert.equal(head.headers['content-length'], String(gz.byteLength))
  assert.equal(head.headers['content-type'], 'application/x-gzip')

  const idx = await raw(server.url, '/.git/index')
  assert.ok(idx.bytes.equals(index))
  assert.equal(idx.headers['content-length'], String(index.byteLength))

  // A value that does not decode is a malformed reply: the probe reaches the app, as with any other one.
  binary = `${gz.toString('base64')}*`
  const failed = await raw(server.url, '/db.sql.gz')
  assert.deepEqual([failed.status, failed.body], [404, '<h1>app 404</h1>'])
  await plane.idle()
})

test('node adapter: custom x- headers on a trap path are forwarded in the order they arrived, eight at most and within the byte limits; an ordinary route sends nothing', async (t) => {
  t.mock.method(console, 'warn', () => {})
  const plane = await mockControlPlane()
  t.after(() => plane.close())
  const { templates } = await tenant(KEY_A)
  const middleware = createNodeMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: 0 })
  const server = await listen((req, res) => middleware(req, res, () => void res.end('app')))
  t.after(() => server.close())
  const sent = () => plane.decoys.at(-1)!.probe_headers ?? {}

  await raw(server.url, templates.miragePath, {
    'X-Zone': 'eu-1', 'x-build-sig': 'ab12', 'Content-Type': 'text/plain', 'X-Plan-Tier': 'gold', cookie: 'sid=never-forward-this',
    'x-session-id': 'never-forward-this', 'x-real-ip': '203.0.113.9', 'x-wide': 'é'.repeat(65), 'x-long': 'v'.repeat(129), 'x-fits': 'é'.repeat(64),
  })
  assert.deepEqual(Object.entries(sent()), [
    ['content-type', 'text/plain'], ['x-zone', 'eu-1'], ['x-build-sig', 'ab12'], ['x-plan-tier', 'gold'], ['x-fits', 'é'.repeat(64)],
  ])

  // Ten arrive in descending order: the first eight to arrive go, not the first eight of the alphabet.
  await raw(server.url, templates.miragePath, Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`x-n${9 - i}`, `v${9 - i}`])))
  assert.deepEqual(Object.keys(sent()), ['x-n9', 'x-n8', 'x-n7', 'x-n6', 'x-n5', 'x-n4', 'x-n3', 'x-n2'])

  // An ordinary route: the app answers, no decoy is asked for, and nothing the caller sent leaves the process.
  const ordinary = await raw(server.url, '/api/orders', { 'x-plan-tier': 'gold-9f2c', 'content-type': 'application/json' })
  assert.equal(ordinary.body, 'app')
  await plane.idle()
  assert.equal(plane.decoys.length, 2)
  assert.ok(plane.calls.every((c) => !/never-forward-this|gold-9f2c|203\.0\.113\.9/.test(c.raw)))
})

test('node adapter: default dotfiles: false leaves static probe files to the app while signed hooks/robots serve decoys; dotfiles: true re-enables them', async (t) => {
  const plane = await mockControlPlane()
  t.after(() => plane.close())
  const { keys, templates } = await tenant(KEY_A)

  // Default options (dotfiles omitted -> false).
  const defaultMw = createNodeMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: LOOPBACK_PROXY })
  const reached: string[] = []
  const defaultServer = await listen((req, res) => {
    defaultMw(req, res, () => {
      reached.push(req.url!)
      if (req.url === '/') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return void res.end('<html>ok</html>')
      }
      if (req.url === '/robots.txt') {
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
        return void res.end('User-agent: *\nAllow: /\n')
      }
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' })
      res.end('app 404')
    })
  })
  t.after(() => defaultServer.close())

  // Static dotfiles pass straight through to the app's 404 with zero /v1/decoy calls.
  const staticProbes = ['/.env', '/.env.production', '/.git/config', '/.git/HEAD', '/wp-config.php', '/dump.sql', '/terraform.tfstate', '/mcp.json']
  for (const probePath of staticProbes) {
    const res = await fetch(defaultServer.url + probePath, { headers: { 'x-forwarded-for': '198.51.100.10' } })
    assert.equal(res.status, 404, probePath)
    assert.equal(await res.text(), 'app 404', probePath)
  }
  assert.equal(plane.decoys.length, 0)
  assert.deepEqual(reached, staticProbes)

  // Link & X-SourceMap headers on GET / still point to working signed 200 decoys.
  const home = await fetch(`${defaultServer.url}/`, { headers: { 'x-forwarded-for': '198.51.100.10' } })
  assert.equal(home.status, 200)
  const smPath = home.headers.get('x-sourcemap')
  const linkHdr = home.headers.get('link')
  assert.equal(smPath, templates.sourcemapPath)
  assert.equal(linkHdr, `<${templates.openapiPath}>; rel="describedby"`)

  for (const signedPath of [templates.sourcemapPath, templates.openapiPath]) {
    const res = await fetch(defaultServer.url + signedPath, { headers: { 'x-forwarded-for': '198.51.100.10' } })
    assert.equal(res.status, 200, signedPath)
    assert.match(await res.text(), /API_KEY=/)
  }

  // /robots.txt appends only tenant-signed trap paths (zero static dotfiles).
  const robotsText = await (await fetch(`${defaultServer.url}/robots.txt`)).text()
  assert.doesNotMatch(robotsText, /\/\.env|\/\.git|wp-config|dump\.sql|terraform\.tfstate/i)
  const signedLure = robotsText.split('\n').find((line) => /^Disallow: \/\S+[0-9a-f]{24}\/$/.test(line))?.slice('Disallow: '.length)
  assert.ok(signedLure, 'expected signed lure Disallow line in robots.txt')
  assert.equal((await fetch(defaultServer.url + signedLure, { headers: { 'x-forwarded-for': '198.51.100.10' } })).status, 200)

  // K_drill fallback trap path works only with valid x-counterrealm-drill marker.
  const drillPath = await deriveDrillTrapPath(keys)
  assert.equal((await fetch(defaultServer.url + drillPath)).status, 404)
  const kAuth = Buffer.from(hkdfSync('sha256', KEY_A, 'counterrealm-v1', 'K_auth', 32))
  const kDrill = createHmac('sha256', kAuth).update('counterrealm-drill-v1').digest()
  const ts = Math.floor(Date.now() / 1000)
  const drillMarker = `${ts}.${createHmac('sha256', kDrill).update(`drill:${ts}`).digest('hex')}`
  assert.equal((await fetch(defaultServer.url + drillPath, { headers: { 'x-counterrealm-drill': drillMarker } })).status, 200)

  // Explicit opt-in: dotfiles: true serves 200 decoys on /.env and /.git/config.
  const optInMw = createNodeMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: LOOPBACK_PROXY, dotfiles: true })
  const optInServer = await listen((req, res) => optInMw(req, res, () => void res.writeHead(404).end('app 404')))
  t.after(() => optInServer.close())
  const envDecoy = await fetch(`${optInServer.url}/.env`, { headers: { 'x-forwarded-for': '198.51.100.11' } })
  assert.equal(envDecoy.status, 200)
  assert.match(await envDecoy.text(), /API_KEY=/)
  assert.equal((await fetch(`${optInServer.url}/.git/config`, { headers: { 'x-forwarded-for': '198.51.100.11' } })).status, 200)
  await plane.idle()
})

test('node adapter: omits X-SourceMap and Link on infrastructure healthcheck User-Agents while still rejecting canary credentials with 401', async (t) => {
  const plane = await mockControlPlane()
  t.after(() => plane.close())
  const { keys, templates } = await tenant(KEY_A)
  const canary = await mintToken(keys, 'stripe_like', { trapId: 77 }, 'sk_live_')
  const middleware = createNodeMiddleware({ apiKey: KEY_A, endpoint: plane.url, trustedProxies: LOOPBACK_PROXY })
  const server = await listen((req, res) => {
    middleware(req, res, () => {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
      res.end('{"ok":true}')
    })
  })
  t.after(() => server.close())

  // Normal client gets both hook headers.
  const normal = await fetch(`${server.url}/healthz`, {
    headers: { 'x-forwarded-for': '203.0.113.20', 'user-agent': 'Mozilla/5.0 (compatible; ExampleClient/1.0)' },
  })
  assert.equal(normal.status, 200)
  assert.equal(normal.headers.get('x-sourcemap'), templates.sourcemapPath)
  assert.equal(normal.headers.get('link'), `<${templates.openapiPath}>; rel="describedby"`)

  // Infrastructure healthcheck User-Agents get neither hook header, yet canary credentials still get 401.
  const probeAgents = [
    'kube-probe/1.31',
    'ELB-HealthChecker/2.0',
    'Fly-Healthcheck',
    'GoogleHC/1.0',
    'Vercel/1.0',
    'Checkly/1.0 (https://www.checklyhq.com)',
    'DatadogSynthetics',
    'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)',
  ]
  for (const ua of probeAgents) {
    const res = await fetch(`${server.url}/healthz`, {
      headers: { 'x-forwarded-for': '203.0.113.21', 'user-agent': ua },
    })
    assert.equal(res.status, 200, ua)
    assert.equal(res.headers.get('x-sourcemap'), null, `${ua}: X-SourceMap must be omitted`)
    assert.equal(res.headers.get('link'), null, `${ua}: Link must be omitted`)

    const replay = await fetch(`${server.url}/api/v1/export`, {
      headers: { 'x-forwarded-for': '198.51.100.77', 'user-agent': ua, authorization: `Bearer ${canary}` },
    })
    assert.equal(replay.status, 401, `${ua}: canary credential must still be rejected with 401`)
    assert.equal(await replay.text(), LOCAL_401.body, ua)
  }
  await plane.idle()
})

test('the built package loads as ESM and CommonJS, imports nothing, and ships no source maps or local paths', async () => {
  const names = [
    'createBypassHeader', 'createFetchMiddleware', 'createFireDrillToken', 'createNodeMiddleware',
    'middleware', 'proxy', 'withCounterRealm',
  ]
  const specifier = '@counterrealm/middleware'
  assert.deepEqual(Object.keys(await import(specifier)).sort(), names)
  const require = createRequire(import.meta.url)
  assert.deepEqual(Object.keys(require(specifier)).sort(), names)
  const manifest = require('../package.json')
  assert.deepEqual(manifest.dependencies, {})
  assert.deepEqual(manifest.files, ['dist', 'README.md', 'LICENSE'])
  const { readdirSync, readFileSync } = await import('node:fs')
  const { fileURLToPath } = await import('node:url')
  const root = new URL('../dist/', import.meta.url)
  const here = fileURLToPath(new URL('../', import.meta.url))
  const files = readdirSync(root, { recursive: true }) as string[]
  assert.ok(files.some((file) => file.endsWith('index.js')))
  for (const file of files) {
    assert.ok(!file.endsWith('.map'), `${file}: source maps are not shipped`)
    if (!/\.(?:js|ts|json)$/.test(file)) continue
    const code = readFileSync(new URL(file, root), 'utf8')
    assert.ok(!code.includes(here) && !code.includes('sourceMappingURL'), `${file} refers to the build machine`)
    if (!file.endsWith('.js')) continue
    assert.doesNotMatch(code, /^(?:import|export) .*from ["'](?!\.)|^[^*]*\brequire\(["'](?!\.)/m, file)
    assert.doesNotMatch(code, /\bimport\(["'](?!\.)/, file)
    assert.doesNotMatch(code, /setInterval|globalThis\.fetch\s*=/, file)
  }
})
