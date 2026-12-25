import assert from 'node:assert/strict'
import { test } from 'node:test'
import { middleware, proxy } from '../src/index.js'
import { mintToken } from '../src/crypto.js'
import { background, KEY_A, LOCAL_401, mockControlPlane, ORIGIN, tenant } from './helpers.js'

// The zero-configuration exports read the key from the environment on the first request.
// This file runs in its own process, so setting it here affects no other test.
test('`export { proxy }` refuses canaries, trusts no client-chosen address, and adds no header to "continue"', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {})
  const plane = await mockControlPlane()
  process.env.COUNTERREALM_API_KEY = `  ${KEY_A}\n`
  process.env.COUNTERREALM_ENDPOINT = `${plane.url}/`
  try {
    assert.equal(middleware, proxy)
    const { keys, templates } = await tenant(KEY_A)
    const canary = await mintToken(keys, 'stripe_like', { trapId: 90 }, 'sk_live_')
    const work = background()
    const event = { waitUntil: work.waitUntil }
    const send = (path: string, headers: Record<string, string> = {}, init: RequestInit = {}) =>
      proxy(new Request(ORIGIN + path, { ...init, headers }), event)
    const victim = '203.0.113.80'
    const claims = { 'x-forwarded-for': victim, 'x-real-ip': victim, 'fly-client-ip': victim, 'cf-connecting-ip': victim }

    // An ordinary request: "continue", and nothing else. No Link to replace the route's own,
    // no X-SourceMap on a route that may turn out to be a 404.
    for (const path of ['/', '/pricing', '/no-such-page', '/api/data', '/robots.txt']) {
      assert.deepEqual([...(await send(path, claims)).headers], [['x-middleware-next', '1']], path)
    }

    // The server is reached directly and the client writes its own X-Forwarded-For.
    const replayRequest = new Request(`${ORIGIN}/api/v1/export`, {
      method: 'POST',
      body: '{"all":true}',
      headers: { ...claims, authorization: `Bearer ${canary}` },
    })
    const replay = await proxy(replayRequest, event)
    assert.equal(replay.status, 401)
    assert.deepEqual(Object.fromEntries(replay.headers), LOCAL_401.headers)
    assert.equal(await replay.text(), LOCAL_401.body)
    assert.equal(replayRequest.bodyUsed, false)
    // Decoys are still served.
    const probe = await send('/.env', claims)
    assert.equal(probe.status, 200)
    assert.match(await probe.text(), /API_KEY=/)
    assert.equal((await send(templates.sourcemapPath, claims)).status, 200)
    // The address named in the headers is not quarantined: its next request continues.
    assert.deepEqual([...(await send('/api/v1/export', claims)).headers], [['x-middleware-next', '1']])
    await work.settled()

    assert.ok(plane.events.length >= 3)
    assert.ok(plane.events.every((e) => e.ip_or_hash === '' && e.no_attribution === true))
    assert.ok(plane.decoys.every((d) => d.client_ip_ref === '' && d.stack_hint === 'nextjs'))
    assert.ok(!plane.events.some((e) => e.event_type === 'cohort_quarantined'))
    assert.ok(!plane.calls.some((c) => c.raw.includes(victim)))
    assert.ok(plane.calls.every((c) => c.authorization === `Bearer ${keys.authToken}`))
    const lines = warn.mock.calls.map((c) => String(c.arguments[0]))
    assert.equal(lines.filter((line) => /ipSource/.test(line)).length, 1)
    assert.ok(lines.every((line) => !line.includes(KEY_A)))
  } finally {
    delete process.env.COUNTERREALM_API_KEY
    delete process.env.COUNTERREALM_ENDPOINT
    await plane.close()
  }
})
