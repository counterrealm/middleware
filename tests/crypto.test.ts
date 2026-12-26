import assert from 'node:assert/strict'
import { randomBytes, randomUUID, createHash, createHmac, hkdfSync } from 'node:crypto'
import { test } from 'node:test'
import {
  deriveKeyring,
  mintToken,
  verifyAuthHeadersLocally,
  verifyDrillMarker,
  verifyTimestamp,
  verifyToken,
  type TokenShape,
} from '../src/crypto.js'
import {
  deriveDrillTrapPath,
  derivePathTemplates,
  matchHookPath,
  mintApiHop,
  mintArchiveHop,
  robotsTrapPaths,
  timeBucket,
  verifyDrillTrapPath,
  verifyHopPath,
} from '../src/paths.js'
import { KEY_A, KEY_B, tenant } from './helpers.js'

const SHAPES: TokenShape[] = ['stripe_like', 'custom_prefix', 'github_like', 'jwt_like']
const PREFIX = 'acme_live_'
const FORMATS: Record<TokenShape, RegExp> = {
  stripe_like: /^sk_live_51[0-9A-Za-z]{32}$/,
  custom_prefix: /^acme_live_[0-9A-Za-z]{32}$/,
  github_like: /^ghp_[0-9A-Za-z]{36}$/,
  jwt_like: /^eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[\w-]+\.[\w-]{43}$/,
}

/** The secret-bearing part, without the prefix every vendor token shares. */
function body(shape: TokenShape, token: string): string {
  if (shape === 'jwt_like') return JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString()).jti
  if (shape === 'github_like') return token.slice(4, 34)
  return token.slice(10)
}

test('K_auth is standard HKDF-SHA256, so the control plane can derive it', async () => {
  const { keys } = await tenant(KEY_A)
  const expected = Buffer.from(hkdfSync('sha256', KEY_A, 'counterrealm-v1', 'K_auth', 32)).toString('base64url')
  assert.equal(keys.authToken, expected)
})

test('100 tokens verify for tenant A in under 0.1ms each and never for tenant B', async () => {
  const [a, b] = await Promise.all([tenant(KEY_A), tenant(KEY_B)])
  const minted: { shape: TokenShape; token: string; trapId: number }[] = []
  for (let i = 0; i < 100; i++) {
    const shape = SHAPES[i % 4]!
    const token = await mintToken(a.keys, shape, { trapId: 1000 + i, reconIpHash: 2741 }, PREFIX)
    assert.match(token, FORMATS[shape])
    minted.push({ shape, token, trapId: 1000 + i })
  }

  for (let round = 0; round < 5; round++) for (const { token } of minted) await verifyToken(a.keys, token, PREFIX)
  const start = performance.now()
  for (const { token } of minted) await verifyToken(a.keys, token, PREFIX)
  const perToken = (performance.now() - start) / minted.length
  assert.ok(perToken < 0.1, `verification took ${perToken.toFixed(4)}ms`)

  for (const { token, trapId } of minted) {
    const metadata = await verifyToken(a.keys, token, PREFIX)
    assert.equal(metadata?.trapId, trapId)
    assert.equal(metadata?.reconIpHash, 2741)
    assert.equal(metadata?.isFireDrill, false)
    assert.ok(Math.abs(metadata!.issuedMinute - (Math.floor(Date.now() / 60_000) & 0xffffff)) <= 1)
    assert.equal(await verifyToken(b.keys, token, PREFIX), null)
  }

  // No substring of 5+ characters recurs across token bodies.
  const seen = new Map<string, number>()
  minted.forEach(({ shape, token }, index) => {
    const text = body(shape, token)
    for (let i = 0; i + 5 <= text.length; i++) {
      const gram = text.slice(i, i + 5)
      const owner = seen.get(gram)
      if (owner === undefined) seen.set(gram, index)
    }
    assert.doesNotMatch(token, /_cr_|cr_wm|syn_decoy|counterrealm/i)
  })
  for (const [gram] of seen) {
    const holders = minted.filter(({ shape, token }) => body(shape, token).includes(gram)).length
    assert.ok(holders <= 2, `"${gram}" appears in ${holders} tokens`)
  }
})

test('no character position in a token body gives it away', async () => {
  const { keys } = await tenant(KEY_A)
  for (const shape of ['stripe_like', 'github_like'] as const) {
    const bodies = await Promise.all(
      Array.from({ length: 600 }, async () => body(shape, await mintToken(keys, shape, { trapId: 7 }, PREFIX))),
    )
    for (let i = 0; i < bodies[0]!.length; i++) {
      const counts = new Map<string, number>()
      for (const text of bodies) counts.set(text[i]!, (counts.get(text[i]!) ?? 0) + 1)
      // Expected about 10 of 600 per character.
      assert.ok(Math.max(...counts.values()) < 40, `${shape} position ${i} is biased`)
      assert.ok(counts.size > 50, `${shape} position ${i} uses ${counts.size} characters`)
    }
  }
})

test('1,000 genuine credentials and every tampered canary are rejected', async () => {
  const { keys } = await tenant(KEY_A)
  const alnum = (n: number) => {
    let out = ''
    while (out.length < n) out += randomBytes(n).toString('base64').replace(/[^0-9A-Za-z]/g, '')
    return out.slice(0, n)
  }
  const jwt = (jti: string) =>
    [{ alg: 'HS256', typ: 'JWT' }, { sub: 'user', jti }]
      .map((part) => Buffer.from(JSON.stringify(part)).toString('base64url'))
      .join('.') + `.${randomBytes(32).toString('base64url')}`
  for (let i = 0; i < 1000; i++) {
    const token = [
      () => `sk_live_51${alnum(32)}`,
      () => `${PREFIX}${alnum(32)}`,
      () => `ghp_${alnum(36)}`,
      () => jwt(randomUUID()),
      () => jwt(randomBytes(23).toString('base64url')),
    ][i % 5]!()
    assert.equal(await verifyToken(keys, token, PREFIX), null)
  }
  const real = await mintToken(keys, 'stripe_like', { trapId: 9 }, PREFIX)
  for (let i = 10; i < real.length; i++) {
    const forged = real.slice(0, i) + (real[i] === 'x' ? 'y' : 'x') + real.slice(i + 1)
    assert.equal(await verifyToken(keys, forged, PREFIX), null)
  }
  for (const junk of ['eyJ', 'eyJ.%%%.x', `eyJ${'a'.repeat(5000)}.b.c`, 'eyJ.bnVsbA.x']) {
    assert.equal(await verifyToken(keys, junk, PREFIX), null)
  }
})

test('every canary verifies, whatever the tenant prefix makes it look like', async () => {
  const [{ keys }, { keys: other }] = await Promise.all([tenant(KEY_A), tenant(KEY_B)])
  const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  // A prefix that is itself the header and payload of a well-formed JWT, with a jti of the canary's length.
  const jwtPrefix = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: 'svc', jti: 'A'.repeat(31) })}.`
  const prefixes: [prefix: string, rounds: number][] = [
    ['ey', 4000], // one body in 62 starts with "J"
    ['e', 4000], // one in 3,844 starts with "yJ"
    ['', 500],
    ['eyJ', 500],
    ['eyJhbGciOi.', 500],
    ['eyJhbGciOi.e30.', 500],
    [jwtPrefix, 500],
    ['ghp_', 500],
    ['ghp_0a1B', 500], // the length of a GitHub token
    ['sk_live_51', 500],
    [PREFIX, 500],
  ]
  for (const [prefix, rounds] of prefixes) {
    let opensLikeJwt = 0
    for (let i = 0; i < rounds; i++) {
      const input = { trapId: 7 + (i % 5), reconIpHash: i % 4096, issuedMinute: 100 + i, deterministicKey: `prefix:${i}` }
      const token = await mintToken(keys, 'custom_prefix', input, prefix)
      assert.deepEqual(
        await verifyToken(keys, token, prefix),
        { trapId: input.trapId, issuedMinute: input.issuedMinute, reconIpHash: input.reconIpHash, isFireDrill: false },
        `prefix ${JSON.stringify(prefix)}: ${token} did not verify`,
      )
      assert.equal(await verifyToken(other, token, prefix), null)
      // One changed character of the body is one too many.
      const at = prefix.length + (i % 32)
      const forged = token.slice(0, at) + (token[at] === 'x' ? 'y' : 'x') + token.slice(at + 1)
      assert.equal(await verifyToken(keys, forged, prefix), null)
      if (token.startsWith('eyJ')) opensLikeJwt++
    }
    if (prefix === 'ey') assert.ok(opensLikeJwt >= 20, `only ${opensLikeJwt} of ${rounds} bodies completed "eyJ"`)
    if (prefix.startsWith('eyJ')) assert.equal(opensLikeJwt, rounds)
  }

  // With no prefix at all, one body in 238,328 opens like a JWT. This is one of them.
  const found = await mintToken(
    keys,
    'custom_prefix',
    { trapId: 81, isFireDrill: true, issuedMinute: 1, deterministicKey: 'opens-like-a-jwt:49492' },
    '',
  )
  assert.match(found, /^eyJ[0-9A-Za-z]{29}$/)
  assert.deepEqual(await verifyToken(keys, found, ''), { trapId: 81, issuedMinute: 1, reconIpHash: 0, isFireDrill: true })
  // Found by search: under this prefix the canary is also a well-formed GitHub token, checksum
  // included. The checksum matching does not stop it being verified by its prefix.
  const vectorKeys = await deriveKeyring('parity-vector-key-not-a-secret')
  const githubShaped = await mintToken(
    vectorKeys,
    'custom_prefix',
    { trapId: 4242, reconIpHash: 99, issuedMinute: 777, deterministicKey: 'github-shaped:859' },
    'ghp_SAPJ',
  )
  assert.match(githubShaped, /^ghp_[0-9A-Za-z]{36}$/)
  assert.deepEqual(await verifyToken(vectorKeys, githubShaped, 'ghp_SAPJ'), {
    trapId: 4242,
    issuedMinute: 777,
    reconIpHash: 99,
    isFireDrill: false,
  })
  assert.equal(await verifyToken(vectorKeys, githubShaped, 'ghp_0000'), null)

  // It is recognised wherever a credential is read, and only with the prefix it was minted under.
  const reader = (authorization: string) => ({
    get: (name: string) => (name === 'authorization' ? authorization : null),
    keys: () => ['authorization'],
  })
  const eyCanary = await (async () => {
    for (let i = 0; ; i++) {
      const token = await mintToken(keys, 'custom_prefix', { trapId: 12, deterministicKey: `bearer:${i}` }, 'ey')
      if (token.startsWith('eyJ')) return token
    }
  })()
  assert.equal((await verifyAuthHeadersLocally(keys, reader(`Bearer ${eyCanary}`), { tokenPrefix: 'ey' }))?.trapId, 12)
  assert.equal(await verifyAuthHeadersLocally(keys, reader(`Bearer ${eyCanary}`), { tokenPrefix: PREFIX }), null)

  // The other shapes are unchanged under such a prefix: a JWT canary is read as a JWT (with or
  // without its signature), and a GitHub-shaped one by its checksum.
  for (const prefix of ['ey', 'eyJ', jwtPrefix, 'ghp_0a1B']) {
    const jwt = await mintToken(keys, 'jwt_like', { trapId: 33 }, prefix)
    assert.equal((await verifyToken(keys, jwt, prefix))?.trapId, 33)
    assert.equal((await verifyToken(keys, jwt.split('.').slice(0, 2).join('.'), prefix))?.trapId, 33)
    assert.equal((await verifyToken(keys, await mintToken(keys, 'github_like', { trapId: 34 }, prefix), prefix))?.trapId, 34)
    assert.equal((await verifyToken(keys, await mintToken(keys, 'stripe_like', { trapId: 35 }, prefix), prefix))?.trapId, 35)
  }
  // A well-formed JWT or GitHub token that is not ours still verifies as nothing.
  const foreignJwt = `${b64({ alg: 'HS256' })}.${b64({ jti: randomBytes(23).toString('base64url') })}.${randomBytes(32).toString('base64url')}`
  for (const prefix of ['ey', 'eyJ', jwtPrefix, PREFIX]) assert.equal(await verifyToken(keys, foreignJwt, prefix), null)
})

test('tokens are found in every supported header, and by synced digest', async () => {
  const { keys } = await tenant(KEY_A)
  const token = await mintToken(keys, 'stripe_like', { trapId: 77 }, PREFIX)
  const find = (headers: Record<string, string>, revokedDigests?: Set<string>) =>
    verifyAuthHeadersLocally(keys, new Headers(headers), { tokenPrefix: PREFIX, ...(revokedDigests && { revokedDigests }) })
  const basic = (text: string) => `Basic ${Buffer.from(text).toString('base64')}`

  assert.equal((await find({ authorization: `Bearer ${token}` }))?.trapId, 77)
  assert.equal((await find({ authorization: token }))?.trapId, 77)
  assert.equal((await find({ authorization: basic(`${token}:`) }))?.trapId, 77)
  assert.equal((await find({ authorization: basic(`admin:${token}`) }))?.trapId, 77)
  assert.equal((await find({ 'x-api-key': token }))?.trapId, 77)
  assert.equal((await find({ 'api-key': token }))?.trapId, 77)
  assert.equal(await find({ authorization: 'Basic %%%' }), null)

  const lure = `0x${randomBytes(32).toString('hex')}`
  const digests = new Set([createHash('sha256').update(lure).digest('hex')])
  assert.equal(await find({ authorization: `Bearer ${lure}` }), null)
  assert.equal((await find({ authorization: `Bearer ${lure}` }, digests))?.trapId, 0)
})

test('tokens are looked for in the three credential headers only; the query string is opt-in per call', async () => {
  const { keys } = await tenant(KEY_A)
  const token = await mintToken(keys, 'stripe_like', { trapId: 78 }, PREFIX)
  const find = (headers: Record<string, string>, queryKey?: string) =>
    verifyAuthHeadersLocally(keys, new Headers(headers), { tokenPrefix: PREFIX, ...(queryKey && { queryKey }) })
  assert.equal((await find({ authorization: `Bearer ${token}` }))?.source, 'bearer')
  assert.equal((await find({ authorization: `Basic ${Buffer.from(`u:${token}`).toString('base64')}` }))?.source, 'basic')
  assert.equal((await find({ 'x-api-key': token }))?.source, 'header')
  assert.equal((await find({}, token))?.source, 'query')
  for (const name of ['cookie', 'x-auth-token', 'x-access-token', 'proxy-authorization', 'token']) {
    assert.equal(await find({ [name]: token }), null, name)
    assert.equal(await find({ [name]: `api_key=${token}` }), null, name)
  }
})

test('signed hop URLs round-trip, carry their cohort, resist tampering and differ per tenant', async () => {
  const [a, b] = await Promise.all([tenant(KEY_A), tenant(KEY_B)])
  for (const hopDepth of [0, 1, 7, 15]) {
    for (const trapId of [1, 1042, 4095]) {
      for (const boundHash of [null, 0, 1, 2741, 4095]) {
        for (const [mint, kind] of [[mintApiHop, 'polymorphic_hop'], [mintArchiveHop, 'crawl_maze']] as const) {
          const path = await mint(a.keys, a.templates, hopDepth, trapId, boundHash)
          assert.deepEqual(await verifyHopPath(a.keys, a.templates, path), { kind, hopDepth, trapId, boundHash })
          assert.equal(await verifyHopPath(b.keys, b.templates, path), null)
          // Right template, wrong key.
          assert.equal(await verifyHopPath(b.keys, a.templates, path), null)
          assert.equal(await verifyHopPath(a.keys, a.templates, `${path}x`), null)
        }
      }
    }
  }
  // Every single-character change to the slug is rejected, whichever field it lands in.
  const path = await mintApiHop(a.keys, a.templates, 3, 77, 1234)
  const slugAt = a.templates.apiStem.length
  for (let i = slugAt; i < path.length; i++) {
    const forged = path.slice(0, i) + (path[i] === '0' ? '1' : '0') + path.slice(i + 1)
    assert.equal(await verifyHopPath(a.keys, a.templates, forged), null, `position ${i - slugAt}`)
  }
  assert.notDeepEqual(await robotsTrapPaths(a.keys, a.templates), await robotsTrapPaths(b.keys, b.templates))
})

test('a signed hop URL names the cohort it was minted for and stops verifying after two hours', async () => {
  const { keys, templates } = await tenant(KEY_A)
  const now = timeBucket()
  for (const mint of [mintApiHop, mintArchiveHop]) {
    const fresh = await mint(keys, templates, 2, 9, 1234, now)
    assert.equal((await verifyHopPath(keys, templates, fresh, now))?.boundHash, 1234)
    // Still good in the hour after it was minted, gone in the one after that.
    assert.equal((await verifyHopPath(keys, templates, fresh, now + 1))?.boundHash, 1234)
    assert.equal(await verifyHopPath(keys, templates, fresh, now + 2), null)
    assert.equal(await verifyHopPath(keys, templates, fresh, now - 1), null)
    // The same claims in a later hour give a different URL: nothing static to share.
    assert.notEqual(await mint(keys, templates, 2, 9, 1234, now + 1), fresh)
    // Another cohort's URL for the same trap is a different URL too.
    assert.notEqual(await mint(keys, templates, 2, 9, 1235, now), fresh)
  }
  // The robots.txt lure is bound to nobody and rotates with the hour.
  const [stemA, stemB, apiStem, lure] = await robotsTrapPaths(keys, templates, now)
  assert.deepEqual([stemA, stemB, apiStem], [...templates.archiveStems, templates.apiStem])
  assert.deepEqual(await verifyHopPath(keys, templates, lure!, now), {
    kind: 'crawl_maze', hopDepth: 0, trapId: (await verifyHopPath(keys, templates, lure!, now))!.trapId, boundHash: null,
  })
  assert.notEqual((await robotsTrapPaths(keys, templates, now + 1))[3], lure)
})

test('hook, maze and API-hop paths share no literal across tenants', async () => {
  const tenants = await Promise.all(
    Array.from({ length: 48 }, async (_, i) => derivePathTemplates(await deriveKeyring(`tenant-key-${i}-for-path-test`))),
  )
  // What a scanner could put in a signature: the path with its keyed hex removed.
  const literal = (path: string) => path.replace(/[0-9a-f]{4,}/g, '#')
  const fields: [string, (t: (typeof tenants)[number]) => string][] = [
    ['sourcemapPath', (t) => t.sourcemapPath],
    ['openapiPath', (t) => t.openapiPath],
    ['openapiPrefix', (t) => t.openapiPrefix],
    ['miragePath', (t) => t.miragePath],
    ['apiStem', (t) => t.apiStem],
    ['archiveStems[0]', (t) => t.archiveStems[0]],
    ['archiveStems[1]', (t) => t.archiveStems[1]],
  ]
  for (const [name, read] of fields) {
    const literals = new Set(tenants.map((t) => literal(read(t))))
    assert.ok(literals.size >= 24, `${name}: only ${literals.size} distinct shapes across 48 tenants`)
    assert.equal(new Set(tenants.map(read)).size, 48, `${name} repeats between tenants`)
    // No leading directory is common to everyone either.
    const firstSegments = new Set(tenants.map((t) => read(t).split('/')[1]))
    assert.ok(firstSegments.size >= 5, `${name}: first path segment has ${firstSegments.size} values`)
  }
  // The stems that every install used to share are gone.
  for (const t of tenants) {
    assert.doesNotMatch(
      [t.sourcemapPath, t.openapiPath, t.miragePath, t.openapiPrefix].join('\n'),
      /billing-guard|\/api\/internal\/v2\/spec-|\/api\/internal\/v2\/billing\/settlements-|\/api\/internal\/v2\/ops/,
    )
  }
  assert.ok(new Set(tenants.map((t) => t.cacheControl)).size >= 4)

  // Derivation: HKDF-Expand over K_path_mac with a label per stem, so it is reproducible outside this package.
  const [a, b] = await Promise.all([tenant(KEY_A), tenant(KEY_B)])
  const kPathMac = Buffer.from(hkdfSync('sha256', KEY_A, 'counterrealm-v1', 'K_path_mac', 32))
  const block = (name: string) =>
    createHmac('sha256', kPathMac).update(`counterrealm/stem/${name}/v2`).update(Buffer.from([1])).digest('hex')
  for (const [name, path] of [['sourcemap', a.templates.sourcemapPath], ['openapi', a.templates.openapiPath], ['mirage', a.templates.miragePath]] as const) {
    const keyed = /[0-9a-f]{8,16}(?![0-9a-f])/.exec(path.slice(path.lastIndexOf('/')))![0]
    assert.ok(block(name).includes(keyed), `${name} hex is not taken from its own HKDF block`)
  }
  assert.deepEqual(await derivePathTemplates(await deriveKeyring(KEY_A)), a.templates)

  assert.equal(matchHookPath(a.templates, a.templates.sourcemapPath), 'sourcemap_mirage')
  assert.equal(matchHookPath(a.templates, a.templates.openapiPath), 'openapi_gravity')
  assert.equal(matchHookPath(a.templates, a.templates.miragePath), 'mirage_endpoint')
  assert.equal(matchHookPath(a.templates, `${a.templates.miragePath}/tx_901`), 'mirage_endpoint')
  assert.equal(matchHookPath(a.templates, `${a.templates.openapiPrefix}/users`), 'mirage_endpoint')
  assert.equal(matchHookPath(a.templates, `${a.templates.miragePath}x`), null)
  for (const path of [b.templates.sourcemapPath, b.templates.openapiPath, b.templates.miragePath, b.templates.openapiPrefix]) {
    assert.equal(matchHookPath(a.templates, path), null)
  }
})

test('drill marker: known-answer vector, both signers, five-minute window, tampering', async () => {
  // A made-up key in the minted-key format, for cross-implementation parity.
  const sampleKey = 'cr_live_0123456789ABCDEFGHIJKLMNOPQRSTUV'
  const kAuth = Buffer.from(hkdfSync('sha256', sampleKey, 'counterrealm-v1', 'K_auth', 32))
  const kDrill = createHmac('sha256', kAuth).update('counterrealm-drill-v1').digest()
  assert.equal(kAuth.toString('base64url'), 'dGS11LBNmP4Ss6lK_-BAcSSE8MeKBkgEtZteTohxrMc')
  assert.equal(kDrill.toString('hex'), 'd00e0c9d84c510bd21ea3aabc6116d8c87aeb34ce0a20fee5bde67f728fe7a4a')

  const keys = await deriveKeyring(sampleKey)
  assert.equal(keys.authToken, 'dGS11LBNmP4Ss6lK_-BAcSSE8MeKBkgEtZteTohxrMc')
  // Timestamp 1798761600 = 2027-01-01T00:00:00Z. The window is lifted here so the vector never expires.
  const vector = '1798761600.1b9dc88a57c37cfa45fc8f808bdef3208ebd9982476ef7f572d5cb410de210c2'
  const anyAge = Number.MAX_SAFE_INTEGER
  assert.equal(await verifyTimestamp(keys.drillMac, vector, 'drill', '', anyAge), true)
  assert.equal(await verifyTimestamp(keys.pathMac, vector, 'drill', '', anyAge), false)
  assert.equal(await verifyTimestamp(keys.drillMac, vector.replace(/.$/, '3'), 'drill', '', anyAge), false)
  assert.equal(await verifyTimestamp(keys.drillMac, vector.replace('1798761600', '1798761601'), 'drill', '', anyAge), false)

  const kPathMac = Buffer.from(hkdfSync('sha256', sampleKey, 'counterrealm-v1', 'K_path_mac', 32))
  const marker = (key: Buffer, ts: number) => `${ts}.${createHmac('sha256', key).update(`drill:${ts}`).digest('hex')}`
  const now = Math.floor(Date.now() / 1000)
  assert.equal(await verifyDrillMarker(keys, marker(kDrill, now)), true)
  assert.equal(await verifyDrillMarker(keys, marker(kPathMac, now)), true)
  assert.equal(await verifyDrillMarker(keys, marker(kDrill, now - 290)), true)
  assert.equal(await verifyDrillMarker(keys, marker(kDrill, now - 310)), false)
  assert.equal(await verifyDrillMarker(keys, marker(kDrill, now + 310)), false)
  assert.equal(await verifyDrillMarker(keys, vector), Math.abs(now - 1798761600) <= 300)
  // Signed with K_auth itself, with another tenant's key, or altered by one digit.
  assert.equal(await verifyDrillMarker(keys, marker(kAuth, now)), false)
  assert.equal(await verifyDrillMarker((await tenant(KEY_B)).keys, marker(kDrill, now)), false)
  const good = marker(kDrill, now)
  assert.equal(await verifyDrillMarker(keys, good.slice(0, -1) + (good.endsWith('0') ? '1' : '0')), false)
  for (const junk of [null, '', 'x', `${now}.`, `${now}.${'g'.repeat(64)}`, `.${'a'.repeat(64)}`]) {
    assert.equal(await verifyDrillMarker(keys, junk), false)
  }
})

test('derived fire-drill trap path: Go parity known-answer vector, 2-hour window, per-tenant isolation', async () => {
  const sampleKey = 'cr_live_0123456789ABCDEFGHIJKLMNOPQRSTUV'
  const bucket = Math.floor(1798761600 / 3600) // 499656
  const want = '/api/v1/reports/tsk-7442964c9c88e10d06ad14a7'
  const keys = await deriveKeyring(sampleKey)
  assert.equal(await deriveDrillTrapPath(keys, bucket), want)
  assert.equal(await verifyDrillTrapPath(keys, want, bucket), true)
  assert.equal(await verifyDrillTrapPath(keys, want, bucket + 1), true)
  assert.equal(await verifyDrillTrapPath(keys, want, bucket + 2), false)
  assert.equal(await verifyDrillTrapPath(keys, want, bucket - 1), false)
  assert.equal(await verifyDrillTrapPath((await tenant(KEY_B)).keys, want, bucket), false)
  assert.equal(await verifyDrillTrapPath(keys, `${want}x`, bucket), false)
})
