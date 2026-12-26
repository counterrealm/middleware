const encoder = new TextEncoder()
const decoder = new TextDecoder()

export interface Keyring {
  /** Bearer credential for the control plane: base64url(K_auth). */
  authToken: string
  tokenEnc: CryptoKey
  tokenMac: CryptoKey
  pathMac: CryptoKey
  ipSalt: CryptoKey
  /**
   * K_drill = HMAC-SHA256(key = K_auth, "counterrealm-drill-v1"). The control
   * plane holds K_auth but not the API key, so this is the one signing key it
   * can share with the middleware; it is used for fire-drill markers only.
   */
  drillMac: CryptoKey
}

const DRILL_KEY_LABEL = 'counterrealm-drill-v1'

/**
 * HKDF-SHA256(ikm = API key, salt = "counterrealm-v1", info = subkey name).
 * The control plane must derive K_auth the same way.
 */
export async function deriveKeyring(apiKey: string): Promise<Keyring> {
  const { subtle } = globalThis.crypto
  const ikm = await subtle.importKey('raw', encoder.encode(apiKey), 'HKDF', false, ['deriveBits'])
  const derive = async (info: string) =>
    new Uint8Array(
      await subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode('counterrealm-v1'), info: encoder.encode(info) },
        ikm,
        256,
      ),
    )
  const hmacKey = async (info: string) =>
    subtle.importKey('raw', await derive(info), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])

  const [auth, tokenEnc, tokenMac, pathMac, ipSalt] = await Promise.all([
    derive('K_auth'),
    hmacKey('K_token_enc'),
    hmacKey('K_token_mac'),
    hmacKey('K_path_mac'),
    hmacKey('K_ip_salt'),
  ])
  const drillMac = await importHmacKey(await hmac(await importHmacKey(auth), DRILL_KEY_LABEL))
  return { authToken: toBase64Url(auth), tokenEnc, tokenMac, pathMac, ipSalt, drillMac }
}

export async function importHmacKey(raw: Uint8Array): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey('raw', raw as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
}

export async function hmac(key: CryptoKey, data: string | Uint8Array): Promise<Uint8Array> {
  const bytes = typeof data === 'string' ? encoder.encode(data) : data
  return new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, bytes as BufferSource))
}

export async function sha256Hex(text: string): Promise<string> {
  return toHex(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', encoder.encode(text))))
}

export function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length))
}

/** Uniform integer in [0, max), max <= 65536. */
export function randomInt(max: number): number {
  const limit = Math.floor(65536 / max) * max
  for (;;) {
    const b = randomBytes(2)
    const n = (b[0]! << 8) | b[1]!
    if (n < limit) return n % max
  }
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

// ---------------------------------------------------------------- encodings

export function toHex(bytes: Uint8Array): string {
  let out = ''
  for (const b of bytes) out += b.toString(16).padStart(2, '0')
  return out
}

/** Strict lowercase hex; null on anything else. */
export function fromHex(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) return null
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

export function toBase64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function fromBase64Url(text: string): Uint8Array | null {
  try {
    const raw = atob(text.replace(/-/g, '+').replace(/_/g, '/'))
    const out = new Uint8Array(raw.length)
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i)
    return out
  } catch {
    return null
  }
}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

/**
 * Standard, padded base64 and nothing else: `atob` alone would also accept
 * whitespace and missing padding. Null for anything that is not exactly that.
 */
export function fromBase64(text: string): Uint8Array | null {
  if (!BASE64.test(text)) return null
  try {
    const raw = atob(text)
    const out = new Uint8Array(raw.length)
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i)
    return out
  } catch {
    return null
  }
}

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
const BASE62_PATTERN = /^[0-9A-Za-z]+$/

function base62(n: bigint, width: number): string {
  let out = ''
  for (let i = 0; i < width; i++) {
    out = BASE62[Number(n % 62n)]! + out
    n /= 62n
  }
  return out
}

/**
 * Fixed-width Base62 with no positional bias.
 *
 * 62^32 is ~93 times larger than 2^184, so a plain encoding of 23 bytes always
 * starts with "0", which would be a static fingerprint. A random multiple of
 * 2^bits spreads values over the whole space; decoding reduces modulo 2^bits.
 * Returns null when the draw lands outside the space (caller redraws).
 */
function encodeBase62Uniform(bytes: Uint8Array, width: number, detSeed?: Uint8Array): string | null {
  const space = 62n ** BigInt(width)
  const unit = 1n << BigInt(bytes.length * 8)
  const maxMult = Number(space / unit) + 1
  const draw = detSeed
    ? ((detSeed[0]! << 8) | detSeed[1]!) % maxMult
    : randomInt(maxMult)
  const multiple = BigInt(draw)
  const n = BigInt('0x' + toHex(bytes)) + multiple * unit
  return n < space ? base62(n, width) : null
}

function decodeBase62(text: string, byteLength: number): Uint8Array {
  let n = 0n
  for (let i = 0; i < text.length; i++) n = n * 62n + BigInt(BASE62.indexOf(text[i]!))
  n %= 1n << BigInt(byteLength * 8)
  return fromHex(n.toString(16).padStart(byteLength * 2, '0'))!
}

function crc32(text: string): number {
  let crc = 0xffffffff
  for (let i = 0; i < text.length; i++) {
    crc ^= text.charCodeAt(i)
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0)
  }
  return (crc ^ 0xffffffff) >>> 0
}

// ------------------------------------------------------------ canary tokens

export type TokenShape = 'stripe_like' | 'custom_prefix' | 'github_like' | 'jwt_like'

export interface TokenMetadata {
  trapId: number
  issuedMinute: number
  reconIpHash: number
  isFireDrill: boolean
}

export interface MintInput {
  trapId: number
  reconIpHash?: number
  isFireDrill?: boolean
  /** Optional deterministic context (e.g. probe path + IP cohort + hour bucket) for repeat-fetch stability. */
  deterministicKey?: string
  /** Optional fixed unix minute paired with deterministicKey. */
  issuedMinute?: number
}

const SALT_BYTES = 4
const META_BYTES = 7
const HEAD_BYTES = SALT_BYTES + META_BYTES
const TAG_BYTES = 12
/** A real ghp_ token has 30 body characters, which hold 22 bytes: an 88-bit tag. */
const GITHUB_TAG_BYTES = 11

const STRIPE_PREFIX = 'sk_live_51'
const GITHUB_PREFIX = 'ghp_'
const BODY_CHARS = 32
const GITHUB_BODY_CHARS = 30
const GITHUB_CRC_CHARS = 6
const JTI_CHARS = 31
const MAX_JWT_CHARS = 2048

function packMetadata(input: MintInput): Uint8Array {
  const minute = (input.issuedMinute ?? Math.floor(Date.now() / 60_000)) & 0xffffff
  const ipHash = (input.reconIpHash ?? 0) & 0xfff
  const flags = input.isFireDrill ? 1 : 0
  return Uint8Array.of(
    (input.trapId >> 8) & 0xff,
    input.trapId & 0xff,
    (minute >> 16) & 0xff,
    (minute >> 8) & 0xff,
    minute & 0xff,
    ipHash >> 4,
    ((ipHash & 0xf) << 4) | flags,
  )
}

/** R || C || T: 32-bit salt, masked metadata, truncated MAC over both. */
async function seal(keys: Keyring, input: MintInput, tagBytes: number, attempt = 0): Promise<Uint8Array> {
  const salt = input.deterministicKey
    ? (await hmac(keys.tokenEnc, `salt:${input.deterministicKey}:${attempt}`)).subarray(0, SALT_BYTES)
    : randomBytes(SALT_BYTES)
  const meta = packMetadata(input)
  const mask = await hmac(keys.tokenEnc, salt)
  const out = new Uint8Array(HEAD_BYTES + tagBytes)
  out.set(salt)
  for (let i = 0; i < META_BYTES; i++) out[SALT_BYTES + i] = meta[i]! ^ mask[i]!
  const tag = await hmac(keys.tokenMac, out.slice(0, HEAD_BYTES))
  out.set(tag.subarray(0, tagBytes), HEAD_BYTES)
  return out
}

async function open(keys: Keyring, sealed: Uint8Array): Promise<TokenMetadata | null> {
  const tag = await hmac(keys.tokenMac, sealed.slice(0, HEAD_BYTES))
  if (!constantTimeEqual(tag.subarray(0, sealed.length - HEAD_BYTES), sealed.subarray(HEAD_BYTES))) return null
  const mask = await hmac(keys.tokenEnc, sealed.slice(0, SALT_BYTES))
  const m = sealed.slice(SALT_BYTES, HEAD_BYTES).map((b, i) => b ^ mask[i]!)
  return {
    trapId: (m[0]! << 8) | m[1]!,
    issuedMinute: (m[2]! << 16) | (m[3]! << 8) | m[4]!,
    reconIpHash: (m[5]! << 4) | (m[6]! >> 4),
    isFireDrill: (m[6]! & 1) === 1,
  }
}

async function mintBody(keys: Keyring, input: MintInput, tagBytes: number, width: number): Promise<string> {
  for (let attempt = 0; ; attempt++) {
    const sealed = await seal(keys, input, tagBytes, attempt)
    const detSeed = input.deterministicKey
      ? await hmac(keys.tokenEnc, `b62:${input.deterministicKey}:${attempt}`)
      : undefined
    const body = encodeBase62Uniform(sealed, width, detSeed)
    if (body) return body
  }
}

async function mintJwt(keys: Keyring, input: MintInput): Promise<string> {
  const json = (value: unknown) => toBase64Url(encoder.encode(JSON.stringify(value)))
  const subjects = ['svc-worker', 'svc-reports', 'svc-billing', 'svc-sync', 'svc-export', 'svc-scheduler']
  let subIdx: number
  let issued: number
  if (input.deterministicKey) {
    const d = await hmac(keys.tokenEnc, `jwt:${input.deterministicKey}`)
    subIdx = d[0]! % subjects.length
    const baseSec = (input.issuedMinute ?? Math.floor(Date.now() / 60_000)) * 60
    const offset = ((d[1]! << 8) | d[2]!) % 50_000
    issued = baseSec - offset
  } else {
    subIdx = randomInt(subjects.length)
    issued = Math.floor(Date.now() / 1000) - randomInt(50_000)
  }
  const signingInput =
    json({ alg: 'HS256', typ: 'JWT' }) +
    '.' +
    json({
      sub: subjects[subIdx],
      iat: issued,
      exp: issued + 30 * 86_400,
      scope: 'internal:read',
      jti: toBase64Url(await seal(keys, input, TAG_BYTES)),
    })
  return `${signingInput}.${toBase64Url(await hmac(keys.tokenEnc, signingInput))}`
}

export async function mintToken(
  keys: Keyring,
  shape: TokenShape,
  input: MintInput,
  tokenPrefix: string,
): Promise<string> {
  switch (shape) {
    case 'stripe_like':
      return STRIPE_PREFIX + (await mintBody(keys, input, TAG_BYTES, BODY_CHARS))
    case 'custom_prefix':
      return tokenPrefix + (await mintBody(keys, input, TAG_BYTES, BODY_CHARS))
    case 'github_like': {
      const body = await mintBody(keys, input, GITHUB_TAG_BYTES, GITHUB_BODY_CHARS)
      return GITHUB_PREFIX + body + base62(BigInt(crc32(body)), GITHUB_CRC_CHARS)
    }
    case 'jwt_like':
      return mintJwt(keys, input)
  }
}

function jwtId(token: string): Uint8Array | null {
  if (token.length > MAX_JWT_CHARS) return null
  const payload = token.split('.', 3)[1]
  const bytes = payload ? fromBase64Url(payload) : null
  if (!bytes) return null
  try {
    const claims: unknown = JSON.parse(decoder.decode(bytes))
    const jti = (claims as { jti?: unknown } | null)?.jti
    if (typeof jti !== 'string' || jti.length !== JTI_CHARS) return null
    const sealed = fromBase64Url(jti)
    return sealed?.length === HEAD_BYTES + TAG_BYTES ? sealed : null
  } catch {
    return null
  }
}

/**
 * Verifies one candidate credential. No HMAC runs unless its shape already matches.
 *
 * The shapes are tried in turn and none of them is exclusive: a candidate that
 * opens like a JWT, or has the form of a GitHub token, and does not carry a
 * watermark as one is still tried against the tenant's prefix. A prefix such as
 * `ey` gives one opaque canary in 62 a body that completes `eyJ`; it has none
 * of a JWT's structure and is recognised by its prefix like any other.
 */
export async function verifyToken(keys: Keyring, token: string, tokenPrefix: string): Promise<TokenMetadata | null> {
  if (token.startsWith('eyJ')) {
    const sealed = jwtId(token)
    const metadata = sealed ? await open(keys, sealed) : null
    if (metadata) return metadata
  }
  if (token.startsWith(GITHUB_PREFIX) && token.length === GITHUB_PREFIX.length + GITHUB_BODY_CHARS + GITHUB_CRC_CHARS) {
    const body = token.slice(GITHUB_PREFIX.length, -GITHUB_CRC_CHARS)
    if (BASE62_PATTERN.test(body) && token.endsWith(base62(BigInt(crc32(body)), GITHUB_CRC_CHARS))) {
      const metadata = await open(keys, decodeBase62(body, HEAD_BYTES + GITHUB_TAG_BYTES))
      if (metadata) return metadata
    }
  }
  for (const prefix of [STRIPE_PREFIX, tokenPrefix]) {
    if (token.length !== prefix.length + BODY_CHARS || !token.startsWith(prefix)) continue
    const body = token.slice(prefix.length)
    if (!BASE62_PATTERN.test(body)) continue
    const metadata = await open(keys, decodeBase62(body, HEAD_BYTES + TAG_BYTES))
    if (metadata) return metadata
  }
  return null
}

// -------------------------------------------------------- header extraction

export interface HeaderReader {
  get(name: string): string | null
  /** The names of the headers present, in the order the runtime lists them. Called on verified trap paths only. */
  keys(): Iterable<string>
}

/** The revoked-digest table: a Set, or anything with the same two members. */
export interface DigestSet {
  readonly size: number
  has(digest: string): boolean
}

export interface TokenMatch extends TokenMetadata {
  source: 'bearer' | 'basic' | 'header' | 'query'
}

function* candidates(headers: HeaderReader, queryKey: string | null): Generator<[TokenMatch['source'], string]> {
  const authorization = headers.get('authorization')?.trim()
  if (authorization && authorization.length <= 4096) {
    const space = authorization.indexOf(' ')
    const scheme = authorization.slice(0, Math.max(space, 0)).toLowerCase()
    const value = authorization.slice(space + 1).trim()
    if (scheme === 'basic') {
      const decoded = fromBase64Url(value)
      if (decoded) {
        const text = decoder.decode(decoded)
        const colon = text.indexOf(':')
        yield ['basic', colon < 0 ? text : text.slice(0, colon)]
        if (colon >= 0) yield ['basic', text.slice(colon + 1)]
      }
    } else {
      yield ['bearer', value]
    }
  }
  for (const name of ['x-api-key', 'api-key']) {
    const value = headers.get(name)?.trim()
    if (value) yield ['header', value]
  }
  if (queryKey) yield ['query', queryKey]
}

/**
 * Looks for one of this tenant's canaries in `Authorization` (Bearer or Basic),
 * `X-API-Key` and `Api-Key`, plus `?api_key=` when the caller passes it (trap
 * paths only). Cookies are never read. Values that do not verify never leave
 * this function.
 */
export async function verifyAuthHeadersLocally(
  keys: Keyring,
  headers: HeaderReader,
  options: { tokenPrefix: string; revokedDigests?: DigestSet; queryKey?: string | null },
): Promise<TokenMatch | null> {
  for (const [source, value] of candidates(headers, options.queryKey ?? null)) {
    if (value.length < 16 || value.length > MAX_JWT_CHARS) continue
    const metadata = await verifyToken(keys, value, options.tokenPrefix)
    if (metadata) return { ...metadata, source }
    if (options.revokedDigests?.size && options.revokedDigests.has(await sha256Hex(value))) {
      return { trapId: 0, issuedMinute: 0, reconIpHash: 0, isFireDrill: false, source }
    }
  }
  return null
}

// ------------------------------------------------------- signed timestamps

/** `<unix seconds>.<hex HMAC(K_path_mac, "label:ts[:suffix]")>` */
export async function signTimestamp(keys: Keyring, label: string, suffix = ''): Promise<string> {
  const ts = Math.floor(Date.now() / 1000)
  return `${ts}.${toHex(await hmac(keys.pathMac, `${label}:${ts}${suffix}`))}`
}

/** Checks a signed timestamp against one key. A missing or malformed value costs no HMAC. */
export async function verifyTimestamp(
  key: CryptoKey,
  value: string | null,
  label: string,
  suffix: string,
  windowSeconds: number,
): Promise<boolean> {
  const match = value ? /^(\d{1,12})\.([0-9a-f]{64})$/.exec(value) : null
  if (!match || Math.abs(Date.now() / 1000 - Number(match[1])) > windowSeconds) return false
  return constantTimeEqual(await hmac(key, `${label}:${match[1]}${suffix}`), fromHex(match[2]!)!)
}

const DRILL_WINDOW_SECONDS = 300

/**
 * `x-counterrealm-drill`: `<unix seconds>.<hex HMAC(key, "drill:" + ts)>`, valid
 * for five minutes. Two signers are accepted: the operator (K_path_mac, via
 * the API key) and the control plane (K_drill, via K_auth).
 */
export async function verifyDrillMarker(keys: Keyring, value: string | null): Promise<boolean> {
  if (!value) return false
  return (
    (await verifyTimestamp(keys.pathMac, value, 'drill', '', DRILL_WINDOW_SECONDS)) ||
    (await verifyTimestamp(keys.drillMac, value, 'drill', '', DRILL_WINDOW_SECONDS))
  )
}
