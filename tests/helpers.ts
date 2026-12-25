import { createServer, type IncomingMessage, type RequestListener, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { Engine, type CounterRealmOptions } from '../src/classify.js'
import { deriveKeyring, hmac, type Keyring } from '../src/crypto.js'
import type { DecoyRequest, QuarantinedEntry, TelemetryEvent } from '../src/client.js'
import { createFetchMiddleware } from '../src/index.js'
import { ipKey, parseIp } from '../src/ip.js'
import { derivePathTemplates } from '../src/paths.js'

// Made-up keys for tests. They exist nowhere else.
export const KEY_A = 'tenant-a-3f9c1e7ab2d84c60a5517e0b9d2f6c48'
export const KEY_B = 'tenant-b-c07be1954fa24d1e8b63d9a20e7f5164'

export async function listen(handler: RequestListener): Promise<{ url: string; server: Server; close(): Promise<void> }> {
  const server = createServer(handler)
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  return {
    server,
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

export async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += chunk
  return body
}

export interface Call {
  path: string
  authorization: string | undefined
  raw: string
}

export interface EventBatch {
  schema_version: number
  events: TelemetryEvent[]
  local_401_blocks_delta?: number
  [extra: string]: unknown
}

export interface MockDecoyReply {
  status: number
  headers?: Record<string, string>
  body: string
  /** Sent as given, so a test can also send a value that is not base64 at all. */
  body_b64?: unknown
  quarantined_ips?: QuarantinedEntry[]
}

/** Stands in for the control plane. */
export async function mockControlPlane() {
  const calls: Call[] = []
  const decoys: DecoyRequest[] = []
  const events: TelemetryEvent[] = []
  const eventBatches: EventBatch[] = []
  const behaviour = {
    mode: 'ok' as 'ok' | 'stall' | 'trickle' | '503' | '401',
    sync: {} as unknown,
    decoyQuarantinedIps: [] as QuarantinedEntry[],
    eventsQuarantinedIps: [] as QuarantinedEntry[],
    eventsDelayMs: 0,
    syncDelayMs: 0,
    onDecoy: null as ((request: DecoyRequest) => MockDecoyReply | null) | null,
    /** When set, answers GET /v1/sync from the request's cursor instead of `sync`. */
    onSync: null as ((cursor: string) => unknown) | null,
  }
  const load = { eventPostsInFlight: 0, maxEventPostsInFlight: 0, inFlight: 0 }
  const { url, close } = await listen(async (req, res) => {
    load.inFlight++
    res.once('close', () => load.inFlight--)
    const raw = await readBody(req)
    calls.push({ path: req.url!, authorization: req.headers.authorization, raw })
    res.setHeader('content-type', 'application/json')
    if (behaviour.mode === '401') return void res.writeHead(401).end('{"error":"unauthorized"}')
    if (req.url === '/v1/decoy') {
      const request = JSON.parse(raw) as DecoyRequest
      decoys.push(request)
      if (behaviour.mode === '503') return void res.writeHead(503).end('{}')
      if (behaviour.mode === 'stall') await new Promise((resolve) => setTimeout(resolve, 1200))
      if (behaviour.mode === 'trickle') return void res.writeHead(200).write('{"status":200,')
      const custom = behaviour.onDecoy?.(request)
      if (custom) {
        return void res.end(
          JSON.stringify({
            status: custom.status,
            headers: custom.headers ?? { 'content-type': 'application/json; charset=utf-8' },
            body: custom.body,
            ...(custom.body_b64 === undefined ? {} : { body_b64: custom.body_b64 }),
            quarantined_ips: custom.quarantined_ips ?? behaviour.decoyQuarantinedIps,
          }),
        )
      }
      const body =
        `API_KEY=${request.minted_tokens.primary_api_key}\n` +
        `STRIPE_SECRET_KEY=${request.minted_tokens.stripe_key}\n` +
        `INTERNAL_JOBS_ENDPOINT=${request.next_hop_urls[0]}\n` +
        `ARCHIVE_INDEX=${request.next_hop_urls[1]}\n`
      const headers = { 'content-type': 'text/plain; charset=utf-8', 'set-cookie': 'a=b' }
      return void res.end(
        JSON.stringify({ status: 200, headers, body, quarantined_ips: behaviour.decoyQuarantinedIps }),
      )
    }
    if (req.url === '/v1/events') {
      const batch = JSON.parse(raw) as EventBatch
      eventBatches.push(batch)
      events.push(...batch.events)
      load.eventPostsInFlight++
      load.maxEventPostsInFlight = Math.max(load.maxEventPostsInFlight, load.eventPostsInFlight)
      if (behaviour.eventsDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, behaviour.eventsDelayMs))
      load.eventPostsInFlight--
      return void res
        .writeHead(202)
        .end(JSON.stringify({ accepted: batch.events.length, quarantined_ips: behaviour.eventsQuarantinedIps }))
    }
    const cursor = new URL(req.url!, 'http://plane.invalid').searchParams.get('cursor') ?? ''
    const data = JSON.stringify(behaviour.onSync ? behaviour.onSync(cursor) : behaviour.sync)
    if (behaviour.syncDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, behaviour.syncDelayMs))
    res.end(data)
  })
  const reset = () => {
    calls.length = decoys.length = events.length = eventBatches.length = 0
    behaviour.mode = 'ok'
    behaviour.sync = {}
    behaviour.decoyQuarantinedIps = []
    behaviour.eventsQuarantinedIps = []
    behaviour.eventsDelayMs = 0
    behaviour.syncDelayMs = 0
    behaviour.onDecoy = null
    behaviour.onSync = null
    load.eventPostsInFlight = load.maxEventPostsInFlight = 0
  }
  /**
   * For adapters without waitUntil: waits until background posts have arrived and been answered.
   * Bounded, so a request that never finishes cannot hold a test open.
   */
  const idle = async () => {
    let quiet = 0
    for (let i = 0; i < 200 && quiet < 4; i++) {
      await new Promise((resolve) => setTimeout(resolve, 5))
      quiet = load.inFlight === 0 ? quiet + 1 : 0
    }
  }
  return { url, close, calls, decoys, events, eventBatches, behaviour, load, reset, idle }
}

export async function tenant(apiKey: string) {
  const keys = await deriveKeyring(apiKey)
  return { keys, templates: await derivePathTemplates(keys) }
}

/** The 12-bit cohort hash the engine derives for an address: what a signed hop URL is bound to. */
export async function cohortOf(keys: Keyring, ip: string): Promise<number> {
  const mac = await hmac(keys.ipSalt, ipKey(parseIp(ip)!))
  return (mac[0]! << 4) | (mac[1]! >> 4)
}

/** Collects waitUntil work so tests can wait for it. */
export function background() {
  const pending: Promise<unknown>[] = []
  return {
    waitUntil: (p: Promise<unknown>) => void pending.push(p),
    /** Waits until nothing new has been registered; bounded, because a flusher can chain a few posts. */
    async settled() {
      for (let round = 0; round < 20; round++) {
        const count = pending.length
        await Promise.all(pending)
        if (pending.length === count) return
      }
    },
  }
}

export const ORIGIN = 'https://app.example.com'

/** The one local refusal, exactly: these headers and this body, nothing else. */
export const LOCAL_401 = {
  headers: { 'content-type': 'application/json', 'www-authenticate': 'Bearer error="invalid_token"' },
  body: '{"error":"unauthorized"}',
}

export type Plane = Awaited<ReturnType<typeof mockControlPlane>>

/**
 * A fetch-style app behind the middleware that counts what reaches it. Unless
 * the test configures address handling itself, it sits behind one proxy
 * (`trustedProxies: 1`) and `ip` is what that proxy appended to X-Forwarded-For.
 */
export function fetchApp(
  plane: Plane,
  options: CounterRealmOptions = {},
  respond: (req: Request) => Response | Promise<Response> = () => new Response('app'),
) {
  const declared = 'ipSource' in options || 'trustedProxies' in options || 'trustForwardedFor' in options
  const middleware = createFetchMiddleware({
    apiKey: KEY_A,
    endpoint: plane.url,
    ...(declared ? {} : { trustedProxies: 1 }),
    ...options,
  })
  const work = background()
  const reached: string[] = []
  const request = (path: string, ip: string | null = '198.51.100.1', init: RequestInit = {}) => {
    const headers = new Headers(init.headers)
    if (ip !== null && !headers.has('x-forwarded-for')) headers.set('x-forwarded-for', ip)
    return new Request(ORIGIN + path, { ...init, headers })
  }
  const handle = (req: Request) =>
    middleware(req, {
      waitUntil: work.waitUntil,
      next: async () => {
        reached.push(`${req.method} ${req.url.slice(ORIGIN.length)}`)
        return respond(req)
      },
    })
  return {
    reached,
    settled: work.settled,
    request,
    handle,
    send: (path: string, ip?: string | null, init?: RequestInit) => handle(request(path, ip, init)),
  }
}

export interface DirectRequest {
  /** Socket peer, as the Node adapter would report it. Omit for a fetch runtime. */
  peer?: string
  headers?: Record<string, string>
  method?: string
  host?: string
  search?: string
}

/** Drives the engine without an adapter, so a test can choose the socket peer. */
export function directEngine(plane: Plane, options: CounterRealmOptions = {}) {
  const engine = new Engine({ apiKey: KEY_A, endpoint: plane.url, ...options })
  const work = background()
  const run = (pathname: string, o: DirectRequest = {}) => {
    const host = o.host ?? 'app.example.com'
    return engine.evaluate({
      method: o.method ?? 'GET',
      pathname,
      search: o.search ?? '',
      hostname: host.replace(/:\d+$/, ''),
      host,
      headers: new Headers(o.headers),
      peerIp: o.peer,
      stackHint: 'node',
      waitUntil: work.waitUntil,
    })
  }
  /** 'pass' when the request would reach the app, otherwise the reply's status. */
  const status = async (pathname: string, o: DirectRequest = {}) => (await run(pathname, o))?.status ?? 'pass'
  return { engine, run, status, settled: work.settled }
}

export const bearer = (token: string) => ({ headers: { authorization: `Bearer ${token}` } })
export const inAnHour = () => Date.now() + 3_600_000
