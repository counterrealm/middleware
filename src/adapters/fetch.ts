import {
  Engine,
  MAX_ROBOTS_BYTES,
  readCappedText,
  type CounterRealmOptions,
  type EngineRequest,
  type Reply,
  type RobotsUpstream,
  type WaitUntil,
} from '../classify.js'

export interface FetchContext {
  waitUntil?: WaitUntil
  next?: () => Promise<Response>
}

const bodyDecoder = new TextDecoder()

async function readFetchBodyPreview(req: Request, maxBytes: number): Promise<string | undefined> {
  if (!req.body || req.bodyUsed) return undefined
  try {
    const reader = req.body.getReader()
    const chunks: Uint8Array[] = []
    let total = 0
    try {
      while (total < maxBytes) {
        const { value, done } = await reader.read()
        if (done || !value) break
        const remaining = maxBytes - total
        if (value.byteLength >= remaining) {
          chunks.push(value.subarray(0, remaining))
          total += remaining
          break
        }
        chunks.push(value)
        total += value.byteLength
      }
    } finally {
      void reader.cancel().catch(() => {})
    }
    if (total === 0) return undefined
    const combined = new Uint8Array(total)
    let offset = 0
    for (const chunk of chunks) {
      combined.set(chunk, offset)
      offset += chunk.byteLength
    }
    return bodyDecoder.decode(combined)
  } catch {
    return undefined
  }
}

/** Reads the app's robots.txt from a copy of its response, leaving the response itself untouched. */
async function robotsFromResponse(response: Response): Promise<RobotsUpstream> {
  let text: string | null = null
  if (response.status === 200 && !/html|json/i.test(response.headers.get('content-type') ?? '')) {
    try {
      text = await readCappedText(response.clone(), MAX_ROBOTS_BYTES)
    } catch {
      // Body already consumed or locked: leave the app's answer alone.
    }
  }
  return { status: response.status, header: (name) => response.headers.get(name), text }
}

export function toEngineRequest(
  req: Request,
  stackHint: string,
  waitUntil: WaitUntil | undefined,
  next?: () => Promise<Response>,
): EngineRequest {
  const url = new URL(req.url)
  const method = req.method.toUpperCase()
  const isMutation = method === 'POST' || method === 'PUT' || method === 'PATCH'
  return {
    method: req.method,
    pathname: url.pathname,
    search: url.search,
    hostname: url.hostname,
    host: url.host,
    headers: req.headers,
    // Fetch runtimes expose no socket peer, so there is no `peerIp` here.
    stackHint,
    waitUntil,
    robotsInProcess: next && (async () => robotsFromResponse(await next())),
    // Without `next` the only way to the app's robots.txt is its URL. The engine
    // calls this for hosts in `allowedHosts` and for no other.
    robotsFetch: next
      ? undefined
      : (marker) =>
          fetch(`${url.origin}/robots.txt`, {
            headers: marker,
            redirect: 'manual',
            signal: AbortSignal.timeout(1500),
          }),
    readBodyPreview: isMutation ? (maxBytes) => readFetchBodyPreview(req, maxBytes) : undefined,
  }
}

export function toResponse(reply: Reply, method: string): Response {
  // A binary decoy goes out as the bytes it arrived as; the runtime sets the length.
  return new Response(method === 'HEAD' ? null : (reply.body as BodyInit), { status: reply.status, headers: reply.headers })
}

/** The header Next.js and Vercel Routing Middleware read as "continue to the app". */
export function passThrough(extra: Record<string, string> = {}): Response {
  return new Response(null, { headers: { 'x-middleware-next': '1', ...extra } })
}

/** Sets or appends, falling back to a copy when the response's headers are immutable. */
function withHeaders(response: Response, apply: (headers: Headers) => void): Response {
  try {
    apply(response.headers)
    return response
  } catch {
    // Immutable Headers (e.g. a proxied fetch Response): pass the body stream through zero-copy.
    const headers = new Headers(response.headers)
    apply(headers)
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
  }
}

/**
 * Adds the hook pointers to a response the adapter can see, without reading or
 * buffering its body. A real response gets them only when it is a 200 HTML/JSON
 * answer to a GET/HEAD, and an existing `Link` is extended, not replaced. A
 * "continue" response says nothing about the route's status or headers, so it
 * gets `X-SourceMap` only for paths the operator listed, and never `Link`.
 */
export function attachHookHeaders(
  engine: Engine,
  pathname: string,
  method: string,
  response: Response,
  userAgent?: string | null,
): Response {
  if (response.headers.get('x-middleware-next') !== null) {
    const sourceMap = engine.continueHeaders(pathname, method, userAgent)['x-sourcemap']
    if (!sourceMap || response.headers.has('x-sourcemap')) return response
    return withHeaders(response, (headers) => headers.set('x-sourcemap', sourceMap))
  }
  if (!engine.shouldInjectHooks(pathname, method, response.status, response.headers.get('content-type'), userAgent)) return response
  const hooks = engine.hookHeaders()
  if (!hooks) return response
  return withHeaders(response, (headers) => {
    if (!headers.has('x-sourcemap')) headers.set('x-sourcemap', hooks.sourceMap)
    const existing = headers.get('link')
    if (!existing) headers.set('link', hooks.link)
    else if (!existing.includes(hooks.link)) headers.set('link', `${existing}, ${hooks.link}`)
  })
}

/**
 * For Hono, Bun, Cloudflare Workers and other Fetch runtimes. Without
 * `ctx.next`, allowed requests get a Vercel-style "continue" response.
 */
export function createFetchMiddleware(options: CounterRealmOptions = {}) {
  const engine = new Engine(options)
  return async (req: Request, ctx: FetchContext = {}): Promise<Response> => {
    const waitUntil = ctx.waitUntil ? (promise: Promise<unknown>) => ctx.waitUntil!(promise) : undefined
    // robots.txt needs the app's response first; `next` must still run only once.
    let upstream: Promise<Response> | undefined
    const next = ctx.next && (() => (upstream ??= ctx.next!()))
    const engineReq = toEngineRequest(req, 'fetch', waitUntil, next)
    const reply = await engine.evaluate(engineReq)
    if (reply) {
      // The app's own answer was read for robots.txt and is being replaced: release it.
      void upstream?.then((unused) => unused.body?.cancel()).catch(() => {})
      return toResponse(reply, req.method)
    }
    const userAgent = req.headers.get('user-agent')
    if (!next) return passThrough(engine.continueHeaders(engineReq.pathname, engineReq.method, userAgent))
    const response = await next()
    if (response) {
      engine.state.observeHeaders((name) => response.headers.get(name))
      return attachHookHeaders(engine, engineReq.pathname, engineReq.method, response, userAgent)
    }
    return response
  }
}
