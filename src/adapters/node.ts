import type { IncomingMessage, OutgoingHttpHeaders, ServerResponse } from 'node:http'
import {
  Engine,
  MAX_ROBOTS_BYTES,
  type CounterRealmOptions,
  type EngineRequest,
  type Reply,
  type RobotsUpstream,
} from '../classify.js'

function splitTarget(target: string): { pathname: string; search: string } {
  // Proxies may send an absolute URL; `new URL` would also misread "//host".
  const path = target.replace(/^https?:\/\/[^/?]*/i, '').replace(/#.*$/, '')
  const mark = path.indexOf('?')
  return mark < 0
    ? { pathname: path || '/', search: '' }
    : { pathname: path.slice(0, mark) || '/', search: path.slice(mark) }
}

function readNodeBodyPreview(req: IncomingMessage, maxBytes: number): Promise<string | undefined> {
  if (req.readableEnded || req.destroyed) return Promise.resolve(undefined)
  return new Promise((resolve) => {
    const chunks: Buffer[] = []
    let total = 0
    let done = false
    const finish = () => {
      if (done) return
      done = true
      clearTimeout(timer)
      req.off('data', onData)
      req.off('end', finish)
      req.off('error', finish)
      req.off('close', finish)
      if (total === 0) return resolve(undefined)
      resolve(Buffer.concat(chunks, total).toString('utf8'))
    }
    const onData = (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk
      const remaining = maxBytes - total
      if (buf.byteLength >= remaining) {
        chunks.push(buf.subarray(0, remaining))
        total += remaining
        finish()
        return
      }
      chunks.push(buf)
      total += buf.byteLength
    }
    const timer = setTimeout(finish, 150)
    req.on('data', onData)
    req.on('end', finish)
    req.on('error', finish)
    req.on('close', finish)
  })
}

function toEngineRequest(req: IncomingMessage, robotsInProcess: () => Promise<RobotsUpstream>): EngineRequest {
  const host = req.headers.host ?? 'localhost'
  const method = req.method ?? 'GET'
  const upper = method.toUpperCase()
  const isMutation = upper === 'POST' || upper === 'PUT' || upper === 'PATCH'
  return {
    method,
    ...splitTarget((req as { originalUrl?: string }).originalUrl ?? req.url ?? '/'),
    hostname: host.replace(/:\d+$/, ''),
    host,
    headers: {
      get: (name) => {
        const value = req.headers[name]
        return Array.isArray(value) ? value.join(', ') : (value ?? null)
      },
      keys: () => Object.keys(req.headers),
    },
    peerIp: req.socket.remoteAddress,
    stackHint: 'node',
    robotsInProcess,
    readBodyPreview: isMutation ? (maxBytes) => readNodeBodyPreview(req, maxBytes) : undefined,
  }
}

function headerValueToString(value: unknown): string | null {
  if (typeof value === 'string') return value
  if (typeof value === 'number') return String(value)
  if (Array.isArray(value)) return value.map(String).join(', ')
  return null
}

function readExplicitHeader(headers: OutgoingHttpHeaders | readonly string[] | undefined, lowerName: string): string | null {
  if (!headers) return null
  if (Array.isArray(headers)) {
    for (let i = 0; i + 1 < headers.length; i += 2) {
      if (String(headers[i]).toLowerCase() === lowerName) return String(headers[i + 1])
    }
    return null
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lowerName) return headerValueToString(v)
  }
  return null
}

function appendLinkExplicit(
  headers: OutgoingHttpHeaders | readonly string[],
  linkHook: string,
): OutgoingHttpHeaders | string[] {
  if (Array.isArray(headers)) {
    const copy = [...headers]
    for (let i = 0; i + 1 < copy.length; i += 2) {
      if (String(copy[i]).toLowerCase() === 'link') {
        const current = String(copy[i + 1])
        if (!current.includes(linkHook)) copy[i + 1] = `${current}, ${linkHook}`
        return copy
      }
    }
    return copy
  }
  const copy: OutgoingHttpHeaders = { ...(headers as OutgoingHttpHeaders) }
  for (const key of Object.keys(copy)) {
    if (key.toLowerCase() === 'link') {
      const current = headerValueToString(copy[key])
      if (current && !current.includes(linkHook)) copy[key] = `${current}, ${linkHook}`
      return copy
    }
  }
  return copy
}

/**
 * Lightweight pre-flush header hook for Node HTTP / Express responses.
 * Never reads or buffers `req` or `res` body streams.
 */
function installHookInjector(engine: Engine, req: IncomingMessage, res: ServerResponse, pathname: string): void {
  const method = (req.method ?? 'GET').toUpperCase()
  if (!engine.preemptiveHooksEnabled() || (method !== 'GET' && method !== 'HEAD')) return
  const lowerPath = pathname.toLowerCase()
  if (lowerPath.includes('/webhook') || lowerPath === '/robots.txt') return

  const origWriteHead = res.writeHead
  let handled = false

  res.writeHead = function writeHeadWithHooks(
    this: ServerResponse,
    statusCode: number,
    ...rest: unknown[]
  ): ServerResponse {
    if (!handled && !this.headersSent) {
      handled = true
      const hooks = engine.hookHeaders()
      if (hooks) {
        const headersIdx = typeof rest[0] === 'string' ? 1 : 0
        const explicit = rest[headersIdx] as OutgoingHttpHeaders | readonly string[] | undefined
        const contentType =
          readExplicitHeader(explicit, 'content-type') ?? headerValueToString(this.getHeader('content-type'))
        const userAgent = headerValueToString(req.headers['user-agent'])
        // The status is known here, so a 404, a redirect or an error never carries the hooks.
        if (engine.shouldInjectHooks(pathname, method, statusCode, contentType, userAgent)) {
          const hasSourceMap =
            readExplicitHeader(explicit, 'x-sourcemap') !== null || this.getHeader('x-sourcemap') !== undefined
          if (!hasSourceMap) {
            this.setHeader('X-SourceMap', hooks.sourceMap)
          }

          const explicitLink = readExplicitHeader(explicit, 'link')
          if (explicitLink !== null && explicit) {
            rest[headersIdx] = appendLinkExplicit(explicit, hooks.link)
          } else {
            const existingLink = headerValueToString(this.getHeader('link'))
            if (!existingLink) {
              this.setHeader('Link', hooks.link)
            } else if (!existingLink.includes(hooks.link)) {
              this.setHeader('Link', `${existingLink}, ${hooks.link}`)
            }
          }
        }
      }
    }
    return (origWriteHead as (...args: unknown[]) => ServerResponse).apply(this, [statusCode, ...rest])
  } as ServerResponse['writeHead']
}

/** A reply's body as bytes: text encoded as UTF-8, a binary decoy exactly as it arrived. */
function bodyBuffer(body: Reply['body']): Buffer {
  return typeof body === 'string' ? Buffer.from(body) : Buffer.from(body.buffer, body.byteOffset, body.byteLength)
}

function send(res: ServerResponse, reply: Reply, method: string | undefined): void {
  if (res.headersSent || res.writableEnded) return
  const body = bodyBuffer(reply.body)
  res.writeHead(reply.status, { ...reply.headers, 'content-length': body.byteLength })
  res.end(method === 'HEAD' ? undefined : body)
}

type AnyFn = (...args: unknown[]) => unknown

/** Headers that describe the app's exact bytes and stop being true once lines are appended. */
const STALE_AFTER_APPEND = [
  'content-length', 'content-md5', 'digest', 'content-digest', 'repr-digest', 'accept-ranges', 'etag', 'last-modified',
]

interface Capture {
  /** Settles when the downstream handler has finished its answer, or has been left to send it itself. */
  done: Promise<RobotsUpstream>
  fail(error: unknown): void
  /** Sends `reply` in place of the held answer, or the held answer untouched when `reply` is null. */
  settle(reply: Reply | null, method: string | undefined): void
}

/**
 * Lets the downstream handler answer GET /robots.txt in process while holding
 * what it writes, so the engine can append to it. The app's own file is the
 * only source: no request is made and no URL is built.
 *
 * Only a plain, unencoded text 200 (to extend) or a 404 (to replace) is held,
 * up to MAX_ROBOTS_BYTES. For anything else (a redirect, an auth wall, HTML,
 * a compressed or large body) the shims step aside at the first byte and the
 * app's answer goes out exactly as written. The shims stay installed either
 * way, because a later wrapper (a compression middleware, say) may have kept a
 * reference to them.
 */
function captureDownstream(res: ServerResponse): Capture {
  const original = {
    writeHead: res.writeHead as unknown as AnyFn,
    write: res.write as unknown as AnyFn,
    end: res.end as unknown as AnyFn,
    flushHeaders: res.flushHeaders as unknown as AnyFn,
  }
  const baseline = new Set(res.getHeaderNames())
  const chunks: Buffer[] = []
  let size = 0
  let phase: 'holding' | 'ended' | 'released' = 'holding'
  let endCallback: unknown
  let failure: { error: unknown } | undefined
  let resolve!: (upstream: RobotsUpstream) => void
  const done = new Promise<RobotsUpstream>((r) => (resolve = r))
  const header = (name: string) => headerValueToString(res.getHeader(name))

  const holdable = (): boolean => {
    if (res.statusCode === 404) return true
    if (res.statusCode !== 200) return false
    const encoding = header('content-encoding')
    if (encoding && encoding.toLowerCase() !== 'identity') return false
    if (/html|json/i.test(header('content-type') ?? '')) return false
    return !(Number(header('content-length') ?? '0') > MAX_ROBOTS_BYTES)
  }
  const toBuffer = (chunk: unknown, encoding: unknown): Buffer =>
    typeof chunk === 'string'
      ? Buffer.from(chunk, typeof encoding === 'string' ? (encoding as BufferEncoding) : 'utf8')
      : Buffer.from(chunk as Uint8Array)
  /** Stop holding: flush what was buffered and let the handler write to the client directly. */
  const release = (flush = true): void => {
    if (phase !== 'holding') return
    phase = 'released'
    res.off('close', abandon)
    const held = chunks.splice(0)
    if (flush) for (const chunk of held) original.write.call(res, chunk)
    // Status 0: tells the engine there is nothing to extend or replace.
    resolve({ status: 0, header, text: null })
  }
  // A client that goes away must not leave the engine waiting; there is nobody left to write to.
  const abandon = (): void => release(false)
  res.once('close', abandon)

  res.writeHead = function (this: ServerResponse, ...args: unknown[]) {
    if (phase !== 'holding') return original.writeHead.apply(this, args)
    // Held: note the status and headers without sending them.
    this.statusCode = args[0] as number
    let headers = args[1]
    if (typeof headers === 'string') {
      this.statusMessage = headers
      headers = args[2]
    }
    if (Array.isArray(headers)) {
      for (let i = 0; i + 1 < headers.length; i += 2) this.appendHeader(String(headers[i]), headers[i + 1] as string)
    } else if (headers && typeof headers === 'object') {
      for (const [name, value] of Object.entries(headers as OutgoingHttpHeaders)) {
        if (value !== undefined) this.setHeader(name, value)
      }
    }
    return this
  } as unknown as ServerResponse['writeHead']

  res.write = function (this: ServerResponse, chunk: unknown, encoding?: unknown, callback?: unknown) {
    if (typeof encoding === 'function') [encoding, callback] = [undefined, encoding]
    if (phase === 'holding' && !holdable()) release()
    if (phase !== 'holding') return original.write.call(this, chunk, encoding, callback)
    const buffer = toBuffer(chunk, encoding)
    chunks.push(buffer)
    size += buffer.byteLength
    if (size > MAX_ROBOTS_BYTES) release()
    if (typeof callback === 'function') queueMicrotask(callback as () => void)
    return true
  } as unknown as ServerResponse['write']

  res.end = function (this: ServerResponse, chunk?: unknown, encoding?: unknown, callback?: unknown) {
    if (typeof chunk === 'function') [chunk, encoding, callback] = [undefined, undefined, chunk]
    else if (typeof encoding === 'function') [encoding, callback] = [undefined, encoding]
    if (phase === 'holding' && !holdable()) release()
    if (phase === 'holding' && chunk != null) {
      const buffer = toBuffer(chunk, encoding)
      chunks.push(buffer)
      size += buffer.byteLength
      chunk = undefined
      if (size > MAX_ROBOTS_BYTES) release()
    }
    if (phase !== 'holding') return original.end.call(this, chunk, encoding, callback)
    phase = 'ended'
    res.off('close', abandon)
    endCallback = callback
    let text: string | null = null
    if (res.statusCode === 200) {
      try {
        const decoded = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size))
        if (!/[\x00-\x08\x0e-\x1f]/.test(decoded)) text = decoded
      } catch {
        // Not text after all (a body compressed without saying so): it goes out untouched.
      }
    }
    resolve({ status: res.statusCode, header, text })
    return this
  } as unknown as ServerResponse['end']

  res.flushHeaders = function (this: ServerResponse) {
    release()
    return original.flushHeaders.call(this)
  } as unknown as ServerResponse['flushHeaders']

  return {
    done,
    fail(error) {
      failure = { error }
      release()
    },
    settle(reply, method) {
      if (failure) throw failure.error
      if (phase !== 'ended') return release()
      phase = 'released'
      if (!reply) {
        original.end.call(res, Buffer.concat(chunks, size), endCallback)
        return
      }
      if (res.statusCode === 404) {
        // The app's "not found" page is being replaced: drop everything it set for that page.
        for (const name of res.getHeaderNames()) if (!baseline.has(name)) res.removeHeader(name)
        res.statusMessage = ''
      } else {
        for (const name of STALE_AFTER_APPEND) res.removeHeader(name)
      }
      const body = bodyBuffer(reply.body)
      original.writeHead.call(res, reply.status, { ...reply.headers, 'content-length': body.byteLength })
      original.end.call(res, method === 'HEAD' ? undefined : body, endCallback)
    },
  }
}

/**
 * Express, Connect, Fastify (onRequest hook) and plain node:http. Mount it
 * before body parsers. It never reads `req` on ordinary routes or webhooks, so
 * the body stays intact.
 */
export function createNodeMiddleware(options: CounterRealmOptions = {}) {
  const engine = new Engine(options)
  return (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void): void => {
    // Express sets x-powered-by before any middleware runs.
    engine.state.observeHeaders((name) => res.getHeader(name))
    let capture: Capture | undefined
    const engineReq = toEngineRequest(req, () => {
      // robots.txt: run the app's own handler, in process, and read what it answers.
      capture = captureDownstream(res)
      try {
        next()
      } catch (error) {
        capture.fail(error)
      }
      return capture.done
    })
    void engine.evaluate(engineReq).then((reply) => {
      if (capture) {
        capture.settle(reply, req.method)
      } else if (reply) {
        send(res, reply, req.method)
      } else {
        installHookInjector(engine, req, res, engineReq.pathname)
        next()
      }
    })
  }
}
