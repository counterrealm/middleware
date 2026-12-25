import { Engine, type CounterRealmOptions, type EngineRequest } from '../classify.js'
import { attachHookHeaders, passThrough, toEngineRequest, toResponse } from './fetch.js'

export interface NextEventLike {
  waitUntil?: (promise: Promise<unknown>) => void
}

const waitUntilOf = (event: unknown) => {
  const target = event as NextEventLike | undefined
  return typeof target?.waitUntil === 'function' ? (p: Promise<unknown>) => target.waitUntil!(p) : undefined
}

const defaultEngine = /* @__PURE__ */ new Engine()

/**
 * A self-hosted Next.js server builds `req.url` from the address it listens on
 * (`http://localhost:3000/...`), not from the `Host` header, so the header is
 * passed along for the `allowedHosts` check on robots.txt.
 */
const toNextEngineRequest = (req: Request, event: unknown): EngineRequest => ({
  ...toEngineRequest(req, 'nextjs', waitUntilOf(event)),
  robotsHostHeader: req.headers.get('host') ?? undefined,
})

/**
 * Next.js 16: `export { proxy } from '@counterrealm/middleware'` in proxy.ts
 *
 * The zero-configuration export. It serves decoys, reports telemetry and
 * rejects canary credentials. It takes no options, so it cannot know which
 * header carries the client address: quarantine by address, robots.txt
 * augmentation and hook headers need `withCounterRealm(handler, options)`.
 */
export async function proxy(req: Request, event?: NextEventLike): Promise<Response> {
  const engineReq = toNextEngineRequest(req, event)
  const reply = await defaultEngine.evaluate(engineReq)
  // A "continue" response cannot see the route's status or headers, so it carries no hook headers.
  return reply ? toResponse(reply, req.method) : passThrough()
}

/** Next.js 13-15: `export { middleware } from '@counterrealm/middleware'` in middleware.ts */
export const middleware = proxy

/**
 * Runs CounterRealm first, then hands the untouched request to your handler
 * (Clerk, Auth.js, Supabase, custom). The handler's result is returned as is,
 * except for hook headers: see `preemptiveHooks` and `nextHookPaths`.
 */
export function withCounterRealm<Req extends Request, Event, Result>(
  handler: (req: Req, event: Event) => Result | Promise<Result>,
  options: CounterRealmOptions = {},
): (req: Req, event: Event) => Promise<Result | Response> {
  const engine = new Engine(options)
  return async (req, event) => {
    const engineReq = toNextEngineRequest(req, event)
    const reply = await engine.evaluate(engineReq)
    if (reply) return toResponse(reply, req.method)
    const result = await handler(req, event)
    if (result instanceof Response) {
      // A "continue" response is not the app's answer, so it says nothing about the host.
      if (result.headers.get('x-middleware-next') === null) {
        engine.state.observeHeaders((name) => result.headers.get(name))
      }
      return attachHookHeaders(engine, engineReq.pathname, engineReq.method, result, req.headers.get('user-agent'))
    }
    return result
  }
}
