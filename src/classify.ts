import { ControlPlaneClient, type DecoyRequest, type EventType, type FailureKind } from './client.js'
import {
  constantTimeEqual,
  deriveKeyring,
  fromBase64Url,
  hmac,
  importHmacKey,
  mintToken,
  signTimestamp,
  toBase64Url,
  toHex,
  verifyAuthHeadersLocally,
  verifyDrillMarker,
  verifyTimestamp,
  type HeaderReader,
  type Keyring,
} from './crypto.js'
import {
  CidrSet,
  FORWARDING_HEADERS,
  hasForwardingHeader,
  ipKey,
  isCdnEdge,
  isSharedAddress,
  parseIp,
  parseRemoteAddress,
  resolveClient,
  type ClientAddress,
  type IpBytes,
  type IpConfig,
  type IpSource,
  type Unverified,
} from './ip.js'
import {
  derivePathTemplates,
  matchesSensitiveProbeGrammar,
  matchHookPath,
  MAX_HOP_DEPTH,
  MAX_PATH_TRAP_ID,
  mintApiHop,
  mintArchiveHop,
  mirageScope,
  normalizePath,
  robotsTrapPaths,
  timeBucket,
  verifyDrillTrapPath,
  verifyHopPath,
  type PathTemplates,
  type ProbeKind,
} from './paths.js'
import { State } from './state.js'

export interface CounterRealmOptions {
  /** Defaults to process.env.COUNTERREALM_API_KEY, read on the first request. */
  apiKey?: string
  /** Defaults to process.env.COUNTERREALM_ENDPOINT, then https://api.counterrealm.com */
  endpoint?: string
  /** Hard limit on a decoy fetch before failing open. Default 400. */
  timeoutMs?: number
  /** Default two hours. */
  quarantineTtlMs?: number
  /** Prefix your own API keys use, e.g. "acme_live_". Default "sk_live_". */
  tokenPrefix?: string
  /** "strict" replaces client addresses with a keyed hash before anything is sent. */
  privacyMode?: 'standard' | 'strict'
  /**
   * The one place the client address is read from. Nothing else is consulted
   * and there is no fallback: if the source has no valid address for a request,
   * that request is served without any address-based containment.
   * - "socket": the direct TCP peer. The default where the runtime has one (Node).
   * - "cloudflare": `CF-Connecting-IP`.
   * - "fly": `Fly-Client-IP`.
   * - "vercel": the right-most entry of `X-Vercel-Forwarded-For`.
   * On runtimes without a socket peer (Next.js middleware, Workers, other fetch
   * runtimes) there is no default: until this or `trustedProxies` is set,
   * quarantine by address is off. See "Client addresses" in the README.
   */
  ipSource?: IpSource
  /**
   * Your own proxies, for reading `X-Forwarded-For` safely.
   * - A list of CIDRs: start at the socket peer, skip every hop inside the list
   *   from right to left, and take the first address outside it.
   * - A number n: the client is the n-th entry from the right (1 = the last one).
   *   0 states that nothing sits in front of the server: the socket peer is the
   *   client and forwarding headers are ignored.
   * Ignored when `ipSource` is set.
   */
  trustedProxies?: readonly string[] | number
  /**
   * Execution mode. Default "active".
   * - "active": serves decoys, emits telemetry, rejects canary credentials and quarantines callers on replay or velocity.
   * - "observe_only": serves decoys, augments robots.txt and emits telemetry without quarantining or returning 401.
   * - "passthrough": bypasses the middleware immediately with zero overhead or outbound calls.
   */
  mode?: 'active' | 'observe_only' | 'passthrough'
  /**
   * Hosts this app is served on (e.g. "acme.com", ".acme.dev", "localhost:3000").
   * Only needed where the middleware cannot call your app in process (the
   * Next.js exports, or the fetch adapter without `next`): robots.txt is then
   * augmented only for these hosts, by fetching it from them.
   */
  allowedHosts?: string[]
  /**
   * Which ordinary routes refuse a quarantined address. Default "api_only".
   * - "api_only": API routes (`/api`, `/graphql`, `/trpc`, `/rpc` and
   *   `apiPathPrefixes`), every request that is not GET, HEAD or OPTIONS, and
   *   Next.js server actions. Pages stay reachable, so the other people behind
   *   an address a quarantined client shares (an office VPN, carrier NAT) can
   *   still read the site.
   * - "all": every route.
   */
  containmentScope?: 'api_only' | 'all'
  /** Extra URL path prefixes treated as API routes in "api_only" mode. */
  apiPathPrefixes?: string[]
  /**
   * Add `X-SourceMap` and `Link` pointers to the tenant's hook paths: on normal
   * 200 HTML/JSON responses where the adapter sees the response, and on 200
   * HTML/JSON decoys. Bodies are never buffered. Default true in "active",
   * false otherwise.
   */
  preemptiveHooks?: boolean
  /**
   * Next.js middleware cannot see the route's response, so by default it adds
   * no hook header. For GET/HEAD requests whose pathname is exactly one of
   * these, it adds `X-SourceMap` (never `Link`) to the "continue" response.
   * List only routes that answer 200; Next.js applies the header over a
   * same-named one set by the route. Default [].
   */
  nextHookPaths?: string[]
  /**
   * What a verified canary credential on an ordinary route gets. Default "block_401".
   * - "block_401": a local 401, and the sender is quarantined when attributable.
   * - "observe_only": the replay is recorded and the request passes through.
   */
  canaryBehavior?: 'block_401' | 'observe_only'
  /**
   * What a quarantined or hive-matched address gets on the routes `containmentScope` covers. Default "block_401".
   * - "block_401": the local 401.
   * - "observe_only": the request passes through and is noted, at most once per
   *   address every ten minutes. Addresses are still tracked and reported, and a
   *   canary credential is still refused under `canaryBehavior: "block_401"`.
   */
  quarantineBehavior?: 'block_401' | 'observe_only'
  /** Opt-in cross-tenant Hive Immunity via GET /v1/sync?hive=1. Default false. */
  hiveImmunity?: boolean
  /**
   * Send up to 2,048 bytes of the request body with POST/PUT/PATCH requests to
   * a mirage endpoint or a signed API hop. Never applies to any other route.
   * Default true; false means no request body is ever read.
   */
  sendDecoyBodyPreview?: boolean
  /**
   * Treat static root probe filenames (`/.env*`, `/.git/*`, `/wp-config.php`,
   * `/dump.sql`, `/terraform.tfstate`, and similar unsigned built-in probe
   * paths) as trap paths. Default false so post-deploy CI/CD assertions,
   * Nuclei exposure templates, SOC2 DAST scanners, and external cyber-rating
   * crawlers see zero synthetic dotfile leaks out of the box, while signed
   * `Link`, `X-SourceMap`, and `/robots.txt` paths remain active. Set true to
   * opt back in to built-in static dotfile lures.
   */
  dotfiles?: boolean
}

export type WaitUntil = (promise: Promise<unknown>) => void

export interface HookHeaders {
  sourceMap: string
  link: string
}

/** What the app itself answered for /robots.txt, read in process. */
export interface RobotsUpstream {
  status: number
  header: (name: string) => string | null
  /** The body when it is plain text small enough to extend; otherwise null. */
  text: string | null
}

export interface EngineRequest {
  method: string
  pathname: string
  search: string
  hostname: string
  /** Host header / URL host including optional port. */
  host?: string | undefined
  headers: HeaderReader
  /** Address of the direct socket peer. Undefined on runtimes that expose none. */
  peerIp?: string | undefined
  stackHint: string
  waitUntil?: WaitUntil | undefined
  /** Runs the downstream handler for this request and reports its robots.txt. */
  robotsInProcess?: (() => Promise<RobotsUpstream>) | undefined
  /**
   * Fetches the app's robots.txt by URL, sending `marker` so the receiving
   * instance does not augment it again. Called only for hosts in `allowedHosts`.
   */
  robotsFetch?: ((marker: Record<string, string>) => Promise<Response>) | undefined
  /**
   * The `Host` header, set only by an adapter whose runtime builds the request
   * URL from the address the server listens on instead of from that header
   * (self-hosted Next.js: `http://localhost:3000/...`). It is compared with
   * `allowedHosts` only when the URL names this machine itself.
   */
  robotsHostHeader?: string | undefined
  /**
   * Lazily reads at most `maxBytes` of the request body.
   * Invoked ONLY for mutations on a mirage endpoint or signed API hop, never on ordinary routes.
   */
  readBodyPreview?: ((maxBytes: number) => Promise<string | undefined>) | undefined
}

export interface Reply {
  status: number
  headers: Record<string, string>
  /** Text, or the exact bytes of a decoy that is not text. */
  body: string | Uint8Array
}

interface Trap {
  kind: ProbeKind
  /** A path only this tenant's key can produce, as opposed to the built-in probe grammar. */
  signed: boolean
  hopDepth: number
  /** 0 when the path itself carries no trap id. */
  trapId: number
}

interface Context {
  keys: Keyring
  templates: PathTemplates
  client: ControlPlaneClient
}

interface Config {
  observeOnly: boolean
  canaryObserve: boolean
  quarantineObserve: boolean
  containAllRoutes: boolean
  hooks: boolean
  nextHookPaths: ReadonlySet<string>
  sendBodyPreview: boolean
  dotfiles: boolean
  ip: IpConfig
  /** Things to tell the operator once, on the first request rather than at import. */
  notes: string[]
}

const DEFAULT_ENDPOINT = 'https://api.counterrealm.com'
const SDK_VERSION = '0.1.3'
const VERIFY_PATH = '/api/__counterrealm_verify'
const LOOPBACK_HEADER = 'x-cr-internal'
const SYNC_INTERVAL_MS = 30_000
const SYNC_CLEAN_THRESHOLD = 5_000
const MAX_PENDING_CLEAN_REQUESTS = 50_000_000
const MAX_PENDING_CHECK_US = 50_000_000 * 1_000_000
const MAX_PENDING_SUPPRESSED_401 = 10_000_000
/** Entries of one kind in a full `/v1/sync` page; a full page is followed by another request. */
const SYNC_PAGE_SIZE = 256
/** Pages fetched in one sync round, so a huge backlog cannot hold a request's background work open. */
const MAX_SYNC_PAGES = 16
const ROBOTS_TTL_MS = 10 * 60_000
const ROBOTS_TIMEOUT_MS = 1500
export const MAX_ROBOTS_BYTES = 512 * 1024
const MAX_SYNCED_QUARANTINE_MS = 7 * 86_400_000
const MAX_BODY_PREVIEW_BYTES = 2048
const MAX_QUERY_RAW_CHARS = 1024
const MAX_PROBE_HEADER_CHARS = 256
const WARN_INTERVAL_MS = 60_000
/** Telemetry posts in flight at once, events per post, and posts one flusher makes before yielding. */
const MAX_FLUSHERS = 2
const MAX_EVENTS_PER_POST = 100
const MAX_POSTS_PER_FLUSHER = 8
const FLUSH_BACKOFF_MS = 5000

// On a verified trap path the caller's custom (`x-`) headers go to the decoy
// renderer with `Content-Type`, so a decoy can react to what was sent. The
// limits keep that small, and a header over a limit is left out whole: a
// truncated secret is still a leak.
const MAX_FORWARDED_HEADERS = 8
const MAX_FORWARDED_HEADERS_BYTES = 512
const MAX_FORWARDED_NAME_BYTES = 64
const MAX_FORWARDED_VALUE_BYTES = 128

/** Header names that are never forwarded, whatever they carry. */
const NEVER_FORWARDED = {
  exact: new Set<string>([
    // Credentials. Only `x-` names are candidates at all; the others are named so this holds if that rule ever changes.
    'cookie', 'set-cookie', 'authorization', 'proxy-authorization', 'x-api-key', 'api-key',
    // The client's address and the proxy chain, including every header the address resolver reads.
    ...FORWARDING_HEADERS, 'x-client-ip', 'x-cluster-client-ip', 'x-originating-ip', 'x-remote-ip', 'x-remote-addr',
    // Added by a platform or a tracer on the way in, not by the caller.
    'x-cloud-trace-context', 'x-matched-path', 'x-request-id', 'x-correlation-id', 'x-trace-id',
  ]),
  prefixes: [
    // This package's own markers.
    'x-counterrealm-', 'x-cr-',
    // The proxy chain: what the client connected to and asked for before any rewrite.
    'x-forwarded-', 'x-original-',
    // Families a hosting platform, CDN, mesh or tracer injects: account and deployment identity, signatures, trace context.
    'x-vercel-', 'x-amz-', 'x-amzn-', 'x-goog-', 'x-google-', 'x-appengine-', 'x-ms-', 'x-azure-', 'x-arr-', 'x-envoy-',
    'x-nf-', 'x-akamai-', 'x-fastly-', 'x-sucuri-', 'x-middleware-', 'x-nextjs-', 'x-invoke-', 'x-now-', 'x-b3-', 'x-datadog-',
  ],
  // A name containing one of these usually carries a secret or identifies a person.
  fragments: [
    'token', 'secret', 'session', 'cookie', 'passw', 'credential', 'csrf', 'xsrf', 'apikey', 'api-key', 'jwt', 'user', 'email',
  ],
} as const

function isForwardedHeader(name: string): boolean {
  if (!name.startsWith('x-') || NEVER_FORWARDED.exact.has(name)) return false
  for (const prefix of NEVER_FORWARDED.prefixes) if (name.startsWith(prefix)) return false
  for (const fragment of NEVER_FORWARDED.fragments) if (name.includes(fragment)) return false
  return true
}

/** Trap kinds that accept writes, so the first bytes of the body say what was attempted. */
const BODY_PREVIEW_KINDS = new Set<ProbeKind>(['mirage_endpoint', 'polymorphic_hop'])
const JWT_META_KINDS = new Set<ProbeKind>(['mirage_endpoint'])

/** Infrastructure healthchecks and synthetic monitors that must not receive hook headers. */
const INFRA_HEALTHCHECK_UA =
  /(?:^|[\s(;+])(?:kube-probe\/|elb-healthchecker\/|fly-healthcheck|googlehc\/|vercel|checkly|datadogsynthetics|uptimerobot)/i

export function isInfraHealthcheckUserAgent(userAgent: string | null | undefined): boolean {
  return Boolean(userAgent && INFRA_HEALTHCHECK_UA.test(userAgent))
}

/** `Sec-Fetch-Dest` values a page sets by embedding a URL, without its visitor choosing anything. */
const SUBRESOURCE_DESTS = new Set([
  'image', 'script', 'style', 'font', 'media', 'audio', 'video', 'track', 'iframe', 'frame', 'embed', 'object',
])

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

let warnedMissingKey = false

/** At most one line per kind per minute, and nothing the operator configured as a secret. */
class Warner {
  private readonly last = new Map<string, number>()

  warn(kind: string, message: string, intervalMs = WARN_INTERVAL_MS): void {
    const now = Date.now()
    const previous = this.last.get(kind)
    if (previous !== undefined && now - previous < intervalMs) return
    this.last.set(kind, now)
    console.warn(`[counterrealm] ${message}`)
  }

  once(kind: string, message: string): void {
    this.warn(kind, message, Infinity)
  }
}

function normalizeOptions(options: CounterRealmOptions): Config {
  const raw = options as Record<string, unknown>
  const notes: string[] = []
  const mode = options.mode ?? 'active'

  let source: IpSource | null = null
  let invalid = false
  if (raw.ipSource !== undefined) {
    if (raw.ipSource === 'socket' || raw.ipSource === 'cloudflare' || raw.ipSource === 'fly' || raw.ipSource === 'vercel') {
      source = raw.ipSource
    } else {
      invalid = true
      notes.push('ipSource must be "socket", "cloudflare", "fly" or "vercel"; no client address will be trusted until it is fixed.')
    }
  }

  let proxyHops: number | null = null
  let proxyCidrs: CidrSet | null = null
  const proxies = raw.trustedProxies
  if (typeof proxies === 'number') {
    if (Number.isInteger(proxies) && proxies >= 0 && proxies <= 64) proxyHops = proxies
    else {
      invalid = true
      notes.push('trustedProxies must be a whole number from 0 to 64 or a list of CIDRs; no client address will be trusted until it is fixed.')
    }
  } else if (Array.isArray(proxies)) {
    const parsed = CidrSet.parse(proxies)
    proxyCidrs = parsed.set
    if (parsed.invalid.length > 0) {
      invalid = true
      notes.push(
        `trustedProxies has ${parsed.invalid.length} entr${parsed.invalid.length === 1 ? 'y that is' : 'ies that are'} not a CIDR ` +
          `(first: "${parsed.invalid[0]}"); no client address will be trusted until it is fixed.`,
      )
    }
  } else if (proxies !== undefined) {
    invalid = true
    notes.push('trustedProxies must be a whole number or a list of CIDRs; no client address will be trusted until it is fixed.')
  }
  const directlyExposed = proxies === 0
  if (source !== null && proxies !== undefined && !(source === 'socket' && directlyExposed)) {
    notes.push('both ipSource and trustedProxies are set; ipSource is used and trustedProxies only marks addresses that are never quarantined.')
  }

  // Removed options that an existing caller may still pass at runtime.
  if (raw.trustForwardedFor !== undefined) {
    let mapped = 'it is ignored'
    if (source === null && proxies === undefined) {
      if (raw.trustForwardedFor === 'fly') {
        source = 'fly'
        mapped = 'it is read as ipSource: "fly"'
      } else if (raw.trustForwardedFor === false) {
        source = 'socket'
        mapped = 'it is read as ipSource: "socket"'
      }
    }
    notes.push(`trustForwardedFor was removed (${mapped}); set ipSource or trustedProxies instead.`)
  }
  if (raw.canaryBehavior !== undefined && raw.canaryBehavior !== 'block_401' && raw.canaryBehavior !== 'observe_only') {
    notes.push('canaryBehavior accepts "block_401" or "observe_only"; any other value behaves as "block_401".')
  }
  if (raw.quarantineBehavior !== undefined && raw.quarantineBehavior !== 'block_401' && raw.quarantineBehavior !== 'observe_only') {
    notes.push('quarantineBehavior accepts "block_401" or "observe_only"; any other value behaves as "block_401".')
  }
  if (raw.containmentScope !== undefined && raw.containmentScope !== 'api_only' && raw.containmentScope !== 'all') {
    notes.push('containmentScope accepts "api_only" or "all"; any other value behaves as "api_only".')
  }

  return {
    observeOnly: mode === 'observe_only',
    canaryObserve: raw.canaryBehavior === 'observe_only',
    quarantineObserve: raw.quarantineBehavior === 'observe_only',
    containAllRoutes: raw.containmentScope === 'all',
    hooks: mode === 'passthrough' ? false : typeof options.preemptiveHooks === 'boolean' ? options.preemptiveHooks : mode === 'active',
    nextHookPaths: new Set(Array.isArray(options.nextHookPaths) ? options.nextHookPaths.filter((p) => typeof p === 'string') : []),
    sendBodyPreview: options.sendDecoyBodyPreview !== false,
    dotfiles: options.dotfiles === true,
    ip: { source, proxyHops, proxyCidrs, invalid, directlyExposed },
    notes,
  }
}

export class Engine {
  readonly state = new State()
  private readonly config: Config
  private readonly warner = new Warner()
  private ready: Promise<Context> | undefined
  private cachedTemplates: PathTemplates | null = null
  private robotsLines: { bucket: number; lines: string[] } | null = null
  private reportedDrops = 0
  private reportedEvictions = 0

  /** Constructing an engine does no work and prints nothing: it may run at import time. */
  constructor(readonly options: CounterRealmOptions = {}) {
    this.config = normalizeOptions(options)
  }

  private apiKey(): string {
    // Literal property access: bundlers inline it and nothing else is ever read.
    const fromEnv = typeof process === 'undefined' ? undefined : process.env?.COUNTERREALM_API_KEY
    return (this.options.apiKey ?? fromEnv ?? '').trim()
  }

  private endpoint(): string {
    const fromEnv = typeof process === 'undefined' ? undefined : process.env?.COUNTERREALM_ENDPOINT
    return (this.options.endpoint || fromEnv || DEFAULT_ENDPOINT).replace(/\/+$/, '')
  }

  preemptiveHooksEnabled(): boolean {
    return this.config.hooks
  }

  hookHeaders(): HookHeaders | null {
    if (!this.config.hooks || !this.cachedTemplates) return null
    return {
      sourceMap: this.cachedTemplates.sourcemapPath,
      link: `<${this.cachedTemplates.openapiPath}>; rel="describedby"`,
    }
  }

  /** For adapters that can see the app's response: a 200 HTML/JSON answer to a GET or HEAD. */
  shouldInjectHooks(
    pathname: string,
    method: string,
    status: number,
    contentType: string | null | undefined,
    userAgent?: string | null,
  ): boolean {
    if (!this.config.hooks || !this.cachedTemplates) return false
    if (isInfraHealthcheckUserAgent(userAgent)) return false
    const upper = method.toUpperCase()
    if (upper !== 'GET' && upper !== 'HEAD') return false
    if (status !== 200) return false
    const normalized = normalizePath(pathname).toLowerCase()
    if (normalized.includes('/webhook') || normalized === '/robots.txt') return false
    return isHookContentType(contentType)
  }

  /**
   * Headers for a "continue" response, whose route the middleware cannot see.
   * Nothing, unless the operator listed this exact path in `nextHookPaths`;
   * then `X-SourceMap` only. Never `Link`: Next.js would replace the route's own.
   */
  continueHeaders(pathname: string, method: string, userAgent?: string | null): Record<string, string> {
    const hooks = this.hookHeaders()
    if (!hooks || !this.config.nextHookPaths.has(pathname) || isInfraHealthcheckUserAgent(userAgent)) return {}
    const upper = method.toUpperCase()
    return upper === 'GET' || upper === 'HEAD' ? { 'x-sourcemap': hooks.sourceMap } : {}
  }

  /** Lazy: edge runtimes forbid this work while a module is being evaluated. */
  context(): Promise<Context> | null {
    if (this.ready) return this.ready
    const apiKey = this.apiKey()
    if (!apiKey) {
      if (!warnedMissingKey) {
        warnedMissingKey = true
        console.warn('[counterrealm] COUNTERREALM_API_KEY not set — operating in pass-through mode')
      }
      return null
    }
    const endpoint = this.endpoint()
    if (isPlaintextRemote(endpoint)) {
      this.warner.once('plaintext', 'the endpoint uses http://, so the control-plane credential and telemetry travel unencrypted. Use https://.')
    }
    this.ready = (async () => {
      const keys = await deriveKeyring(apiKey)
      const templates = await derivePathTemplates(keys)
      this.cachedTemplates = templates
      return {
        keys,
        templates,
        client: new ControlPlaneClient(endpoint, keys.authToken, this.options.timeoutMs ?? 400, (kind, status) =>
          this.controlPlaneFailed(kind, status),
        ),
      }
    })()
    this.ready.catch(() => (this.ready = undefined))
    return this.ready
  }

  private controlPlaneFailed(kind: FailureKind, status?: number): void {
    const effect = 'Probes fail open to your app and telemetry is queued (bounded) meanwhile.'
    if (kind === 'auth') {
      this.warner.warn('auth', `the control plane rejected the API key (HTTP ${status}). No decoys are served and no telemetry is delivered until COUNTERREALM_API_KEY is corrected.`)
    } else if (kind === 'timeout') {
      this.warner.warn('timeout', `the control plane did not answer in time. ${effect}`)
    } else if (kind === 'unreachable') {
      this.warner.warn('unreachable', `the control plane could not be reached. ${effect}`)
    } else {
      this.warner.warn('status', `the control plane answered HTTP ${status}. ${effect}`)
    }
  }

  /** A reply to send, or null to let the application handle the request. Never throws. */
  async evaluate(req: EngineRequest): Promise<Reply | null> {
    if (this.options.mode === 'passthrough') return null
    try {
      for (const note of this.config.notes.splice(0)) console.warn(`[counterrealm] ${note}`)
      const ready = this.context()
      return ready ? await this.decide(req, await ready) : null
    } catch {
      return null
    }
  }

  private async decide(req: EngineRequest, ctx: Context): Promise<Reply | null> {
    const startMs = nowHighResMs()
    const { state, config } = this
    const { keys, templates } = ctx
    const { headers, pathname } = req
    const observeOnly = config.observeOnly

    this.startSync(req, ctx)

    // 1. Our own robots.txt fetch, and signed CI scanners.
    // The loopback marker is signed rather than a per-process random value:
    // the self-request may land on another instance, which must recognise it too.
    const marker = headers.get(LOOPBACK_HEADER)
    if (
      marker !== null &&
      pathname === '/robots.txt' &&
      (await verifyTimestamp(keys.pathMac, marker, 'internal', '', 60))
    ) {
      return null
    }
    if (await verifyTimestamp(keys.pathMac, headers.get('x-counterrealm-bypass'), 'bypass', `:${pathname}`, 300)) {
      return null
    }

    const drill = await verifyDrillMarker(keys, headers.get('x-counterrealm-drill'))

    // 2. Is this path a trap? Only two things can make it one: a URL signed
    // with this tenant's key, or (when `dotfiles: true`) the built-in probe
    // grammar compiled into the package.
    const hop = await verifyHopPath(keys, templates, pathname)
    const hookKind = hop ? null : matchHookPath(templates, pathname)
    const probeKind = hop || hookKind || !config.dotfiles ? null : matchesSensitiveProbeGrammar(pathname)
    const drillTrap = !hop && !hookKind && !probeKind && drill && (await verifyDrillTrapPath(keys, pathname))
    const trap: Trap | null = hop
      ? { kind: hop.kind, signed: true, hopDepth: hop.hopDepth, trapId: hop.trapId }
      : hookKind
        ? { kind: hookKind, signed: true, hopDepth: 0, trapId: 0 }
        : probeKind
          ? { kind: probeKind, signed: false, hopDepth: 0, trapId: 0 }
          : drillTrap
            ? { kind: 'polymorphic_hop', signed: true, hopDepth: 0, trapId: 1 }
            : null

    // 3. Is the caller presenting a credential that only ever existed inside a decoy?
    // On ordinary routes only the credential headers are examined; never the
    // query string, a cookie, or the body.
    const token = await verifyAuthHeadersLocally(keys, headers, {
      tokenPrefix: this.options.tokenPrefix || 'sk_live_',
      revokedDigests: state.revokedTokenDigests,
      queryKey: trap && req.search ? new URLSearchParams(req.search).get('api_key') : null,
    })

    // 4. Who is asking, and can anything be held against that address?
    const client = resolveClient(headers, req.peerIp, config.ip)
    if (!client.verified) this.warnUnverified(client.reason)
    // In socket mode a peer that relays forwarding headers is most likely a proxy nobody declared.
    const relayed = client.socketGuard && hasForwardingHeader(headers)
    if (relayed) {
      if (!isSharedAddress(client.bytes!)) state.forwardingPeers.set(client.key, true)
      this.warner.once(
        'ip_proxy',
        'requests arrive with forwarding headers but neither ipSource nor trustedProxies is set, so the socket peer is treated as an undeclared proxy and is never quarantined. ' +
          'Declare the proxy (ipSource or trustedProxies), or set trustedProxies: 0 if this server is reached directly.',
      )
    }
    let quarantinableMemo: boolean | undefined
    const quarantinable = () =>
      (quarantinableMemo ??= client.verified && !relayed && !this.neverQuarantine(client.key, client.bytes!))
    const elsewhere = initiatedElsewhere(headers, req.host ?? req.hostname)
    /** May what this request does be held against the address it came from? */
    const attributable = () => !drill && !elsewhere && quarantinable()

    const record = async (type: EventType, trapId: number, reconIpHash: number, noAttribution: boolean) => {
      state.enqueue({
        event_type: type,
        ts_ms: Date.now(),
        method: req.method,
        // The path only: query strings can carry personal data.
        target_path: pathname.slice(0, 1024),
        ip_or_hash: await this.ipReference(keys, client),
        ip_is_hashed: client.verified && this.options.privacyMode === 'strict',
        trap_id: trapId,
        hop_depth: trap?.hopDepth ?? 0,
        recon_ip_hash: reconIpHash,
        user_agent: (headers.get('user-agent') ?? '').slice(0, 256),
        ...(noAttribution ? { no_attribution: true as const } : {}),
        ...(trap ? { probe_kind: trap.kind } : {}),
      })
    }
    const promote = async (trapId: number, reconIpHash: number) => {
      if (observeOnly || !quarantinable()) return
      const expiresAt = Date.now() + (this.options.quarantineTtlMs ?? 2 * 60 * 60 * 1000)
      if (state.quarantined.set(client.key, expiresAt)) await record('cohort_quarantined', trapId, reconIpHash, false)
    }
    const block = () => {
      state.local401BlocksDelta++
      this.flush(req, ctx)
      return this.unauthorized()
    }

    // 5. Onboarding fire drill.
    if (pathname === VERIFY_PATH && token && (token.isFireDrill || drill)) {
      await record('verify_drill', token.trapId, token.reconIpHash, true)
      this.flush(req, ctx)
      return this.drillReply()
    }

    // 6. A canary credential. The request is refused whoever sent it; the
    // sender's address is only held responsible when the request is its own doing.
    const replay = token && !token.isFireDrill ? token : null
    let canaryContained = false
    /** A canary was presented that must not be held against the sender, even where the request otherwise could be. */
    let replayExcused = false
    if (replay) {
      // A URL can be planted in a page or a link, and so can the credentials embedded in one.
      const planted =
        replay.source === 'query' || (replay.source === 'basic' && headers.get('sec-fetch-mode') === 'navigate')
      replayExcused = config.canaryObserve || planted
      const held = !replayExcused && attributable()
      await record('decoy_key_replay', replay.trapId, replay.reconIpHash, !held)
      if (held) await promote(replay.trapId, replay.reconIpHash)
      canaryContained = !observeOnly && !config.canaryObserve
      // Answered from memory: no control-plane round trip, and nothing but the header was read.
      if (canaryContained && !trap) return block()
    }

    // 7. A quarantined or cross-tenant Hive-matched address on an ordinary route.
    let ipContained = false
    if (!observeOnly && client.verified) {
      ipContained = await this.isQuarantined(keys, client, quarantinable)
      if (!ipContained && this.options.hiveImmunity && !trap && !isSharedAddress(client.bytes!)) {
        // Refusing waits for the first list; observing never holds a request up.
        if (state.firstSync && !config.quarantineObserve) await state.firstSync
        ipContained = await this.isHiveMatched(client, quarantinable)
      }
    }
    /** Is the address refused, as opposed to watched? */
    const ipBlocked = ipContained && !config.quarantineObserve
    if (ipContained && !trap && this.shouldContain(req)) {
      if (ipBlocked) return block()
      // Let through and noted, without counting as a refusal: one record per address per interval.
      if (state.shouldReportObservedContainment(client.key)) await record('containment_rollup', 0, 0, false)
    }

    // 8. robots.txt
    if (pathname === '/robots.txt' && req.method === 'GET') {
      this.flush(req, ctx)
      return this.robots(req, ctx, marker !== null)
    }

    // 9. Trap paths (recon probes, signed hops, crawl maze, hook and mirage endpoints).
    // This is the only place a control-plane response is ever served.
    if (trap) {
      const requesterHash = client.verified ? await this.reconIpHash(keys, client.key) : 0
      // A signed hop names the cohort it was minted for. Anyone else holding it got it second hand.
      const secondHand = hop !== null && hop.boundHash !== null && hop.boundHash !== requesterHash
      // The decoy request names the canary's cohort, so an excused replay must not look like an attributable one.
      const held = attributable() && !secondHand && !replayExcused
      if (held && !observeOnly && hop !== null && hop.boundHash !== null) {
        if (this.exceedsVelocity(client.key, pathname, hop.kind)) await promote(trap.trapId, requesterHash)
      }
      const served = await this.serveDecoy(req, ctx, trap, client, requesterHash, replay?.reconIpHash, !held)
      // On a built-in probe path a 404 means the renderer has no such file (a branch the checkout
      // does not have, say). That is the app's to answer, as it answers for every other missing file.
      const reply = served.reply?.status === 404 && !trap.signed ? null : served.reply
      await record(reply ? 'decoy_served' : 'probe_observed', served.trapId, served.reconIpHash, !held)
      this.flush(req, ctx)
      if (reply) return reply
      // Fail open for unauthenticated non-signed traps; fail closed for signed URLs or contained callers.
      return trap.signed || canaryContained || ipBlocked ? this.notFound() : null
    }

    // 10. Everyone else: clean pass-through traffic (zero PII/paths/IPs recorded).
    if (!replay && !ipContained) {
      const elapsedUs = Math.max(1, Math.round((nowHighResMs() - startMs) * 1000))
      state.pendingCleanRequests = Math.min(MAX_PENDING_CLEAN_REQUESTS, state.pendingCleanRequests + 1)
      state.pendingCheckUs = Math.min(MAX_PENDING_CHECK_US, state.pendingCheckUs + elapsedUs)
      this.startSync(req, ctx)
    }
    this.flush(req, ctx)
    return null
  }

  private background(req: EngineRequest, work: Promise<unknown>): void {
    const safe = work.catch(() => {})
    try {
      req.waitUntil?.(safe)
    } catch {
      // The promise is already running; losing the lifetime extension is fine.
    }
  }

  // ------------------------------------------------------------ telemetry

  /**
   * Sends queued telemetry in the background. At most MAX_FLUSHERS posts are
   * in flight however many requests arrive; the rest wait in the bounded queue.
   */
  private flush(req: EngineRequest, ctx: Context): void {
    const { state } = this
    if (state.pendingEvents.length === 0 && state.local401BlocksDelta === 0) return
    // While posts are failing nothing else would say that events are being dropped.
    this.reportLosses()
    if (state.flushersInFlight >= MAX_FLUSHERS || Date.now() < state.flushRetryAtMs) return
    state.flushersInFlight++
    const drain = async () => {
      try {
        for (let post = 0; post < MAX_POSTS_PER_FLUSHER; post++) {
          if (state.pendingEvents.length === 0 && state.local401BlocksDelta === 0) break
          const events = state.pendingEvents.splice(0, MAX_EVENTS_PER_POST)
          const blocks = state.local401BlocksDelta
          state.local401BlocksDelta = 0
          const entries = await ctx.client.events(events, blocks)
          if (entries === null) {
            // Not delivered: keep the counter and the events, and give the control plane a moment.
            state.local401BlocksDelta += blocks
            state.requeue(events)
            state.flushRetryAtMs = Date.now() + FLUSH_BACKOFF_MS
            break
          }
          this.applyQuarantines(entries)
        }
      } finally {
        state.flushersInFlight--
        this.reportLosses()
      }
    }
    this.background(req, drain())
  }

  private reportLosses(): void {
    const { state } = this
    if (state.droppedEvents > this.reportedDrops) {
      const count = state.droppedEvents - this.reportedDrops
      this.reportedDrops = state.droppedEvents
      this.warner.warn('events_dropped', `${count} telemetry event(s) were dropped because the queue was full (probe flood, or the control plane is slow or down).`)
    }
    if (state.quarantined.evictions > this.reportedEvictions) {
      const count = state.quarantined.evictions - this.reportedEvictions
      this.reportedEvictions = state.quarantined.evictions
      this.warner.warn('quarantine_full', `the quarantine table is full; ${count} unexpired entr${count === 1 ? 'y was' : 'ies were'} evicted.`)
    }
  }

  // ------------------------------------------------------------- identity

  private warnUnverified(reason: Unverified | undefined): void {
    if (reason === 'unconfigured') {
      this.warner.once(
        'ip_unconfigured',
        'this runtime exposes no socket address and neither ipSource nor trustedProxies is set, so client addresses cannot be verified. ' +
          'Quarantine by address, velocity tracking and hive matching are off; decoys, telemetry and the 401 for canary credentials still work. ' +
          'Set ipSource ("cloudflare", "fly", "vercel") or trustedProxies to turn them on.',
      )
    } else {
      this.warner.once(
        'ip_unresolved',
        'a request had no verifiable client address under the configured ipSource / trustedProxies ' +
          '(missing or malformed header, or a direct connection that did not come through the declared platform). ' +
          'Such requests are served without address-based containment.',
      )
    }
  }

  private async ipHash(keys: Keyring, key: string): Promise<string> {
    let hash = this.state.ipHashes.get(key)
    if (!hash) {
      hash = toHex(await hmac(keys.ipSalt, key))
      this.state.ipHashes.set(key, hash)
    }
    return hash
  }

  /** What goes upstream as the client: '' when unverified, a keyed hash in strict mode. */
  private async ipReference(keys: Keyring, client: ClientAddress): Promise<string> {
    if (!client.verified) return ''
    return this.options.privacyMode === 'strict' ? this.ipHash(keys, client.key) : client.key
  }

  /** The 12-bit cohort hash carried by canaries and signed hop URLs. */
  private async reconIpHash(keys: Keyring, key: string): Promise<number> {
    return parseInt((await this.ipHash(keys, key)).slice(0, 3), 16)
  }

  /**
   * Addresses that are never quarantined, whoever asks for it: private and
   * loopback ranges, known CDN edges, the operator's own proxies, and socket
   * peers seen relaying for others. The CDN lookup is a linear scan, so this
   * runs when an entry is about to be created or applied, not on every request.
   */
  private neverQuarantine(key: string, bytes: IpBytes): boolean {
    return (
      isSharedAddress(bytes) ||
      this.state.forwardingPeers.has(key) ||
      (this.config.ip.proxyCidrs?.overlapsKey(bytes) ?? false) ||
      isCdnEdge(bytes)
    )
  }

  private async isQuarantined(keys: Keyring, client: ClientAddress, quarantinable: () => boolean): Promise<boolean> {
    const table = this.state.quarantined
    if (table.size === 0) return false
    let hit = table.has(client.key)
    if (!hit && this.state.hasHashedEntries) hit = table.has(await this.ipHash(keys, client.key))
    // Checked again on a hit: hashed entries could not be screened when they arrived.
    return hit && quarantinable()
  }

  private async isHiveMatched(client: ClientAddress, quarantinable: () => boolean): Promise<boolean> {
    const { state } = this
    if (!state.hiveEpochKey || state.hiveHashes.size === 0) return false
    let hash = state.hiveIpCache.get(client.key)
    if (!hash) {
      hash = toBase64Url(await hmac(state.hiveEpochKey, client.key)).slice(0, 16)
      state.hiveIpCache.set(client.key, hash)
    }
    return state.hiveHashes.has(hash) && quarantinable()
  }

  private shouldContain(req: EngineRequest): boolean {
    if (this.config.containAllRoutes) return true
    const method = req.method.toUpperCase()
    if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') return true
    if (req.headers.get('next-action') !== null) return true
    return isApiPath(req.pathname, this.options.apiPathPrefixes)
  }

  /** No User-Agent exempts a client: three signed API hops or five maze pages in ten minutes. */
  private exceedsVelocity(key: string, pathname: string, kind: 'polymorphic_hop' | 'crawl_maze'): boolean {
    const hops = this.state.recordHop(key, pathname.replace(/\/[^/]*\.html?$|\/$/, ''), kind)
    const mazeHops = hops.filter((hop) => hop.kind === 'crawl_maze').length
    return hops.length - mazeHops >= 3 || mazeHops >= 5
  }

  // -------------------------------------------------------------- replies

  /**
   * The one local refusal. A canary credential and a quarantined address get
   * exactly this, so the reply does not say which of the two it was.
   */
  private unauthorized(): Reply {
    return {
      status: 401,
      headers: {
        ...this.state.mirroredHeaders,
        'www-authenticate': 'Bearer error="invalid_token"',
        'content-type': 'application/json',
      },
      body: '{"error":"unauthorized"}',
    }
  }

  private drillReply(): Reply {
    return {
      status: 401,
      headers: {
        ...this.state.mirroredHeaders,
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
      },
      body: JSON.stringify({ error: 'unauthorized', verified: true }),
    }
  }

  private notFound(): Reply {
    return {
      status: 404,
      headers: {
        ...this.state.mirroredHeaders,
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
      },
      body: 'Not Found',
    }
  }

  private async serveDecoy(
    req: EngineRequest,
    { keys, templates, client: controlPlane }: Context,
    trap: Trap,
    client: ClientAddress,
    requesterHash: number,
    cohortReconIpHash: number | undefined,
    noAttribution: boolean,
  ): Promise<{ reply: Reply | null; trapId: number; reconIpHash: number }> {
    const hourBucket = timeBucket()
    const issuedMinute = hourBucket * 60
    const normPath = normalizePath(req.pathname).toLowerCase()

    let trapId = trap.trapId
    if (!trapId) {
      const trapMac = await hmac(keys.pathMac, `trap:${normPath}:${requesterHash}:${hourBucket}`)
      trapId = (((trapMac[0]! << 8) | trapMac[1]!) % MAX_PATH_TRAP_ID) + 1
    }

    const exhausted = trap.hopDepth >= MAX_HOP_DEPTH
    const nextDepth = exhausted ? 1 : trap.hopDepth + 1
    const nextTrapId = exhausted ? ((trapId % MAX_PATH_TRAP_ID) + 1) : trapId
    const detBase = `${trap.kind}:${normPath}:${requesterHash}:${hourBucket}`
    const tokenPrefix = this.options.tokenPrefix || 'sk_live_'
    // The next hops are minted for this caller's cohort; unverified callers get URLs bound to nobody.
    const boundHash = client.verified ? requesterHash : null

    const method = req.method.toUpperCase()
    const shouldReadBody =
      this.config.sendBodyPreview &&
      BODY_PREVIEW_KINDS.has(trap.kind) &&
      (method === 'POST' || method === 'PUT' || method === 'PATCH') &&
      typeof req.readBodyPreview === 'function'

    const mint = { trapId, reconIpHash: requesterHash, issuedMinute }
    const [primary, stripe, jwt, apiHop, archiveHop, probeHeaders, bodyPreview] = await Promise.all([
      mintToken(keys, 'custom_prefix', { ...mint, deterministicKey: `primary:${detBase}` }, tokenPrefix),
      mintToken(keys, 'stripe_like', { ...mint, deterministicKey: `stripe:${detBase}` }, tokenPrefix),
      mintToken(keys, 'jwt_like', { ...mint, deterministicKey: `jwt:${detBase}` }, tokenPrefix),
      mintApiHop(keys, templates, nextDepth, nextTrapId, boundHash, hourBucket),
      mintArchiveHop(keys, templates, nextDepth, nextTrapId, boundHash, hourBucket),
      extractProbeHeaders(req.headers, trap.kind, keys),
      shouldReadBody ? req.readBodyPreview!(MAX_BODY_PREVIEW_BYTES).catch(() => undefined) : Promise.resolve(undefined),
    ])

    const queryRaw = sanitizeQueryRaw(req.search)
    const scope = trap.kind === 'mirage_endpoint' ? mirageScope(templates, req.pathname) : null
    const cleanPreview = sanitizeBodyPreview(bodyPreview)
    const nextHopUrls =
      trap.kind === 'openapi_gravity'
        ? [templates.miragePath, apiHop, archiveHop, templates.openapiPrefix]
        : trap.kind === 'sourcemap_mirage'
          ? [templates.miragePath, apiHop, archiveHop]
          : [apiHop, archiveHop]

    const payload: DecoyRequest = {
      schema_version: 1,
      probe_kind: trap.kind,
      method: req.method,
      path: req.pathname.slice(0, 1024),
      hop_depth: trap.hopDepth,
      trap_id: trapId,
      stack_hint: req.stackHint,
      minted_tokens: { primary_api_key: primary, stripe_key: stripe, jwt_token: jwt },
      next_hop_urls: nextHopUrls,
      client_ip_ref: await this.ipReference(keys, client),
      recon_ip_hash: cohortReconIpHash ?? requesterHash,
      ...(noAttribution ? { no_attribution: true as const } : {}),
      ...(scope ? { mirage_scope: scope } : {}),
      ...(queryRaw ? { query_raw: queryRaw } : {}),
      ...(probeHeaders ? { probe_headers: probeHeaders } : {}),
      ...(cleanPreview ? { decoy_body_preview: cleanPreview } : {}),
    }

    const decoy = await controlPlane.decoy(payload)
    if (decoy?.quarantined_ips.length) this.applyQuarantines(decoy.quarantined_ips)

    let reply: Reply | null = null
    if (decoy) {
      const headers: Record<string, string> = {
        'content-type': typeof decoy.body === 'string' ? 'text/plain; charset=utf-8' : 'application/octet-stream',
        ...decoy.headers,
        ...this.state.mirroredHeaders,
        'cache-control': templates.cacheControl,
      }
      // Pointers to the tenant's other hooks, minted here; the control plane cannot set these headers.
      if (
        this.config.hooks &&
        decoy.status === 200 &&
        (method === 'GET' || method === 'HEAD') &&
        isHookContentType(headers['content-type']) &&
        !isInfraHealthcheckUserAgent(req.headers.get('user-agent'))
      ) {
        if (trap.kind !== 'sourcemap_mirage') headers['x-sourcemap'] = templates.sourcemapPath
        if (trap.kind !== 'openapi_gravity') headers.link = `<${templates.openapiPath}>; rel="describedby"`
      }
      reply = { status: decoy.status, headers, body: decoy.body }
    }
    return { reply, trapId, reconIpHash: cohortReconIpHash ?? requesterHash }
  }

  // ----------------------------------------------------------- robots.txt

  private async robotsTraps({ keys, templates }: Context): Promise<string[]> {
    const bucket = timeBucket()
    if (this.robotsLines?.bucket !== bucket) {
      this.robotsLines = { bucket, lines: await robotsTrapPaths(keys, templates, bucket) }
    }
    return this.robotsLines.lines
  }

  /**
   * Appends the tenant's Disallow lines to the app's own robots.txt. The app's
   * file is never replaced: when it cannot be read as plain text the request
   * passes through untouched, and a minimal file is synthesised only when the
   * app answers 404.
   */
  private async robots(req: EngineRequest, ctx: Context, marked: boolean): Promise<Reply | null> {
    const traps = await this.robotsTraps(ctx)
    const reply = (body: string): Reply => ({
      status: 200,
      headers: { ...this.state.mirroredHeaders, 'content-type': 'text/plain; charset=utf-8' },
      body: appendTraps(body, traps),
    })

    if (req.robotsInProcess) {
      // The downstream handler is called directly: no URL is built and nothing leaves the process.
      const upstream = await req.robotsInProcess()
      this.state.observeHeaders(upstream.header)
      if (upstream.status === 404) return reply(DEFAULT_ROBOTS)
      const isText = !/html|json/i.test(upstream.header('content-type') ?? '')
      return upstream.status === 200 && isText && upstream.text !== null ? reply(upstream.text) : null
    }

    // No in-process handler. The only alternative is a fetch, and its target
    // comes from the request, so it is made only to hosts the operator listed.
    const allowed = this.options.allowedHosts
    if (!req.robotsFetch || !allowed?.length || !isRobotsHostAllowed(req, allowed)) return null
    const cacheKey = (req.host ?? req.hostname).toLowerCase()
    const cached = this.state.robots.get(cacheKey)
    if (cached && Date.now() - cached.at <= ROBOTS_TTL_MS) return reply(cached.body)
    // A request that already carries the marker is a self-request, perhaps from
    // an instance whose key differs from ours. It never starts another one.
    if (marked) return cached ? reply(cached.body) : null
    const upstream = await this.fetchRobots(req, ctx.keys)
    if (upstream === 'unusable') return null
    // Unreachable: the last good copy if there is one, otherwise the app answers for itself.
    if (upstream === 'unreachable') return cached ? reply(cached.body) : null
    this.state.robots.set(cacheKey, { body: upstream, at: Date.now() })
    return reply(upstream)
  }

  /** 'unusable' covers auth walls, redirects, 5xx, HTML and oversized bodies: leave the app's answer alone. */
  private async fetchRobots(req: EngineRequest, keys: Keyring): Promise<string | 'unusable' | 'unreachable'> {
    let timer: ReturnType<typeof setTimeout> | undefined
    const load = async () => {
      const response = await req.robotsFetch!({ [LOOPBACK_HEADER]: await signTimestamp(keys, 'internal') })
      const isText = !/html|json/i.test(response.headers.get('content-type') ?? '')
      if (response.status === 200 && isText) return (await readCappedText(response, MAX_ROBOTS_BYTES)) ?? 'unusable'
      void response.body?.cancel().catch(() => {})
      return response.status === 404 ? DEFAULT_ROBOTS : 'unusable'
    }
    const timeout = new Promise<'unreachable'>((resolve) => {
      timer = setTimeout(() => resolve('unreachable'), ROBOTS_TIMEOUT_MS)
    })
    try {
      return await Promise.race([load().catch(() => 'unreachable' as const), timeout])
    } finally {
      clearTimeout(timer)
    }
  }

  // ----------------------------------------------------------------- sync

  /**
   * Triggers a non-blocking background sync (via `waitUntil` on edge runtimes)
   * on the first request, every SYNC_INTERVAL_MS (30s), or once pending clean
   * traffic reaches SYNC_CLEAN_THRESHOLD (5,000 requests), guarded by
   * `syncInFlight` so concurrent traffic never stampedes `/v1/sync`.
   */
  private startSync(req: EngineRequest, ctx: Context): void {
    const { state } = this
    if (state.syncInFlight) return
    const now = Date.now()
    const first = state.lastSyncMs === 0
    const dueByTime = !first && now - state.lastSyncMs >= SYNC_INTERVAL_MS
    const dueByVolume = !first && state.pendingCleanRequests >= SYNC_CLEAN_THRESHOLD
    if (!first && !dueByTime && !dueByVolume) return
    state.lastSyncMs = now
    state.syncInFlight = true
    // With hiveImmunity the first ordinary request waits for this, so it gets the decoy time budget.
    const work = this.sync(ctx.client, first && this.options.hiveImmunity ? (this.options.timeoutMs ?? 400) : undefined)
      .catch(() => {})
      .finally(() => {
        state.syncInFlight = false
      })
    if (first) {
      state.firstSync = work.then(() => {
        state.firstSync = null
      })
    }
    this.background(req, work)
  }

  /**
   * A control-plane address as a local table key: a strict-mode hash as it is,
   * an address as its `ipKey`. Null for anything unusable and, with `screen`,
   * for addresses that are never quarantined.
   */
  private remoteKey(ref: unknown, screen: boolean): { key: string; hashed: boolean } | null {
    if (typeof ref !== 'string') return null
    if (/^[0-9a-f]{64}$/.test(ref)) return { key: ref, hashed: true }
    const bytes = parseRemoteAddress(ref)
    if (!bytes) return null
    const key = ipKey(bytes)
    return screen && this.neverQuarantine(key, bytes) ? null : { key, hashed: false }
  }

  private applyQuarantines(entries: readonly unknown[]): void {
    const now = Date.now()
    for (const entry of entries) {
      const { ip_or_hash: ref, expires_at_ms: expiresAt } = (entry ?? {}) as Record<string, unknown>
      if (typeof expiresAt !== 'number' || !(expiresAt > now)) continue
      const remote = this.remoteKey(ref, true)
      if (!remote) continue
      if (remote.hashed) this.state.hasHashedEntries = true
      this.state.quarantined.set(remote.key, Math.min(expiresAt, now + MAX_SYNCED_QUARANTINE_MS))
    }
    this.reportLosses()
  }

  /**
   * Fetches what changed since the cursor. The control plane sends a bounded
   * page; a full one means more is waiting, so the next page is fetched at
   * once, up to `MAX_SYNC_PAGES` per round. Only the first page uses the
   * caller's time budget.
   */
  async sync(client?: ControlPlaneClient, timeoutMs?: number): Promise<void> {
    const { state } = this
    const c = client ?? (await this.context())?.client
    if (!c) return

    const cleanDelta = state.pendingCleanRequests
    const checkUsDelta = state.pendingCheckUs
    const suppressed401Delta = state.pendingSuppressed401
    state.pendingCleanRequests = 0
    state.pendingCheckUs = 0
    state.pendingSuppressed401 = 0

    for (let page = 0; page < MAX_SYNC_PAGES; page++) {
      const cursor = state.syncCursor
      const metrics =
        page === 0
          ? {
              clean_delta: cleanDelta,
              check_us_delta: checkUsDelta,
              suppressed_401_delta: suppressed401Delta,
              sdk_version: SDK_VERSION,
            }
          : {
              clean_delta: 0,
              check_us_delta: 0,
              suppressed_401_delta: 0,
              sdk_version: SDK_VERSION,
            }
      const data = await c.sync(cursor, Boolean(this.options.hiveImmunity), page === 0 ? timeoutMs : undefined, metrics)
      if (!data) {
        if (page === 0) {
          state.pendingCleanRequests = Math.min(MAX_PENDING_CLEAN_REQUESTS, state.pendingCleanRequests + cleanDelta)
          state.pendingCheckUs = Math.min(MAX_PENDING_CHECK_US, state.pendingCheckUs + checkUsDelta)
          state.pendingSuppressed401 = Math.min(
            MAX_PENDING_SUPPRESSED_401,
            state.pendingSuppressed401 + suppressed401Delta,
          )
        }
        return
      }
      const quarantined = asArray(data.quarantined_ips)
      const released = asArray(data.released_ips)
      const revoked = asArray(data.revoked_token_sha256)
      this.applyQuarantines(quarantined)
      for (const ref of released) {
        const remote = this.remoteKey(ref, false)
        if (remote) state.quarantined.delete(remote.key)
      }
      for (const digest of revoked) {
        if (typeof digest === 'string' && /^[0-9a-f]{64}$/i.test(digest)) state.revokedTokenDigests.set(digest.toLowerCase(), true)
      }
      // `extra_probe_patterns` is deliberately not read: which paths are traps is
      // decided by this package and the tenant key alone.
      if (this.options.hiveImmunity) {
        if (typeof data.hive_epoch_key === 'string' && data.hive_epoch_key.length > 0) {
          if (data.hive_epoch_key !== state.hiveEpochKeyRaw) {
            const raw = fromBase64Url(data.hive_epoch_key)
            if (raw && raw.length === 32) {
              state.hiveEpochKey = await importHmacKey(raw)
              state.hiveEpochKeyRaw = data.hive_epoch_key
              state.hiveIpCache.clear()
            }
          }
        }
        if (Array.isArray(data.hive_hashes)) {
          const next = new Set<string>()
          for (const hash of data.hive_hashes) {
            if (typeof hash === 'string' && /^[A-Za-z0-9_-]{16}$/.test(hash) && next.size < 100_000) {
              next.add(hash)
            }
          }
          state.hiveHashes = next
        }
      }
      if (typeof data.cursor === 'string') state.syncCursor = data.cursor
      const full = Math.max(quarantined.length, released.length, revoked.length) >= SYNC_PAGE_SIZE
      // A cursor that did not move would return the same page again.
      if (!full || state.syncCursor === cursor) return
    }
  }
}

function nowHighResMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now()
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : []
}

/** HTML and JSON are what a client goes on to mine for further endpoints. */
function isHookContentType(contentType: string | null | undefined): boolean {
  if (!contentType) return false
  const type = contentType.toLowerCase()
  return type.includes('text/html') || type.includes('application/json')
}

/** True for an http:// endpoint that is not on this machine or a private network. */
function isPlaintextRemote(endpoint: string): boolean {
  try {
    const url = new URL(endpoint)
    if (url.protocol !== 'http:') return false
    const host = url.hostname.replace(/^\[|\]$/g, '')
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal')) return false
    const bytes = parseIp(host)
    return !(bytes && isSharedAddress(bytes))
  } catch {
    return false
  }
}

/**
 * True when a page, rather than the person or program at this address, made
 * the request: a cross-site fetch, a subresource load, or (for clients that
 * send no fetch metadata) an Origin that is not this host. Such requests are
 * still answered the same way, but nothing is held against the address.
 */
function initiatedElsewhere(headers: HeaderReader, host: string): boolean {
  const site = headers.get('sec-fetch-site')
  if (site === 'cross-site') return true
  const dest = headers.get('sec-fetch-dest')
  if (dest !== null && SUBRESOURCE_DESTS.has(dest.toLowerCase())) return true
  if (site !== null) return false
  const origin = headers.get('origin')
  if (origin === null) return false
  try {
    const theirs = new URL(origin).host.toLowerCase()
    const ours = host.toLowerCase()
    return theirs !== ours && theirs !== ours.replace(/:(?:80|443)$/, '')
  } catch {
    // "null" and anything unparseable cannot be shown to be this site.
    return true
  }
}

/**
 * Reads a text body of at most `maxBytes`, stopping as soon as it is larger.
 * Null when it is too large, not valid UTF-8 (a compressed stream, say) or
 * contains control characters.
 */
export async function readCappedText(response: Response, maxBytes: number): Promise<string | null> {
  if (!response.body) return ''
  if (Number(response.headers.get('content-length') ?? '0') > maxBytes) {
    void response.body.cancel().catch(() => {})
    return null
  }
  const reader = response.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    // Every read is at least one byte or the end, except for empty chunks, which the counter bounds.
    for (let reads = 0; reads < maxBytes; reads++) {
      const { value, done } = await reader.read()
      if (done) break
      if (!value) continue
      total += value.byteLength
      if (total > maxBytes) return null
      chunks.push(value)
    }
  } catch {
    return null
  } finally {
    void reader.cancel().catch(() => {})
  }
  const bytes = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    return /[\x00-\x08\x0e-\x1f]/.test(text) ? null : text
  } catch {
    return null
  }
}

function sanitizeQueryRaw(search: string): string | undefined {
  if (!search) return undefined
  const raw = (search.startsWith('?') ? search.slice(1) : search).replace(/[\x00-\x1f\x7f]/g, '')
  return raw.length > 0 ? raw.slice(0, MAX_QUERY_RAW_CHARS) : undefined
}

function sanitizeBodyPreview(preview: string | undefined): string | undefined {
  if (!preview) return undefined
  const cleaned = preview.replace(/\0/g, '').slice(0, MAX_BODY_PREVIEW_BYTES)
  return cleaned.length > 0 ? cleaned : undefined
}

function cleanMetaValue(value: unknown, pattern: RegExp, maxLen: number): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim().slice(0, maxLen)
  return trimmed.length > 0 && pattern.test(trimmed) ? trimmed : undefined
}

/** Summarises a bearer JWT presented to a mirage endpoint. Never called for any other path. */
async function parseJwtAuthorizationMeta(headers: HeaderReader, keys: Keyring): Promise<string | undefined> {
  const auth = headers.get('authorization')?.trim()
  if (!auth || auth.length > 2200) return undefined
  const token = /^bearer\s+/i.test(auth) ? auth.replace(/^bearer\s+/i, '').trim() : auth
  if (!token.startsWith('eyJ') || token.length > 2048) return undefined
  const parts = token.split('.')
  if (parts.length !== 3) return undefined
  const headerBytes = fromBase64Url(parts[0]!)
  const payloadBytes = fromBase64Url(parts[1]!)
  if (!headerBytes || !payloadBytes) return undefined

  let headerObj: Record<string, unknown>
  let payloadObj: Record<string, unknown>
  try {
    const h: unknown = JSON.parse(textDecoder.decode(headerBytes))
    const p: unknown = JSON.parse(textDecoder.decode(payloadBytes))
    if (!h || typeof h !== 'object' || !p || typeof p !== 'object') return undefined
    headerObj = h as Record<string, unknown>
    payloadObj = p as Record<string, unknown>
  } catch {
    return undefined
  }

  const alg = cleanMetaValue(headerObj.alg, /^[A-Za-z0-9_-]+$/, 32)
  const kid = cleanMetaValue(headerObj.kid, /^[A-Za-z0-9._:/-]+$/, 64)
  const sub = cleanMetaValue(payloadObj.sub, /^[A-Za-z0-9._:@/-]+$/, 64)
  const scope = cleanMetaValue(payloadObj.scope, /^[A-Za-z0-9._: -]+$/, 96)
  const iat = typeof payloadObj.iat === 'number' && Number.isFinite(payloadObj.iat) ? Math.trunc(payloadObj.iat) : undefined

  const sig = parts[2]!
  let tampered = true
  if (sig.length > 0 && alg?.toLowerCase() !== 'none') {
    const expected = toBase64Url(await hmac(keys.tokenEnc, `${parts[0]}.${parts[1]}`))
    tampered = !constantTimeEqual(textEncoder.encode(expected), textEncoder.encode(sig))
  }

  const fields: string[] = []
  if (alg) fields.push(`alg=${alg}`)
  if (kid) fields.push(`kid=${kid}`)
  if (sub) fields.push(`sub=${sub}`)
  if (scope) fields.push(`scope=${scope}`)
  if (iat !== undefined) fields.push(`iat=${iat}`)
  fields.push(`tampered=${tampered ? 'true' : 'false'}`)
  return `jwt:${fields.join(';')}`.slice(0, MAX_PROBE_HEADER_CHARS)
}

async function extractProbeHeaders(
  headers: HeaderReader,
  kind: ProbeKind,
  keys: Keyring,
): Promise<Record<string, string> | undefined> {
  const out: Record<string, string> = {}
  const clean = (name: string) => headers.get(name)?.trim().replace(/[\r\n\0]/g, '') ?? ''
  const contentType = clean('content-type').slice(0, MAX_PROBE_HEADER_CHARS)
  if (contentType) out['content-type'] = contentType

  let count = 0
  let bytes = 0
  for (const listed of headers.keys()) {
    if (count >= MAX_FORWARDED_HEADERS) break
    const name = listed.toLowerCase()
    if (!isForwardedHeader(name) || name in out) continue
    const nameBytes = textEncoder.encode(name).byteLength
    if (nameBytes > MAX_FORWARDED_NAME_BYTES) continue
    const value = clean(name)
    // Cheap bound first: a string is never fewer bytes than it has characters.
    if (!value || value.length > MAX_FORWARDED_VALUE_BYTES) continue
    const valueBytes = textEncoder.encode(value).byteLength
    if (valueBytes > MAX_FORWARDED_VALUE_BYTES || bytes + nameBytes + valueBytes > MAX_FORWARDED_HEADERS_BYTES) continue
    out[name] = value
    count++
    bytes += nameBytes + valueBytes
  }
  if (JWT_META_KINDS.has(kind)) {
    const meta = await parseJwtAuthorizationMeta(headers, keys)
    if (meta) out.authorization_meta = meta
  }
  return Object.keys(out).length > 0 ? out : undefined
}

const DEFAULT_ROBOTS = 'User-agent: *\nAllow: /\n'
const BUILTIN_API_PATH = /^\/(?:api(?:\/|$)|graphql|trpc|rpc)/i

/**
 * Whether a path is an API route under any reading of it. Routers differ on
 * percent escapes, backslashes and dot segments, so each plausible form is
 * tried and one match is enough: for a quarantined caller, doubt means contain.
 */
function isApiPath(pathname: string, extraPrefixes?: readonly string[]): boolean {
  let decoded = pathname
  try {
    decoded = decodeURIComponent(pathname)
  } catch {
    // Malformed escapes: the raw form is all there is.
  }
  const collapse = (path: string) => path.replace(/\\/g, '/').replace(/\/{2,}/g, '/')
  const prefixes: string[] = []
  for (const raw of extraPrefixes ?? []) {
    const trimmed = raw.trim().toLowerCase()
    if (trimmed) prefixes.push((trimmed.startsWith('/') ? trimmed : `/${trimmed}`).replace(/\/+$/, ''))
  }
  for (const path of new Set([collapse(pathname), collapse(decoded), normalizePath(pathname)])) {
    if (BUILTIN_API_PATH.test(path)) return true
    const lower = path.toLowerCase()
    for (const prefix of prefixes) {
      if (prefix === '' || lower === prefix || lower.startsWith(`${prefix}/`)) return true
    }
  }
  return false
}

/**
 * `host` is the request's host as the URL has it: with a port unless it is the
 * scheme's default. An entry matches that whole string, so "acme.com" does not
 * cover "acme.com:8443"; ".acme.dev" covers any subdomain on the default port.
 */
function isAllowedHost(hostname: string, host: string | undefined, allowedHosts: readonly string[]): boolean {
  const target = (host ?? hostname).toLowerCase()
  for (const raw of allowedHosts) {
    const entry = raw.trim().toLowerCase()
    if (!entry) continue
    if (entry.startsWith('.')) {
      if (target.length > entry.length && target.endsWith(entry)) return true
    } else if (target === entry) {
      return true
    }
  }
  return false
}

/**
 * The robots.txt fetch goes to the origin in the request URL, so that origin
 * must be a host the operator listed. One exception: a self-hosted Next.js
 * server gives middleware a URL that names its own listening address, whatever
 * the visitor asked for. There the visitor's `Host` must be listed, and the
 * fetch stays on this machine.
 */
function isRobotsHostAllowed(req: EngineRequest, allowedHosts: readonly string[]): boolean {
  if (isAllowedHost(req.hostname, req.host, allowedHosts)) return true
  const asked = req.robotsHostHeader
  if (!asked || !isLoopbackHostname(req.hostname)) return false
  return isAllowedHost(asked, asked, allowedHosts)
}

function isLoopbackHostname(hostname: string): boolean {
  const name = hostname.toLowerCase()
  return name === 'localhost' || name === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(name)
}

/**
 * Rules belong to the most recent User-agent group. If the file ends in a group
 * for one specific bot, or in a blank line (which older parsers treat as the end
 * of a group), open a new `*` group; parsers merge repeated groups.
 */
function appendTraps(robots: string, traps: readonly string[]): string {
  let agents: string[] = []
  let inRules = true
  for (const line of robots.split(/\r?\n/)) {
    const match = /^\s*(user-agent|allow|disallow)\s*:\s*([^#]*)/i.exec(line)
    if (!match) continue
    if (match[1]!.toLowerCase() !== 'user-agent') {
      inRules = true
      continue
    }
    if (inRules) agents = []
    inRules = false
    agents.push(match[2]!.trim())
  }
  const lead = robots === '' || robots.endsWith('\n') ? robots : robots + '\n'
  const open = agents.includes('*') && !/\n\s*\n$/.test(lead)
  const group = open ? '' : `${lead && !/\n\s*\n$/.test(lead) ? '\n' : ''}User-agent: *\n`
  return lead + group + traps.map((path) => `Disallow: ${path}\n`).join('')
}

// ------------------------------------------------------- operator utilities

/** A canary flagged as a drill: verifies the install without quarantining you. */
export async function createFireDrillToken(apiKey: string, tokenPrefix = 'sk_live_'): Promise<string> {
  const keys = await deriveKeyring(apiKey.trim())
  return mintToken(keys, 'custom_prefix', { trapId: 1, isFireDrill: true }, tokenPrefix)
}

/** Value for `x-counterrealm-bypass`: valid for one path, for five minutes. */
export async function createBypassHeader(apiKey: string, pathname: string): Promise<string> {
  return signTimestamp(await deriveKeyring(apiKey.trim()), 'bypass', `:${pathname}`)
}
