import { fromBase64 } from './crypto.js'
import type { MirageScope, ProbeKind } from './paths.js'

export interface QuarantinedEntry {
  ip_or_hash: string
  expires_at_ms: number
}

export interface DecoyRequest {
  schema_version: 1
  probe_kind: ProbeKind
  method: string
  path: string
  hop_depth: number
  trap_id: number
  stack_hint: string
  minted_tokens: { primary_api_key: string; stripe_key: string; jwt_token: string }
  next_hop_urls: string[]
  /** '' when the client address is not verified. */
  client_ip_ref: string
  recon_ip_hash?: number
  /** Present (true) when this hit must not be attributed to the caller's address. */
  no_attribution?: true
  /** For `mirage_endpoint` only: the keyed path no longer says which part of the decoy API was addressed. */
  mirage_scope?: MirageScope
  query_raw?: string
  probe_headers?: Record<string, string>
  decoy_body_preview?: string
}

export interface DecoyResponse {
  status: number
  headers: Record<string, string>
  /** The document: text, or its exact bytes when the reply carried `body_b64`. */
  body: string | Uint8Array
  quarantined_ips: QuarantinedEntry[]
}

export type EventType =
  | 'probe_observed'
  | 'decoy_served'
  | 'decoy_key_replay'
  | 'cohort_quarantined'
  | 'verify_drill'
  | 'containment_rollup'

export interface TelemetryEvent {
  event_type: EventType
  ts_ms: number
  method: string
  target_path: string
  /** '' when the client address is not verified. */
  ip_or_hash: string
  ip_is_hashed: boolean
  trap_id: number
  hop_depth: number
  recon_ip_hash: number
  user_agent: string
  /** Present (true) when this event must not be attributed to the caller's address. */
  no_attribution?: true
  /** Present on events for a trap path: the keyed path no longer says which kind of trap it is. */
  probe_kind?: ProbeKind
}

export interface SyncMetrics {
  clean_delta: number
  check_us_delta: number
  suppressed_401_delta: number
  sdk_version: string
}

export interface SyncResponse {
  cursor?: unknown
  quarantined_ips?: unknown
  released_ips?: unknown
  revoked_token_sha256?: unknown
  hive_epoch_key?: unknown
  hive_hashes?: unknown
}

/** Why a control-plane call produced nothing. */
export type FailureKind = 'auth' | 'timeout' | 'unreachable' | 'status'

const BACKGROUND_TIMEOUT_MS = 1500
/** Bounds the sockets a probe flood can hold open while the engine is slow. */
const MAX_INFLIGHT_DECOYS = 64

const ALLOWED_DECOY_STATUSES = new Set([200, 201, 202, 400, 401, 403, 404])

/**
 * Headers a decoy reply may not carry. The control plane writes the body of a
 * decoy; it must not be able to change how the browser, a cache, a front proxy
 * or the framework treats the customer's origin.
 */
const BLOCKED_HEADERS = new RegExp(
  `^(?:${[
    // Hop-by-hop and framing.
    'connection', 'keep-alive', 'proxy-.*', 'te', 'trailers?', 'transfer-encoding', 'upgrade', 'content-length',
    'content-encoding', 'content-range',
    // State, navigation and credential prompts.
    'set-cookie2?', 'set-login', 'location', 'content-location', 'refresh', 'link', 'www-authenticate',
    'clear-site-data',
    // Browser policy for the origin, much of it remembered beyond this response.
    'content-security-policy.*', 'x-content-security-policy', 'x-webkit-csp', 'strict-transport-security',
    'public-key-pins.*', 'expect-ct', 'access-control-.*', 'cross-origin-.*', 'timing-allow-origin',
    'origin-agent-cluster', 'permissions-policy', 'feature-policy', 'document-policy.*', 'service-worker.*',
    'alt-svc', 'nel', 'report-to', 'reporting-endpoints', 'accept-ch', 'critical-ch', 'speculation-rules',
    'supports-loading-mode', 'origin-trial', 'sec-.*', 'sourcemap', 'x-sourcemap',
    // Caching: decoys are per client, and the middleware sets its own directive.
    'cache-control', 'expires', 'age', 'pragma', 'vary', '(?:[\\w-]+-)?cdn-cache-control', 'surrogate-.*',
    // Framework and front-proxy control channels.
    'x-middleware-.*', 'x-nextjs-.*', 'x-next-.*', 'x-vercel-.*', 'x-accel-.*', 'x-sendfile', 'x-lighttpd-.*',
    'x-forwarded-.*', 'forwarded', 'server', 'x-powered-by',
  ].join('|')})$`,
  'i',
)

export class ControlPlaneClient {
  private inflightDecoys = 0

  /**
   * @param onFailure told why a call failed, so the engine can warn the operator.
   *                  Never given the credential or the URL.
   */
  constructor(
    private readonly baseUrl: string,
    private readonly authToken: string,
    private readonly timeoutMs: number,
    private readonly onFailure: (kind: FailureKind, status?: number) => void = () => {},
  ) {}

  private request(path: string, timeoutMs: number, body?: unknown): Promise<Response> {
    const headers: Record<string, string> = { authorization: `Bearer ${this.authToken}` }
    if (body !== undefined) headers['content-type'] = 'application/json'
    return fetch(this.baseUrl + path, {
      method: body === undefined ? 'GET' : 'POST',
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
  }

  private rejected(response: Response): void {
    void response.body?.cancel().catch(() => {})
    this.onFailure(response.status === 401 || response.status === 403 ? 'auth' : 'status', response.status)
  }

  private threw(error: unknown): void {
    const name = (error as { name?: unknown } | null)?.name
    this.onFailure(name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'unreachable')
  }

  /** Null means fail open: timeout, network error, bad status or malformed reply. */
  async decoy(payload: DecoyRequest): Promise<DecoyResponse | null> {
    if (this.inflightDecoys >= MAX_INFLIGHT_DECOYS) return null
    this.inflightDecoys++
    try {
      // The signal also covers reading the body, so a trickled reply is cut off too.
      const response = await this.request('/v1/decoy', this.timeoutMs, payload)
      if (response.status !== 200) {
        this.rejected(response)
        return null
      }
      return parseDecoy(await response.json())
    } catch (error) {
      this.threw(error)
      return null
    } finally {
      this.inflightDecoys--
    }
  }

  /** Null means the batch was not accepted and may be retried. Never throws. */
  async events(events: TelemetryEvent[], local401BlocksDelta = 0): Promise<QuarantinedEntry[] | null> {
    try {
      const payload: Record<string, unknown> = { schema_version: 1, events }
      if (local401BlocksDelta > 0) payload.local_401_blocks_delta = local401BlocksDelta
      const response = await this.request('/v1/events', BACKGROUND_TIMEOUT_MS, payload)
      if (response.status < 200 || response.status > 299) {
        this.rejected(response)
        return null
      }
      const data: unknown = await response.json().catch(() => null)
      if (data && typeof data === 'object') {
        return parseQuarantinedIps((data as { quarantined_ips?: unknown }).quarantined_ips)
      }
      return []
    } catch (error) {
      // Telemetry must never affect the host application.
      this.threw(error)
      return null
    }
  }

  async sync(
    cursor: string,
    hive = false,
    timeoutMs = BACKGROUND_TIMEOUT_MS,
    metrics?: SyncMetrics,
  ): Promise<SyncResponse | null> {
    try {
      const qs = `cursor=${encodeURIComponent(cursor)}${hive ? '&hive=1' : ''}`
      const response = await this.request(`/v1/sync?${qs}`, timeoutMs, metrics)
      if (response.status !== 200) {
        this.rejected(response)
        return null
      }
      const data: unknown = await response.json()
      return data && typeof data === 'object' ? (data as SyncResponse) : null
    } catch (error) {
      this.threw(error)
      return null
    }
  }
}

function parseQuarantinedIps(raw: unknown): QuarantinedEntry[] {
  if (!Array.isArray(raw)) return []
  const out: QuarantinedEntry[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const { ip_or_hash, expires_at_ms } = item as Record<string, unknown>
    if (typeof ip_or_hash === 'string' && typeof expires_at_ms === 'number' && Number.isFinite(expires_at_ms)) {
      out.push({ ip_or_hash, expires_at_ms })
    }
  }
  return out
}

function parseDecoy(data: unknown): DecoyResponse | null {
  const { status, headers, body: text, body_b64, quarantined_ips } = (data ?? {}) as Partial<
    Record<keyof DecoyResponse | 'body_b64', unknown>
  >
  if (typeof text !== 'string') return null
  // A document that is not text (a gzip stream, a git index) cannot travel in a
  // JSON string, so it arrives as base64 next to its text rendering and is
  // served byte for byte. A value that does not decode makes the reply malformed.
  let body: DecoyResponse['body'] = text
  if (body_b64 !== undefined && body_b64 !== null && body_b64 !== '') {
    const bytes = typeof body_b64 === 'string' ? fromBase64(body_b64) : null
    if (!bytes) return null
    body = bytes
  }
  if (typeof status !== 'number' || !Number.isInteger(status) || !ALLOWED_DECOY_STATUSES.has(status)) return null
  const safe: Record<string, string> = {}
  for (const [name, value] of Object.entries((headers ?? {}) as Record<string, unknown>)) {
    if (typeof value !== 'string' || !/^[\w-]+$/.test(name) || !/^[\x20-\x7e]*$/.test(value)) continue
    if (!BLOCKED_HEADERS.test(name)) safe[name.toLowerCase()] = value
  }
  return { status, headers: safe, body, quarantined_ips: parseQuarantinedIps(quarantined_ips) }
}
