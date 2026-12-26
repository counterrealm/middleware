import type { TelemetryEvent } from './client.js'

/** Map with a hard size bound that evicts the least recently used entry. */
export class LruMap<V> {
  private readonly map = new Map<string, V>()
  constructor(private readonly capacity: number) {}

  get size(): number {
    return this.map.size
  }

  /** Reading an entry makes it the most recently used. */
  get(key: string): V | undefined {
    const value = this.map.get(key)
    if (value !== undefined) {
      this.map.delete(key)
      this.map.set(key, value)
    }
    return value
  }

  has(key: string): boolean {
    return this.get(key) !== undefined
  }

  set(key: string, value: V): void {
    this.map.delete(key)
    this.map.set(key, value)
    if (this.map.size > this.capacity) this.map.delete(this.map.keys().next().value!)
  }

  delete(key: string): void {
    this.map.delete(key)
  }

  clear(): void {
    this.map.clear()
  }
}

export const MAX_QUARANTINED = 50_000
const PURGE_INTERVAL_MS = 1000

/**
 * Quarantined keys and when each expires. When the table is full, expired
 * entries go first; only then the entry that has gone longest without matching
 * a request. An address that is still sending requests therefore stays in,
 * however many other addresses are added after it.
 */
export class QuarantineTable {
  private readonly map = new Map<string, number>()
  private lastPurgeMs = 0
  /** Unexpired entries dropped to make room. Reported to the operator, not upstream. */
  evictions = 0

  constructor(private readonly capacity = MAX_QUARANTINED) {}

  get size(): number {
    return this.map.size
  }

  /** True when the key was not already quarantined. An existing entry is never shortened. */
  set(key: string, expiresAt: number): boolean {
    const now = Date.now()
    const current = this.map.get(key)
    const isNew = current === undefined || current <= now
    this.map.delete(key)
    if (this.map.size >= this.capacity) this.makeRoom(now)
    this.map.set(key, isNew ? expiresAt : Math.max(current!, expiresAt))
    return isNew
  }

  /** A hit refreshes the entry's position; an expired entry is removed. */
  has(key: string): boolean {
    const expiresAt = this.map.get(key)
    if (expiresAt === undefined) return false
    this.map.delete(key)
    if (expiresAt <= Date.now()) return false
    this.map.set(key, expiresAt)
    return true
  }

  delete(key: string): boolean {
    return this.map.delete(key)
  }

  private makeRoom(now: number): void {
    // A full sweep is linear, so under a flood it runs at most once a second.
    if (now - this.lastPurgeMs >= PURGE_INTERVAL_MS) {
      this.lastPurgeMs = now
      for (const [key, expiresAt] of this.map) if (expiresAt <= now) this.map.delete(key)
    }
    while (this.map.size >= this.capacity) {
      this.map.delete(this.map.keys().next().value!)
      this.evictions++
    }
  }
}

export interface Hop {
  kind: 'polymorphic_hop' | 'crawl_maze'
  at: number
}

export const MAX_TRACKED_IPS = 10_000
const MAX_REVOKED_DIGESTS = 50_000
const MAX_FORWARDING_PEERS = 1024
const VELOCITY_WINDOW_MS = 10 * 60_000
const MAX_HOPS_PER_IP = 32
/** How often one address is reported as let through under `quarantineBehavior: "observe_only"`. */
const OBSERVED_CONTAINMENT_INTERVAL_MS = 10 * 60_000
export const MAX_QUEUED_EVENTS = 512

export class State {
  /** Keyed by address key (see `ipKey`), or by local HMAC for entries synced in strict mode. */
  readonly quarantined = new QuarantineTable()
  /** Avoids hashing on every request until the server actually sends hashed entries. */
  hasHashedEntries = false
  readonly ipHashes = new LruMap<string>(MAX_TRACKED_IPS)
  readonly probeVelocity = new LruMap<Map<string, Hop>>(MAX_TRACKED_IPS)
  /** SHA-256 digests of credentials the control plane revoked; a match keeps its entry fresh. */
  readonly revokedTokenDigests = new LruMap<true>(MAX_REVOKED_DIGESTS)
  /** Socket peers seen relaying forwarding headers (socket mode): undeclared proxies, never quarantined. */
  readonly forwardingPeers = new LruMap<true>(MAX_FORWARDING_PEERS)
  /** The app's robots.txt per allowed host, for installs that have to fetch it by URL. */
  readonly robots = new LruMap<{ body: string; at: number }>(64)
  readonly mirroredHeaders: Record<string, string> = {}
  syncCursor = ''
  /** 0 until the first sync has been started. */
  lastSyncMs = 0
  syncInFlight = false
  firstSync: Promise<void> | null = null
  local401BlocksDelta = 0
  /** Aggregate clean-traffic deltas piggybacked onto POST /v1/sync (zero PII/paths/IPs). */
  pendingCleanRequests = 0
  pendingCheckUs = 0
  /** Local 401 blocks dropped before /v1/events (0 while every block reports via local_401_blocks_delta). */
  pendingSuppressed401 = 0
  hiveEpochKeyRaw = ''
  hiveEpochKey: CryptoKey | null = null
  hiveHashes = new Set<string>()
  readonly hiveIpCache = new LruMap<string>(MAX_TRACKED_IPS)
  /** When each contained address that was let through may next be reported. */
  private readonly observedContainment = new LruMap<number>(MAX_TRACKED_IPS)

  /** Telemetry waiting for a flush. Bounded: the oldest events are dropped first. */
  readonly pendingEvents: TelemetryEvent[] = []
  flushersInFlight = 0
  flushRetryAtMs = 0
  /** Events dropped because the queue was full. Counted locally; there is no wire field for it. */
  droppedEvents = 0

  enqueue(event: TelemetryEvent): void {
    this.pendingEvents.push(event)
    if (this.pendingEvents.length > MAX_QUEUED_EVENTS) {
      this.droppedEvents += this.pendingEvents.length - MAX_QUEUED_EVENTS
      this.pendingEvents.splice(0, this.pendingEvents.length - MAX_QUEUED_EVENTS)
    }
  }

  /** Puts a batch that could not be sent back at the head of the queue, within the bound. */
  requeue(events: TelemetryEvent[]): void {
    const room = MAX_QUEUED_EVENTS - this.pendingEvents.length
    this.droppedEvents += Math.max(0, events.length - room)
    if (room > 0) this.pendingEvents.unshift(...events.slice(-room))
  }

  /** Records a signed hop and returns this client's distinct hops inside the window. */
  recordHop(key: string, pathname: string, kind: Hop['kind']): Hop[] {
    const now = Date.now()
    const hops = this.probeVelocity.get(key) ?? new Map<string, Hop>()
    for (const [path, hop] of hops) if (now - hop.at > VELOCITY_WINDOW_MS) hops.delete(path)
    hops.delete(pathname)
    hops.set(pathname, { kind, at: now })
    if (hops.size > MAX_HOPS_PER_IP) hops.delete(hops.keys().next().value!)
    this.probeVelocity.set(key, hops)
    return [...hops.values()]
  }

  /** True at most once per address per interval, so a busy shared address cannot fill the queue. */
  shouldReportObservedContainment(key: string): boolean {
    const now = Date.now()
    if ((this.observedContainment.get(key) ?? 0) > now) return false
    this.observedContainment.set(key, now + OBSERVED_CONTAINMENT_INTERVAL_MS)
    return true
  }

  /** Remembers the host's own identifying headers so synthetic replies match it. */
  observeHeaders(read: (name: string) => unknown): void {
    for (const name of ['server', 'x-powered-by']) {
      const value = read(name)
      if (typeof value === 'string' && value.length > 0 && value.length <= 128) this.mirroredHeaders[name] = value
    }
  }
}
