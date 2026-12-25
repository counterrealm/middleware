import { constantTimeEqual, fromHex, hmac, toHex, type Keyring } from './crypto.js'

export type ProbeKind =
  | 'dotfile_env'
  | 'git_config'
  | 'ai_tool_config'
  | 'defi_config'
  | 'backup_dump'
  | 'polymorphic_hop'
  | 'crawl_maze'
  | 'sourcemap_mirage'
  | 'mirage_endpoint'
  | 'openapi_gravity'

// Word pools. A tenant's paths are assembled from these by keyed picks, so no
// path literal is common to every deployment, and each shape below is one that
// ordinary applications and bundlers also produce.
const NOUNS = [
  'portal-export', 'billing-archive', 'staging-artifacts', 'internal-jobs', 'schema-snapshots', 'sync-ledger',
  'release-bundles', 'audit-exports', 'legacy-reports', 'partner-feeds', 'invoice-batches', 'data-handoff',
  'migration-notes', 'ops-runbooks', 'warehouse-dumps', 'usage-rollups', 'support-archive', 'build-output',
  'vendor-imports', 'compliance-files', 'payout-history', 'metrics-backfill', 'tenant-backups', 'config-history',
]
const ARCHIVE_PREFIXES = ['rev-', 'build-', 'snap-', 'v-', 'batch-', 'r-', 'set-', 'part-']
const MAZE_LEAVES = [
  '/index.html', '/index.htm', '/listing.html', '/contents.html', '/manifest.html', '/files.html', '/browse.html',
  '/default.html',
]
const API_BASES = [
  '/api', '/api/v1', '/api/v2', '/api/v3', '/api/internal', '/api/admin', '/api/ops', '/api/private',
  '/internal/api', '/v1', '/v2', '/svc', '/backend/api', '/_internal', '/gateway', '/rest/v1',
]
const API_COLLECTIONS = [
  'jobs', 'exports', 'tasks', 'batches', 'reports', 'imports', 'runs', 'queues', 'syncs', 'pipelines', 'workers',
  'snapshots', 'transfers', 'audits', 'schedules', 'deployments',
]
const API_ID_PREFIXES = ['jb_', 'job_', 'run_', 'exp_', 'tsk_', 'bat_', 'req_', 'op_', 'wrk_', 'syn_', 'rpt_', 'imp_', 'id-', 'ref-']
const SOURCEMAP_DIRS = [
  '/static/js', '/assets', '/assets/js', '/build', '/dist', '/js', '/static', '/public/js', '/bundles',
  '/static/chunks', '/_app/immutable/chunks', '/packs/js', '/build/static/js', '/client', '/scripts', '/resources/js',
]
const SOURCEMAP_NAMES = [
  'main', 'app', 'index', 'vendor', 'runtime', 'bundle', 'chunk', 'admin', 'dashboard', 'billing', 'settings',
  'common', 'client', 'core', 'shared', 'portal',
]
const SOURCEMAP_SUFFIXES = ['.js.map', '.min.js.map', '.chunk.js.map', '.bundle.js.map']
const OPENAPI_DOCS = [
  'openapi', 'swagger', 'spec', 'schema', 'api-docs', 'apidoc', 'reference', 'contract', 'definition',
  'service-spec', 'docs', 'api-schema',
]
const MIRAGE_AREAS = [
  'billing', 'payments', 'ledger', 'finance', 'accounts', 'treasury', 'payouts', 'invoicing', 'revenue',
  'settlement', 'wallets', 'reconciliation',
]
const MIRAGE_RESOURCES = [
  'settlements', 'transfers', 'disbursements', 'refunds', 'adjustments', 'chargebacks', 'remittances',
  'statements', 'ledgers', 'batches', 'exports', 'holds',
]
const OPS_WORDS = [
  'ops', 'admin', 'internal', 'mgmt', 'control', 'console', 'tools', 'backoffice', 'support', 'staff',
  'maintenance', 'operator',
]
const SEPARATORS = ['-', '.', '_']
const HEX_LENGTHS = [8, 10, 12, 16]
// Every value keeps a decoy out of shared caches; which one a tenant sends is keyed.
const CACHE_DIRECTIVES = [
  'no-store', 'private, no-store', 'no-cache, no-store, must-revalidate', 'private, no-cache, no-store',
  'no-store, max-age=0', 'private, no-store, max-age=0', 'no-cache, no-store', 'no-store, must-revalidate',
]

const TAG_BYTES = 8
const META_BYTES = 4
const SLUG_CHARS = (META_BYTES + TAG_BYTES) * 2
const SLUG = /^[0-9a-f]{24}$/
const FLAG_BOUND = 1
const BUCKET_MS = 3_600_000

/** The public path carries 32 bits of masked metadata: depth, trap id, flags, cohort hash. */
export const MAX_HOP_DEPTH = 15
export const MAX_PATH_TRAP_ID = 0xfff

/** Signed URLs are valid for the hour they were minted in and the one after. */
export function timeBucket(nowMs = Date.now()): number {
  return Math.floor(nowMs / BUCKET_MS)
}

/** Everything about a tenant's trap URLs that would otherwise be greppable. */
export interface PathTemplates {
  apiStem: string
  archiveStems: [string, string]
  /** What follows the slug of a maze page, e.g. "/index.html". */
  mazeLeaf: string
  sourcemapPath: string
  openapiPath: string
  openapiPrefix: string
  miragePath: string
  /** Cache-Control sent with this tenant's decoys. */
  cacheControl: string
}

const encoder = new TextEncoder()

/**
 * HKDF-Expand (RFC 5869 section 2.3, one block) with K_path_mac as the
 * pseudorandom key: T(1) = HMAC(K_path_mac, info || 0x01). Each stem has its
 * own info label, so knowing one says nothing about another.
 */
async function expand(keys: Keyring, info: string): Promise<Uint8Array> {
  const label = encoder.encode(info)
  const input = new Uint8Array(label.length + 1)
  input.set(label)
  input[label.length] = 1
  return hmac(keys.pathMac, input)
}

/** Reads keyed picks off one expanded block, two bytes at a time. */
class Picker {
  private offset = 0
  constructor(private readonly block: Uint8Array) {}

  private next(): number {
    const value = (this.block[this.offset % 32]! << 8) | this.block[(this.offset + 1) % 32]!
    this.offset += 2
    return value
  }

  pick<T>(pool: readonly T[]): T {
    return pool[this.next() % pool.length]!
  }

  hex(): string {
    const length = this.pick(HEX_LENGTHS)
    const start = this.offset
    this.offset += length / 2
    return toHex(this.block.subarray(start, start + length / 2))
  }
}

export async function derivePathTemplates(keys: Keyring): Promise<PathTemplates> {
  const [api, maze, sourcemap, hookBase, openapi, mirage, ops, cache] = (
    await Promise.all(
      ['api-hop', 'maze', 'sourcemap', 'hook-base', 'openapi', 'mirage', 'ops', 'cache-control'].map((name) =>
        expand(keys, `counterrealm/stem/${name}/v2`),
      ),
    )
  ).map((block) => new Picker(block)) as [Picker, Picker, Picker, Picker, Picker, Picker, Picker, Picker]

  const first = maze.pick(NOUNS)
  const second = maze.pick(NOUNS.filter((noun) => noun !== first))
  const revision = maze.pick(ARCHIVE_PREFIXES)
  // A keyed tag in the directory keeps the stems clear of a real section that happens to share the noun.
  const mazeTag = maze.hex().slice(0, 4)
  const mazeLeaf = maze.pick(MAZE_LEAVES)

  const base = hookBase.pick(API_BASES)
  const area = mirage.pick(MIRAGE_AREAS)
  return {
    apiStem: `${api.pick(API_BASES)}/${api.pick(API_COLLECTIONS)}/${api.pick(API_ID_PREFIXES)}`,
    archiveStems: [`/${first}-${mazeTag}/${revision}`, `/${second}-${mazeTag}/${revision}`],
    mazeLeaf,
    sourcemapPath:
      `${sourcemap.pick(SOURCEMAP_DIRS)}/${sourcemap.pick(SOURCEMAP_NAMES)}` +
      `${sourcemap.pick(SEPARATORS.slice(0, 2))}${sourcemap.hex()}${sourcemap.pick(SOURCEMAP_SUFFIXES)}`,
    openapiPath: `${base}/${openapi.pick(OPENAPI_DOCS)}${openapi.pick(SEPARATORS)}${openapi.hex()}${openapi.pick(['.json', '.json', ''])}`,
    openapiPrefix: `${base}/${ops.pick(OPS_WORDS)}${ops.pick(SEPARATORS)}${ops.hex()}`,
    miragePath: `${base}/${area}/${mirage.pick(MIRAGE_RESOURCES)}${mirage.pick(SEPARATORS)}${mirage.hex()}`,
    cacheControl: cache.pick(CACHE_DIRECTIVES),
  }
}

export type HookProbeKind = 'sourcemap_mirage' | 'openapi_gravity' | 'mirage_endpoint'

/** O(1) RAM recognition of Turn-1 pre-emptive hook & mirage paths. */
export function matchHookPath(t: PathTemplates, pathname: string): HookProbeKind | null {
  const path = pathname.includes('%') || pathname.includes('//') ? normalizePath(pathname) : pathname
  if (path === t.sourcemapPath) return 'sourcemap_mirage'
  if (path === t.openapiPath) return 'openapi_gravity'
  if (path === t.miragePath || path.startsWith(`${t.miragePath}/`)) return 'mirage_endpoint'
  if (path === t.openapiPrefix || path.startsWith(`${t.openapiPrefix}/`)) return 'mirage_endpoint'
  return null
}

/**
 * Which part of the decoy API a `mirage_endpoint` request addressed. The stems
 * are keyed, so the control plane can no longer read this off the path.
 */
export type MirageScope = 'endpoint' | 'subresource' | 'ops'

export function mirageScope(t: PathTemplates, pathname: string): MirageScope | null {
  const path = pathname.includes('%') || pathname.includes('//') ? normalizePath(pathname) : pathname
  if (path === t.miragePath || path === `${t.miragePath}/`) return 'endpoint'
  if (path.startsWith(`${t.miragePath}/`)) return 'subresource'
  if (path === t.openapiPrefix || path.startsWith(`${t.openapiPrefix}/`)) return 'ops'
  return null
}

// ---------------------------------------------------------- signed hop URLs

/** What a signed hop URL commits to, besides its stem. */
interface HopClaims {
  hopDepth: number
  trapId: number
  /** 12-bit recon_ip_hash of the address the URL was minted for; null when that address was not verified. */
  boundHash: number | null
}

/**
 * The MAC covers the stem, the claims and the hour, so a URL stops working
 * after at most two hours and cannot be re-pointed at another cohort.
 */
async function hopTag(keys: Keyring, stem: string, claims: HopClaims, bucket: number): Promise<Uint8Array> {
  const flags = claims.boundHash === null ? 0 : FLAG_BOUND
  const message = `hop:${stem}:${claims.hopDepth}:${claims.trapId}:${flags}:${claims.boundHash ?? 0}:${bucket}`
  return (await hmac(keys.pathMac, message)).subarray(0, TAG_BYTES)
}

/** The claims are masked so that slugs do not visibly start with 0, 1, 2... */
async function metaMask(keys: Keyring, tag: Uint8Array): Promise<Uint8Array> {
  return (await hmac(keys.pathMac, `meta:${toHex(tag)}`)).subarray(0, META_BYTES)
}

async function signSlug(keys: Keyring, stem: string, claims: HopClaims, bucket: number): Promise<string> {
  const tag = await hopTag(keys, stem, claims, bucket)
  const mask = await metaMask(keys, tag)
  const flags = claims.boundHash === null ? 0 : FLAG_BOUND
  const hash = (claims.boundHash ?? 0) & 0xfff
  // depth(4) | trap id(12) | flags(4) | cohort hash(12)
  const meta = Uint8Array.of(
    (claims.hopDepth << 4) | (claims.trapId >> 8),
    claims.trapId & 0xff,
    (flags << 4) | (hash >> 8),
    hash & 0xff,
  )
  return toHex(meta.map((byte, i) => byte ^ mask[i]!)) + toHex(tag)
}

export async function mintApiHop(
  keys: Keyring,
  t: PathTemplates,
  hopDepth: number,
  trapId: number,
  boundHash: number | null,
  bucket = timeBucket(),
): Promise<string> {
  return t.apiStem + (await signSlug(keys, t.apiStem, { hopDepth, trapId, boundHash }, bucket))
}

export async function mintArchiveHop(
  keys: Keyring,
  t: PathTemplates,
  hopDepth: number,
  trapId: number,
  boundHash: number | null,
  bucket = timeBucket(),
): Promise<string> {
  const stem = t.archiveStems[hopDepth % 2]!
  return `${stem}${await signSlug(keys, stem, { hopDepth, trapId, boundHash }, bucket)}${t.mazeLeaf}`
}

/**
 * Lines appended to robots.txt: every active hop stem, so that compliant
 * crawlers stay out of all of them, then one concrete signed URL for clients
 * that mine Disallow lines. Deterministic per tenant and hour, so every
 * instance publishes the same file. The lure is bound to nobody and therefore
 * never counts toward velocity.
 */
export async function robotsTrapPaths(keys: Keyring, t: PathTemplates, bucket = timeBucket()): Promise<string[]> {
  const seed = await hmac(keys.pathMac, 'robots')
  const trapId = (((seed[0]! << 8) | seed[1]!) % MAX_PATH_TRAP_ID) + 1
  const stem = t.archiveStems[0]
  const lure = `${stem}${await signSlug(keys, stem, { hopDepth: 0, trapId, boundHash: null }, bucket)}/`
  return [t.archiveStems[0], t.archiveStems[1], t.apiStem, lure]
}

export interface HopMatch {
  kind: 'polymorphic_hop' | 'crawl_maze'
  hopDepth: number
  trapId: number
  /** Null for a URL minted without a verified address (the robots.txt lure, or an unverified requester). */
  boundHash: number | null
}

/** Null for anything that is not one of this tenant's unexpired signed hop URLs. */
export async function verifyHopPath(
  keys: Keyring,
  t: PathTemplates,
  pathname: string,
  bucket = timeBucket(),
): Promise<HopMatch | null> {
  for (const stem of [t.apiStem, ...t.archiveStems]) {
    if (!pathname.startsWith(stem)) continue
    const slug = pathname.slice(stem.length, stem.length + SLUG_CHARS)
    const rest = pathname.slice(stem.length + SLUG_CHARS)
    const isApi = stem === t.apiStem
    if (!SLUG.test(slug) || !(rest === '' || rest === '/' || (!isApi && rest === t.mazeLeaf))) continue
    const bytes = fromHex(slug)!
    const tag = bytes.subarray(META_BYTES)
    const mask = await metaMask(keys, tag)
    const meta = bytes.subarray(0, META_BYTES).map((byte, i) => byte ^ mask[i]!)
    const flags = meta[2]! >> 4
    const claims: HopClaims = {
      hopDepth: meta[0]! >> 4,
      trapId: ((meta[0]! & 0xf) << 8) | meta[1]!,
      boundHash: flags & FLAG_BOUND ? ((meta[2]! & 0xf) << 8) | meta[3]! : null,
    }
    // An unbound URL carries no hash, and only the one flag exists: anything else was not minted here.
    if ((flags & ~FLAG_BOUND) !== 0 || (claims.boundHash === null && ((meta[2]! & 0xf) | meta[3]!) !== 0)) continue
    for (const candidate of [bucket, bucket - 1]) {
      if (constantTimeEqual(await hopTag(keys, stem, claims, candidate), tag)) {
        return { kind: isApi ? 'polymorphic_hop' : 'crawl_maze', ...claims }
      }
    }
  }
  return null
}

// --------------------------------------------------- fire-drill signed path

const DRILL_TRAP_BASES = ['/api/v1', '/api/v2', '/v1', '/v2', '/svc', '/portal', '/catalog', '/gateway'] as const
const DRILL_TRAP_COLLECTIONS = ['jobs', 'exports', 'tasks', 'reports', 'syncs', 'batches', 'runs', 'audits'] as const
const DRILL_TRAP_PREFIXES = ['ref-', 'run-', 'job-', 'tsk-', 'exp-', 'syn-', 'rpt-', 'bat-'] as const

/**
 * Deterministic hourly-rotating 1st-hop trap path derived from K_drill, matching
 * `auth.DeriveDrillTrapPathForBucket` on the control plane. Honoured only when
 * a valid `x-counterrealm-drill` marker is also present on the request.
 */
export async function deriveDrillTrapPath(keys: Keyring, bucket = timeBucket()): Promise<string> {
  const sum = await hmac(keys.drillMac, `drill-trap:${bucket}`)
  const base = DRILL_TRAP_BASES[sum[0]! % DRILL_TRAP_BASES.length]!
  const coll = DRILL_TRAP_COLLECTIONS[sum[1]! % DRILL_TRAP_COLLECTIONS.length]!
  const pref = DRILL_TRAP_PREFIXES[sum[2]! % DRILL_TRAP_PREFIXES.length]!
  return `${base}/${coll}/${pref}${toHex(sum.subarray(3, 15))}`
}

export async function verifyDrillTrapPath(keys: Keyring, pathname: string, bucket = timeBucket()): Promise<boolean> {
  const path = pathname.includes('%') || pathname.includes('//') ? normalizePath(pathname) : pathname
  const actual = encoder.encode(path)
  for (const candidate of [bucket, bucket - 1]) {
    const expected = encoder.encode(await deriveDrillTrapPath(keys, candidate))
    if (constantTimeEqual(actual, expected)) return true
  }
  return false
}

// ------------------------------------------------------------ probe grammar

// Only paths that no application serves on purpose. Dump extensions match at
// the site root only, so a real download such as /docs/example.sql still works.
// The loose files of a checkout that the decoy renderer answers consistently
// with one another: its settings, HEAD, the packed refs, the index, and the ref
// and reflog of a branch. Which branch the checkout has is the renderer's to
// say, so any single-segment name is asked about. Objects, hooks and
// everything else under .git are never matched: those requests are the app's.
const GIT_CHECKOUT_FILE = new RegExp(
  '/\\.git/(?:' +
    [
      'config', 'head', 'description', 'index', 'packed-refs', 'info/exclude',
      'refs/heads/\\w[\\w.-]*', 'refs/remotes/origin/head',
      'logs/head', 'logs/refs/heads/\\w[\\w.-]*', 'logs/refs/remotes/origin/head',
    ].join('|') +
    ')$',
  'i',
)

const PROBES: [ProbeKind, RegExp][] = [
  ['dotfile_env', /\/\.env(?:\.[\w.-]+)?$/i],
  ['git_config', GIT_CHECKOUT_FILE],
  ['ai_tool_config', /^\/(?:mcp\.json|\.cursor\/.+|\.claude\/.+|\.windsurf\/.+)$/i],
  ['defi_config', /^\/(?:foundry\.toml|hardhat\.config\.[\w.]+)$/i],
  ['dotfile_env', /^\/(?:\.aws\/credentials|terraform\.tfstate|\.npmrc|docker-compose\.yml|wp-config\.php|debug\/vars|actuator\/env)$/i],
  ['backup_dump', /^\/[^/]+\.(?:sql|sql\.gz|bak)$/i],
]

function removeDotSegments(path: string): string {
  const out: string[] = []
  for (const segment of path.split('/')) {
    if (segment === '.') continue
    if (segment === '..') {
      if (out.length > 1) out.pop()
      continue
    }
    out.push(segment)
  }
  const joined = out.join('/')
  return joined.startsWith('/') ? joined : `/${joined}`
}

/**
 * Undoes the encodings scanners use to slip past path filters: percent
 * escapes, backslashes, repeated slashes and dot segments. This is the path a
 * router that resolves them would see.
 */
export function normalizePath(pathname: string): string {
  let path = pathname
  if (path.includes('%')) {
    try {
      path = decodeURIComponent(path)
    } catch {
      // Malformed escapes: match the raw form.
    }
  }
  if (path.includes('\\')) path = path.replace(/\\/g, '/')
  if (path.includes('//')) path = path.replace(/\/{2,}/g, '/')
  if (path.includes('/.')) path = removeDotSegments(path)
  return path
}

/**
 * The built-in probe grammar is the only source of unsigned trap paths: it is
 * compiled into the package, and nothing the control plane sends can extend it.
 */
export function matchesSensitiveProbeGrammar(pathname: string): ProbeKind | null {
  const path = normalizePath(pathname)
  if (path.length > 512) return null
  for (const [kind, pattern] of PROBES) if (pattern.test(path)) return kind
  return null
}
