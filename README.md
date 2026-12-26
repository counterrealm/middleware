# @counterrealm/middleware

![One loop in four steps. Customer requests flow through the middleware to your app the whole time. A recon agent asks for /.env and receives a fake file that carries a marked key. It presents that key to a real API route from a second address and gets a 401 from memory, without your app being called. Both addresses are then refused on API routes for two hours.](docs/how-it-works.gif)

Inline request middleware for sites that get mapped by autonomous AI recon agents and rotating-proxy scanners. Passive `Link` (`rel="describedby"`), `X-SourceMap`, and `/robots.txt` pointers route autonomous recon planners into tenant-signed `200 OK` decoys — a source map, an OpenAPI spec, and the live mirage endpoints they describe — each of which keeps answering and leads to the next. Static root dotfiles such as `/.env` and `/.git/config` stay untouched by default (`dotfiles: false`), so post-deploy CI/CD assertions, Nuclei templates, and SOC2 DAST scanners see zero synthetic dotfile leaks out of the box.

Every decoy carries canary credentials, watermarked with keys derived from your API key (HKDF-SHA256). When one of them is presented to a real route, the middleware recognises it in memory and answers `401` in under a millisecond, before your app is called. The watermark also says which decoy the credential came from, so CounterRealm can link the addresses a rotating proxy used and contain them for two hours.

- No runtime dependencies. Runs on Node.js 20+, Next.js, Bun, Hono and Cloudflare Workers.
- Ordinary requests are decided in memory. Their bodies, cookies, headers, paths and client addresses are never sent anywhere; only aggregate integer counts (`clean_delta` and local check duration in microseconds) piggyback onto periodic `POST /v1/sync` heartbeats for console analytics.
- A decoy is only ever served on a trap path: a URL signed with your key (advertised via `Link`, `X-SourceMap`, and `/robots.txt`), or a built-in static dotfile probe path if you opt in with `dotfiles: true`. No ordinary route of your app is ever answered with generated content.
- Static dotfiles (`/.env`, `/.git/config`, `/wp-config.php`, `/dump.sql`, `/terraform.tfstate`) pass straight through to your app (`404`) or upstream WAF (`403`) by default, keeping CI/CD gates and compliance scanners clean without extra exclusions.
- Hook headers (`X-SourceMap`, `Link`) are automatically omitted for standard infrastructure healthcheck `User-Agent`s (`kube-probe/`, `ELB-HealthChecker/`, `Fly-Healthcheck`, `GoogleHC/`, `Vercel`, `Checkly`, `DatadogSynthetics`, `UptimeRobot`), while `<1ms` local `401` canary rejection stays active for every request.
- An address is refused only on API routes by default, because one public address can be a whole office or a mobile carrier.
- If CounterRealm is slow or down, probes reach your app as usual after 400 ms at most.

> **Privacy notice.** Ordinary requests stay on your server: their bodies, cookies, query strings, paths and client addresses are never read or sent; only aggregate integer counts (clean request count and total local check microseconds) piggyback onto `POST /v1/sync` for console charts. Per-request data goes to CounterRealm only when a client requests a trap path or presents a canary credential, and can include that client's IP address and `User-Agent`. The full list, and the settings that reduce it, are in the [privacy notice](#privacy-notice) below.

## Install

```bash
npm install @counterrealm/middleware
```

Set [`COUNTERREALM_API_KEY`](https://counterrealm.com). Grab a free API key at [counterrealm.com](https://counterrealm.com) — no credit card required. Without a key the middleware logs one warning and lets everything through.

Then tell the middleware where the client address comes from in your deployment. This is required for containment by address; see [Client addresses](#client-addresses).

### Express, Connect and Fastify

Mount it before body parsers.

```ts
import { createNodeMiddleware } from '@counterrealm/middleware'

// A server reached directly from the internet:
app.use(createNodeMiddleware({ trustedProxies: 0 }))

// Behind your own load balancer or reverse proxy, list its addresses instead:
// app.use(createNodeMiddleware({ trustedProxies: ['10.0.0.0/8'] }))

// Fastify
const counterrealm = createNodeMiddleware({ trustedProxies: 0 })
fastify.addHook('onRequest', (req, reply, done) => counterrealm(req.raw, reply.raw, done))
```

### Next.js

The shortest install needs no code of your own:

```ts
// proxy.ts (Next.js 16)
export { proxy } from '@counterrealm/middleware'
```

```ts
// middleware.ts (Next.js 13 to 15)
export { middleware } from '@counterrealm/middleware'
```

These two exports take no options. They serve decoys, report telemetry and refuse canary credentials. They do not contain addresses, extend `robots.txt` or add hook headers, because each of those needs a setting. To turn them on, wrap a handler:

```ts
// proxy.ts or middleware.ts
import { NextResponse } from 'next/server'
import { withCounterRealm } from '@counterrealm/middleware'

export default withCounterRealm(() => NextResponse.next(), {
  ipSource: 'vercel', // see "Client addresses"
  allowedHosts: ['acme.com', 'www.acme.com'], // see "robots.txt"
})
```

The handler can be your existing one:

```ts
import { clerkMiddleware } from '@clerk/nextjs/server'
import { withCounterRealm } from '@counterrealm/middleware'

export default withCounterRealm(clerkMiddleware(), { ipSource: 'vercel' })
```

If you export a `config.matcher`, make sure it still covers `/robots.txt`, `/api`, and (if you opt in to `dotfiles: true`) dotfiles such as `/.env`. Paths the matcher skips are not protected.

### Hono and Bun

```ts
import { createFetchMiddleware } from '@counterrealm/middleware'

const counterrealm = createFetchMiddleware({ ipSource: 'fly' }) // whichever matches your host
app.use('*', async (c, next) => {
  const res = await counterrealm(c.req.raw, {
    next: async () => {
      await next()
      return c.res
    },
  })
  // Hono ignores a returned response once next() has run, so assign it.
  if (res !== c.res) c.res = res
})
```

Create the middleware once, not per request: containment state lives in the instance.

### Cloudflare Workers (in front of Python, Go, Rails or any origin)

A Worker has no `process.env`, so pass the key from `env`:

```ts
import { createFetchMiddleware } from '@counterrealm/middleware'

let counterrealm: ReturnType<typeof createFetchMiddleware> | undefined

export default {
  fetch(req: Request, env: { COUNTERREALM_API_KEY: string }, ctx: ExecutionContext) {
    counterrealm ??= createFetchMiddleware({
      apiKey: env.COUNTERREALM_API_KEY,
      ipSource: 'cloudflare',
    })
    return counterrealm(req, {
      waitUntil: (p) => ctx.waitUntil(p),
      next: () => fetch(req),
    })
  },
}
```

## Client addresses

Containment by address is only as good as the address. A client can put anything it likes in `X-Forwarded-For`, `CF-Connecting-IP` or `Fly-Client-IP`, so the middleware reads exactly one source, the one you name, and never falls back to another.

| Your deployment | Setting |
| --- | --- |
| Node server reached directly from the internet | `trustedProxies: 0` |
| Node server behind your own proxies, known addresses | `trustedProxies: ['10.0.0.0/8', '2001:db8:42::/48']` |
| Node server behind a fixed number of proxies | `trustedProxies: 1` (the number of proxies) |
| Cloudflare, as a Worker or in front of your origin | `ipSource: 'cloudflare'` |
| Fly.io | `ipSource: 'fly'` |
| Vercel | `ipSource: 'vercel'` |

What each one reads:

- `ipSource: 'socket'`: the address of the TCP connection. Nothing else.
- `ipSource: 'cloudflare'`: `CF-Connecting-IP`. On Node, only when the connection comes from a Cloudflare range or a private address.
- `ipSource: 'fly'`: `Fly-Client-IP`. On Node, only when the connection comes from a private address.
- `ipSource: 'vercel'`: the last entry of `X-Vercel-Forwarded-For`. On Node, only when the connection comes from a private address.
- `trustedProxies: [...]` (CIDRs): start at the connection's address. While the address is one of your proxies, step one entry to the left in `X-Forwarded-For`. The first address that is not one of your proxies is the client.
- `trustedProxies: n`: the n-th entry from the right of `X-Forwarded-For`. Use this only when every request passes through exactly n proxies that each append to the header. `0` means there is no proxy: the connection's address is the client, and forwarding headers are ignored.

Set a header-based source only if clients cannot reach your app around that platform. If they can, they can choose the header.

When both are set, `ipSource` is used and the `trustedProxies` list only marks addresses that are never contained.

### When nothing is set

- **Node:** the connection's address is used. A connection that carries a forwarding header (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`, `Fly-Client-IP`, `True-Client-IP`, `X-Vercel-Forwarded-For`, `Via`) is treated as a proxy you have not declared, and is never contained, so that a proxy shared by all your visitors cannot be locked out. A client can send such a header too, which is why a server reached directly should set `trustedProxies: 0`.
- **Next.js middleware, Workers and other fetch runtimes:** there is no connection address to read, so no address is believed. Decoys, telemetry and the `401` for canary credentials still work. Containment by address, link-following detection and `hiveImmunity` are off until you set `ipSource` or `trustedProxies`. The middleware logs this once.

### When a request has no usable address

A missing or malformed header, fewer `X-Forwarded-For` entries than declared proxies, or a direct connection that did not come through the declared platform all mean the same thing: that request is served without address-based containment, and the address is reported as empty. Nothing is guessed. An invalid `ipSource` or `trustedProxies` value is reported once and has the same effect for every request.

### Addresses that are never contained

- Private, loopback and link-local ranges, and `100.64.0.0/10` (RFC 6598).
- Cloudflare, Fastly and CloudFront edge ranges. The list is built into the package and dated in `src/cdn-ranges.ts`; `scripts/gen-cdn-ranges.mjs` regenerates it from a JSON file of the providers' published ranges.
- Your `trustedProxies` CIDRs.
- On Node with nothing set, any connection seen relaying forwarding headers.

These rules apply to entries the control plane sends as well as to local decisions.

`100.64.0.0/10` is the space carriers use inside their own networks. It is not the address a mobile or VPN user arrives from: those users leave through ordinary public IPv4 addresses, shared by many people, and nothing in a request tells such an address apart from one person's. A contained address can therefore be a whole office or a carrier's exit. Two settings limit what that costs: `containmentScope` (the `401` applies to API routes only, by default) and `quarantineBehavior: 'observe_only'` (record, refuse nobody by address).

### IPv6

An IPv6 client is contained as its `/64` network, because one subscriber usually controls all of it. IPv4-mapped addresses (`::ffff:203.0.113.7`) are treated as IPv4.

## What a client sees

| Request | Trap path | Any other path |
| --- | --- | --- |
| Ordinary client | Decoy | Your app |
| Presents a canary credential | Decoy | `401`, without calling your app |
| From a contained address | Decoy | `401` on API routes, without calling your app. Pages are served as usual unless `containmentScope` is `'all'` |

By default (`dotfiles: false`), static root probe filenames such as `/.env`, `/.git/config`, `/wp-config.php`, `/dump.sql`, and `/terraform.tfstate` are not treated as trap paths and pass straight through to your app (typically `404`) or upstream WAF (`403`). Autonomous recon planners are hooked via tenant-signed `Link` (`rel="describedby"`), `X-SourceMap`, and `/robots.txt` paths instead, so CI/CD gates, Nuclei templates, and SOC2 compliance scanners never flag synthetic dotfile exposures.

When you opt in with `dotfiles: true`, built-in static probe filenames also serve decoys. Of a `.git` directory, the files a checkout always has (`config`, `HEAD`, refs, logs, `index`) are answered; objects and hooks go to your app. A probe path for which CounterRealm has no decoy goes to your app too.

If CounterRealm cannot be reached within `timeoutMs`, no decoy is served: a static probe path (when `dotfiles: true`) goes to your app, as it would without the middleware. Signed links, and trap paths requested by a contained address or with a canary credential, get a plain `404`.

The `401` is always the same response, produced from memory:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="invalid_token"
Content-Type: application/json

{"error":"unauthorized"}
```

Canary credentials are looked for in `Authorization` (`Bearer` and `Basic`), `X-API-Key` and `Api-Key`. Cookies are never read. A query string is examined only on a trap path.

An address is contained for two hours when:

- it presents a canary credential, or
- it follows 3 signed API links or 5 signed archive links, minted for it, within 10 minutes.

One request to a trap path is recorded and answered with a decoy, but does not contain anyone. Containment affects everyone who shares the address, which is why it covers API routes only unless you widen it (see `containmentScope` under [Options](#options)).

Some requests are answered as above but never held against the address they came from, because the person at that address may not have chosen to make them:

- a browser request made by another site (`Sec-Fetch-Site: cross-site`, or an `Origin` that is not your host), or to load an image, script, frame or other subresource;
- a signed link that was minted for a different address;
- a canary credential that arrived in a URL;
- a fire drill.

Signed links stop working after two hours at most; after that they are ordinary paths that your app answers.

Containment starts in the instance that saw the event. Other instances learn about it from CounterRealm: on their first request, then at most every 45 seconds while they have traffic.

## Hook headers

With `preemptiveHooks` (on by default in `active` mode) the middleware adds two headers that point at trap paths derived from your key:

```http
X-SourceMap: <a source map path unique to your key>
Link: <an API description path unique to your key>; rel="describedby"
```

They are added to:

- your app's own `200` HTML and JSON responses to `GET` and `HEAD`, where the adapter can see the response: `createNodeMiddleware`, and `createFetchMiddleware` with `next`. An existing `Link` header is kept and extended. Other statuses, redirects, webhooks, other content types, and standard infrastructure healthcheck `User-Agent`s (`kube-probe/`, `ELB-HealthChecker/`, `Fly-Healthcheck`, `GoogleHC/`, `Vercel`, `Checkly`, `DatadogSynthetics`, `UptimeRobot`) are left alone. Bodies are never read or buffered.
- `200` HTML and JSON decoys.

Next.js middleware cannot see the route's response, so there it adds nothing by default. List the routes that should carry the pointer in `nextHookPaths`:

```ts
withCounterRealm(handler, { nextHookPaths: ['/', '/pricing'] })
```

For `GET` and `HEAD` requests to exactly those paths, `X-SourceMap` is added (never `Link`). Next.js applies this header over one of the same name set by the route, and applies it whatever the route's status turns out to be, so list only pages that answer `200` and do not set `X-SourceMap` themselves.

## robots.txt

The middleware appends `Disallow` lines for its trap paths to your `robots.txt`, so that well-behaved crawlers stay out of them.

- `createNodeMiddleware`, and `createFetchMiddleware` with `next`, call your app in process and extend what it answers. No request is made.
- The Next.js exports, and `createFetchMiddleware` without `next`, can only reach your `robots.txt` by fetching it. That fetch is made only for hosts you list in `allowedHosts`, and never in response to one of its own requests. Without `allowedHosts`, `robots.txt` is left alone.
- A self-hosted Next.js server (`next start`) gives middleware a URL that names the address it listens on (`http://localhost:3000/...`), not the host the visitor asked for. There the visitor's `Host` header is checked against `allowedHosts`, and the fetch goes to that local address. Keep listing your public hosts.

Your file is kept as it is and only extended, and only when your app answers `200` with plain, uncompressed text of at most 512 KB. If your app answers `404`, a minimal file (`User-agent: *`, `Allow: /`, then the `Disallow` lines) is served. Any other answer (a redirect, a login page, an error, HTML, a compressed body) passes through untouched.

`allowedHosts` entries match the host exactly, including a port that is not the scheme's default: `acme.com` does not cover `acme.com:8443`. A leading dot (`.acme.dev`) covers every subdomain.

## Options

| Option | Default | |
| --- | --- | --- |
| `apiKey` | `COUNTERREALM_API_KEY` | Pass it explicitly where there is no `process.env` |
| `endpoint` | `COUNTERREALM_ENDPOINT`, then `https://api.counterrealm.com` | |
| `mode` | `'active'` | `'observe_only'` serves decoys and reports telemetry but never refuses or contains; `'passthrough'` does nothing at all |
| `ipSource` | `'socket'` on Node, none elsewhere | `'socket'`, `'cloudflare'`, `'fly'` or `'vercel'`. See [Client addresses](#client-addresses) |
| `trustedProxies` | unset | A list of CIDRs, or the number of proxies. See [Client addresses](#client-addresses) |
| `canaryBehavior` | `'block_401'` | `'observe_only'` records a canary credential and lets the request through |
| `quarantineBehavior` | `'block_401'` | `'observe_only'` lets requests from a contained address through and reports at most one per address every ten minutes. Canary credentials are still refused, as `canaryBehavior` says. Use it to keep address and cohort telemetry without refusing anyone by address |
| `containmentScope` | `'api_only'` | Where a contained address gets the `401`. `'api_only'`: API routes, Server Actions and methods other than `GET`, `HEAD` and `OPTIONS`, so people who share the address still get your pages. `'all'`: every route. Canary credentials are refused on every route either way |
| `apiPathPrefixes` | unset | Extra path prefixes treated as API routes under `containmentScope: 'api_only'`. `/api`, `/graphql`, `/trpc` and `/rpc` are built in |
| `quarantineTtlMs` | 2 hours | How long an address stays contained |
| `timeoutMs` | `400` | Limit on fetching a decoy before the probe goes to your app |
| `tokenPrefix` | `'sk_live_'` | The prefix your own API keys use, such as `'acme_live_'` |
| `privacyMode` | `'standard'` | `'strict'` sends a keyed hash instead of the client address |
| `sendDecoyBodyPreview` | `true` | `false` means no request body is ever read, on any path. See the [privacy notice](#privacy-notice) |
| `preemptiveHooks` | `true` in `'active'` mode | See [Hook headers](#hook-headers) |
| `nextHookPaths` | `[]` | See [Hook headers](#hook-headers) |
| `dotfiles` | `false` | Opt in to serving decoys on static root probe filenames (`/.env*`, `/.git/*`, `/wp-config.php`, `/dump.sql`, `/terraform.tfstate`). Left off by default so CI/CD gates, Nuclei, and SOC2 DAST scanners see normal `404`/`403` responses while signed `Link`, `X-SourceMap`, and `/robots.txt` paths hook recon planners |
| `allowedHosts` | unset | See [robots.txt](#robotstxt) |
| `hiveImmunity` | `false` | Also refuse addresses that replayed a canary credential against another CounterRealm customer. The first requests to a new instance wait for the list, up to `timeoutMs` |

`containmentScope: 'api_only'` compares the path in every form a router might resolve it to (percent escapes, backslashes, repeated slashes, dot segments), so `/static/../api/export` counts as an API route.

## Check the install

```ts
import { createFireDrillToken } from '@counterrealm/middleware'
console.log(await createFireDrillToken(process.env.COUNTERREALM_API_KEY!))
```

```bash
curl -i https://your-app.example/api/__counterrealm_verify -H "Authorization: Bearer <token>"
# 401 {"error":"unauthorized","verified":true}
```

Drill tokens never contain you.

### Scanners and CI

`createBypassHeader(apiKey, '/.env')` returns a value for the `x-counterrealm-bypass` header. It works for that path only, for five minutes.

## Privacy notice

This notice describes what the package reads, what it sends to CounterRealm, and how long the CounterRealm service keeps it. Questions, and reports of a privacy or security problem, go to [security@counterrealm.com](mailto:security@counterrealm.com).

### Ordinary requests: aggregate counters only

The decision is made in memory from the path, the credential headers named above, the address source you configured, and the browser's `Sec-Fetch-*` and `Origin` headers. The request body is not read, so raw-body signature checks (Stripe webhooks, for example) are unaffected. `Cookie` is not read. A credential is compared with the canary formats in memory; for a bearer JWT that means looking for a canary identifier in its `jti` claim and at no other claim. A credential that is not a canary is never stored, logged or sent.

The one background call that is unrelated to any individual request is `POST /v1/sync`, which fetches changes to the containment list at most every 30 seconds (or once 5,000 clean requests accumulate) while the instance has traffic (in up to 16 requests in a row when the list is long). Alongside the cursor it piggybacks only aggregate integer deltas (`clean_delta`, `check_us_delta`, `suppressed_401_delta`, and `sdk_version`) — never any path, IP address, cookie, header, or request body.

### A canary credential is presented, or an address becomes contained

CounterRealm receives the method, the path without its query string, the client address (a keyed hash in `strict` mode, empty when the address is not verified), the first 256 characters of `User-Agent`, and the trap identifiers recovered from the credential. Not the body, not the query string, not cookies, and not the credential. Requests refused after that are only counted.

With `quarantineBehavior: 'observe_only'`, requests from a contained address are let through, and CounterRealm receives a record of one of them: method, path without its query string, client address and `User-Agent`, at most once per address every ten minutes. This is the only case in which a request your app answers normally is reported.

### Requests to a trap path

These are not your app's traffic: a trap path is a built-in probe path such as `/.env`, or a link signed with your key. For these CounterRealm receives the same fields as above, and also:

- the query string, up to 1,024 characters;
- `Content-Type`, and custom request headers (names starting with `X-`): at most 8 of them and 512 bytes in total, each at most 128 bytes, left out whole when they do not fit. Headers that carry credentials, cookies, client addresses or anything a proxy or hosting platform adds are never among them: `Authorization`, `Cookie`, `X-API-Key`, `Api-Key`, `X-Forwarded-*`, `X-Real-IP`, `CF-Connecting-IP`, `Fly-Client-IP`, `True-Client-IP`, `X-Vercel-*` and the like, and any header whose name contains `token`, `secret`, `session`, `user` or `email`;
- on a decoy API endpoint, a summary of a presented bearer JWT (`alg`, `kid`, `sub`, `scope`, `iat`, and whether its signature is one of ours), never the token;
- for a `POST`, `PUT` or `PATCH` to a decoy API endpoint or a signed API link, the first 2,048 bytes of the body. Set `sendDecoyBodyPreview: false` to turn this off;
- what the decoy is built from: the canary credentials and signed links the middleware made for it, and the name of the adapter in use.

### Where it goes

- The only third party is the `endpoint` you configure. The default is `https://api.counterrealm.com`.
- The one other request the package can make is for your own site's `robots.txt`, on the hosts you list in `allowedHosts`. It carries a signed marker and nothing of the visitor's.
- Each call is authenticated with a key derived from your API key. The API key itself is never sent.
- The package reads two environment variables (`COUNTERREALM_API_KEY`, `COUNTERREALM_ENDPOINT`) and no others. It writes nothing to disk, sets no cookies, and reports no per-request details (paths, IPs, headers, or bodies) for your ordinary traffic — only aggregate clean-request counts and check microseconds on `/v1/sync`.

### How long CounterRealm keeps it

These are the limits the service enforces on `api.counterrealm.com`.

| What | Kept |
| --- | --- |
| Event records: event type, time, method, path, client address (or its keyed hash), `User-Agent`, trap identifiers | 30 days from receipt, and never more than the newest 10,000 per account. Deletion runs every 10 minutes |
| The query string, body preview and forwarded headers of a trap request | Not stored. They are used in memory to build that one reply |
| Contained addresses | 2 hours from the event that caused or renewed the containment, then deleted within 30 seconds. At most 4,096 per account. Releasing an address in the console deletes it at once; the last 4,096 releases stay in memory so that running instances learn of them |
| Which address fetched which decoy | 10 minutes, in memory only |
| Groups of linked addresses, up to 32 addresses each | In memory only: the 512 most recently active per account, gone when the service restarts. A group's identifier stays on its event records |
| SHA-256 fingerprints of canary credentials that were presented | Until 2,048 newer ones exist for the account. The credential itself is never received |
| Addresses shared between customers (`hiveImmunity`) | Off in the service. When it is on, an address reported by three accounts within 24 hours is listed for 2 hours, as a salted hash |

Records are visible to the account that owns the API key, in the console, and to the CounterRealm staff who operate the service.

### Personal data, and how to send less

An IP address and a `User-Agent` can be personal data. They are sent only for clients that request a trap path or present a canary credential. Some of those clients are people who did not choose to make the request, such as a visitor whose browser was sent to a trap link by another site.

| To send | Set |
| --- | --- |
| A keyed hash in place of the client address | `privacyMode: 'strict'`. The hash is made with a key derived from your API key. It still tells two clients apart, so treat it as pseudonymous, not anonymous |
| No request bodies, on any path | `sendDecoyBodyPreview: false` |
| No client address at all | On Next.js middleware, Workers and other fetch runtimes, leave `ipSource` and `trustedProxies` unset. Containment by address is then off |
| Nothing | `mode: 'passthrough'` |

You stay responsible for what your own site tells its users about the services it shares data with.

## Operating notes

- The package reads only the two environment variables above, starts no timers when imported, and does not patch any globals.
- Warnings go to `console.warn`, prefixed `[counterrealm]`, at most once a minute per kind: a rejected API key, a control plane that cannot be reached or does not answer in time, dropped telemetry, and configuration problems. They never include the key.
- Telemetry is sent in the background with at most two requests in flight and a queue of 512 events. Under a probe flood the oldest events are dropped and the drop is logged.
- On Workers and other runtimes that end a request's lifetime with its response, pass `waitUntil` so that background telemetry is delivered.
- Decoy responses can carry only content: headers that would change how a browser, cache or framework treats your origin (`Set-Cookie`, `Location`, `Link`, `Content-Security-Policy`, CORS, `Strict-Transport-Security`, `x-middleware-*` and similar) are stripped.

## License

MIT
