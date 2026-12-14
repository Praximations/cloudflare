# Architecture

> Status: living document. This file describes what exists and the rules it
> follows. Proposals and research go in `docs/research/`; we promote them here
> only when they are built.

A networking and internet-infrastructure platform written in Go. It covers
domains, authoritative DNS, reverse proxying, traffic routing, load balancing,
health checking and TLS certificates, with security rule phases (WAF, rate
limiting, bot signals, access control), an edge cache, secure tunnels, a
node fleet with staged config rollouts, and traffic analytics. Edge compute,
storage and queues are research only (see [Roadmap](#11-roadmap-and-extension-points)).

The working product name is "the platform". The binary is called `platform`.

---

## 1. Guiding principles

1. **Three kinds of state, each with exactly one owner.**
   - **Desired state** (zones, records, routes, pools, certificates,
     rulesets, lists, access, tunnels and nodes) belongs to the control
     plane (CP). It lives in a `store`.
   - **Compiled state** is an immutable, versioned `edgeconfig.Config`. A pure
     function builds it from desired state.
   - **Observed state** (origin health, connection counts, rate-limit counters,
     cache contents) belongs to each edge. It is never written back into
     desired state; edges *report* it.
2. **One contract between the planes.** `internal/edgeconfig` is the only
   package that both planes share. It is plain data, uses only the standard
   library, and carries a schema version. Nothing under `internal/edge/` may
   import `model`, `store`, `control`, `compile` or `api`, and a test
   (`internal/archtest`) enforces this. That one rule is what keeps the other
   decisions reversible.
3. **Immutable snapshots, swapped atomically.** An edge serves every DNS query,
   TLS handshake and HTTP request from one snapshot, loaded once from an
   `atomic.Pointer`. The hot path takes no locks, and a request always sees
   one consistent revision.
4. **Distribution is pull-based, full-state and versioned.** Edges ask for
   anything newer than revision N. The in-process path and the remote path
   implement the same `configsync.Source` interface.
5. **Fail static.** When the CP is unreachable, edges keep serving their
   last-known-good (LKG) config from memory and from disk, indefinitely. Changes
   stop; traffic does not.
6. **Validate in depth.** There are four gates, and none of them trusts the ones
   before it:
   1. per-object API validation;
   2. cross-object validation plus a dry-run compile *inside the write
      transaction*, so every committed revision is known to compile;
   3. `edge.Load`, which parses and indexes the config and enforces size limits;
   4. per-request runtime checks.
7. **Bounded everything.** Every list, name, rule, body buffer and counter
   table has an explicit limit, checked when the data is written and again at
   load. An outsized input is rejected; it never crashes a process.
8. **Interfaces only where a second implementation is real** (see §5).
   Everything else is a concrete type or a function. New features normally
   arrive as new data in the snapshot plus a new pipeline stage, not as
   plugins.
9. **One binary, three modes.** `dev` runs the CP and an edge in one process,
   joined by an in-process `Source`. `control` and `edge` run them separately.
10. **Standard library first.** The only dependencies are `miekg/dns` (the DNS
    wire protocol), `x/crypto/acme` (ACME) and `x/net` (HTTP/2 framing for
    tunnels). Every new dependency needs a written justification.

### Where each decision is contained

| Decision | v1 choice | Contained in | Cost to change |
|---|---|---|---|
| Storage engine | in-memory + atomic JSON file | `store` (`Store`/`Tx` doc-store interface) | Low |
| Wire encoding | JSON (+ gzip over HTTP) | `edgeconfig.Encode/Decode`, Content-Type | Low |
| Distribution | full snapshot, HTTP long-poll | `configsync` (`Source`) | Medium |
| DNS library | miekg/dns | `edge/dnsserver`, `model` RDATA parsing | Medium |
| Proxy engine | `net/http/httputil.ReverseProxy` | `edge/proxy` forwarder | Medium |
| ACME client | x/crypto/acme | `certs/acme.go` | Low |
| Load balancing | 4 built-in strategies | `edge/proxy` balancer | Low |

---

## 2. Process topology

```
                     CONTROL PLANE  (platform control)
   REST /api/v1 --> api --> control.Service --> store (Memory+file | later SQL/etcd)
                                 |   ^ Watch(rev)
                                 v   |
                       publisher loop --> compile.Compile --> configsync.Hub
                       rollout controller, activation checker,  |
                       cert manager (devCA / ACME via our DNS), |  POST /edge/v1/poll
                       fleet loop (health feed), analytics      |
                                                                |  (long-poll, gzip JSON,
                                                                |   status piggybacked)
                     DATA PLANE  (platform edge)                v
   sync loop: Source.Next -> edge.Load -> atomic swap -> write LKG file -> Report
   dnsserver (UDP+TCP)   proxy (HTTP, HTTPS)   health checker   admin (/readyz, /metrics)
```

**Modes**

- `platform dev` runs the CP and an edge in one process, with its state in
  `-state-dir` (default `.platform-dev`). The edge polls the Hub through
  `Hub.SourceFor(edgeID)`, wrapped in `configsync.RoundTrip` so that every
  config goes through encode and decode; this catches wire-format bugs early.
  Certificates come from the dev CA, whose certificate is written to
  `.platform-dev/devca.pem`. Revisions take the immediate rollout lane and
  zones can be force-activated. Default listeners (each has a flag):

  | Listener | Address |
  |---|---|
  | API | 127.0.0.1:8000 |
  | edge HTTP | 127.0.0.1:8080 |
  | edge HTTPS | 127.0.0.1:8443 |
  | edge DNS (UDP and TCP) | 127.0.0.1:5353 |
  | edge tunnel | 127.0.0.1:7844 |
  | edge admin | 127.0.0.1:9090 |

- `platform control` runs the API, store, publisher, Hub endpoints, rollout
  controller, activation checker, certificate manager, fleet loop (health
  feed) and analytics collector. With `-dev-ca` it writes the dev CA
  certificate to `devca.pem` next to `-store-file` (mode 0644, never the key)
  and serves it at `GET /api/v1/dev_ca`.
- `platform edge -control URL -state-dir DIR` runs DNS, the proxy, tunnels
  and health checks. It uses `HTTPSource` and keeps the LKG file and its
  node identity in the state directory. With `-join-token-file` it enrolls
  once (§6f), `-edge-id` becoming the node's name, and is known by its node
  ID from then on; with a shared `-token-file` it is known by `-edge-id`. `-config-file` (`FileSource`)
  runs a standalone edge from a static file.

**Process config versus desired state.** Process config comes from flags and
changes only on restart: listen addresses, the state directory, tokens and
keys (read only from files), the ACME directory, the edge's origin dial
policy (`-origin-allow-*`, `-origin-deny-cidr`, §6c), its connection and
DNS limits (§6b, §6h) and platform parameters (edge IPs, nameserver hosts,
platform zone). One exception: the control plane's admin token files are
re-read when they change (§7). Desired state is changed through
the API and takes effect without a restart. Platform parameters are CP
process config that the compiler copies into each snapshot, so all edges
agree on them.

**How an edge degrades**

| Situation | Edge behaviour |
|---|---|
| CP unreachable at start, LKG present | Load the LKG and become ready; raise `stale` after `MaxStale`; retry with full-jitter backoff (retry n after a random delay in [d/10, d], d = 1s·2^(n-1), at most 30s; §6g) |
| CP unreachable at start, no LKG | Start with an empty snapshot; `/readyz` returns 503; DNS answers REFUSED; HTTP returns 503 |
| CP unreachable while running | Keep serving the current snapshot; health checks continue locally |
| Config fails `Load` | Reject it, keep the old snapshot, report the error, wait for a newer revision |
| Config schema newer than the edge supports | Reject it as an unsupported schema |
| CP store reset (new `Epoch`) | Accept a lower revision from the new epoch and log the reset loudly |
| Every pool of a route unhealthy | Fail open: try the first pool's origins anyway |
| Only an expired cert matches | Serve it as a last resort and log it |

---

## 3. Package layout and dependency rules

```
cmd/platform/              subcommands dev | control | edge | connector | keygen | check-config; flags -> wiring only
internal/
  assemble/                composition root shared by cmd/platform and testenv
  model/                   desired-state types, normalisation, per-object Validate()
  store/                   doc-store interface (Store/Tx/Doc) + typed generic helpers; memory.go (+file)
  compile/                 PURE: desired state -> edgeconfig.Config (deterministic); golden tests
  compile/managed/         the managed WAF ruleset (platform-core) and its request corpus
  edgeconfig/              THE CONTRACT (stdlib only)
  edgeconfig/originaddr/   origin address classes, shared by the edge's dial policy and the CP's pool checks
  configsync/              Source iface, Hub (CP side + HTTP handler), HTTPSource, FileSource, RoundTrip, LKG I/O, enrollment
  certs/                   Issuer/Solver ifaces, DevCA, ACMEIssuer, upload parsing
  policy/                  the typed, cost-bounded rule language (parser, checker, cost model, evaluator)
  rollout/                 diff guard, change budget, staged rollout controller (pure logic)
  fleet/                   provider-agnostic scaling plans (dry run)
  control/                 application services, background loops (publisher, rollout, activation, certs, fleet, analytics)
  api/                     REST handlers (Go 1.22 ServeMux patterns), auth, envelopes
  edge/                    data-plane composition root: Snapshot, Load, sync loop, watchdog, reports, servers, admin
  edge/reqctx/             per-request state shared by pipeline stages (the edge's internal contract)
  edge/dnsserver/          authoritative zone tables, pure Resolve(), steering, UDP/TCP servers
  edge/proxy/              TLS/SNI cert index, ingress, router, balancers, forwarder
  edge/egress/             the origin dial policy (connect-time Guard)
  edge/security/           rule phases: WAF, rate limiting, bot challenge, access; budgets and zone CPU shares
  edge/cache/              the HTTP cache stage
  edge/tunnel/             tunnel termination (HTTP/2 streams to connectors)
  edge/health/             active health checker + passive outlier tracker (lock-free reads)
  edge/telemetry/          per-interval traffic summaries for reports
  connector/               the tunnel connector (ships to customer hosts)
  testenv/                 in-process full stack on 127.0.0.1:0 for end-to-end tests
  e2e/, conformance/       end-to-end and cross-component tests
  replay/                  the incident replay harness (test-only)
  archtest/                test-only: enforces the import rules below
```

**Import rules (enforced by `archtest`; the longest matching prefix wins)**

| Package | May import (internal) |
|---|---|
| `edgeconfig`, `edgeconfig/originaddr`, `policy`, `model`, `certs`, `connector` | nothing (leaves; `model` uses miekg/dns for RDATA parsing, `certs` x/crypto/acme) |
| `store` | `model` |
| `configsync` | `edgeconfig` |
| `compile` | `model`, `edgeconfig`, `policy` |
| `rollout` | `edgeconfig`, `configsync` |
| `fleet` | `model`, `edgeconfig`, `configsync` |
| `control` | `model`, `store`, `compile`, `configsync`, `certs`, `edgeconfig`, `policy`, `rollout`, `fleet` |
| `api` | `control`, `model`, `store`, `configsync`, `edgeconfig`, `policy`, `rollout`, `fleet` |
| `edge/...` | `edge/...`, `edgeconfig`, `configsync`, `policy`. **Never** `model`, `store`, `control`, `compile` or `api` |
| `cmd`, `assemble`, `testenv`, `e2e`, `conformance`, `replay` | anything (composition roots and tests) |

The only third-party modules allowed are `miekg/dns`, `golang.org/x/crypto`
and `golang.org/x/net`. `panic` is forbidden outside tests in `edge`,
`policy`, `edgeconfig` and `configsync`.

**The edge module pattern.** Each edge sub-package exposes long-lived runtime
state, plus an immutable per-snapshot view built from the config:

```go
rt := proxy.NewRuntime(opts)                 // once per process: transports, counters, …
view, err := rt.Build(cfg *edgeconfig.Config) // once per snapshot: pure, validates, indexes
h := view.Ingress(view.Router(view.Forwarder())) // HTTP stages are plain middleware
```

The `edge` package builds the whole handler chain *per snapshot*, at `Load`
time. Serving a request is therefore `snap := cur.Load(); snap.HTTP.ServeHTTP(w, r)`,
and every stage of that request sees the same revision. Stages pass state to
each other only through `reqctx.Info`. That is what lets security, cache and
compute stages slot in later without touching the existing ones:

```
ingress -> [access] -> [firewall/WAF] -> [rate limit] -> router -> [cache] -> dispatch (forward | tunnel | compute)
```

---

## 4. Data model

The Go source in `internal/model` is authoritative. In summary:

- **Zone**: `name`, `status` (pending, active, moved), `nameservers` (assigned
  when the zone is created), typed `settings` (`ssl_mode`, `always_use_https`,
  `min_tls_version`, `auto_certificates`, `cert_issuer`, `websockets`), and
  `content_rev`, which is used as the SOA serial.
- **Record**: `name` (canonical absolute), `type` (A, AAAA, CNAME, TXT, MX,
  NS, SRV, CAA), `content` (canonical RDATA), `ttl` (0 means auto, which is
  300), `proxied`, `comment`.
- **Route**: `host` (exact or `*.`), `path_prefix` (segment-aware), `priority`,
  `pools` (failover order), `host_header`, `disabled`.
- **Pool**: `origins` (`name`, `address` (an IP, a hostname or
  `tunnel:<id>`), `port`, `weight`, `disabled`), `strategy` (round_robin,
  random, ip_hash, least_requests), `min_healthy`, `health_check`,
  `outlier` (passive health), and `origin_ca_pem` (a private CA bundle
  that verifies the pool's origins in `ssl_mode` strict, §6c).
- **Certificate**: `hostnames`, `source` (managed or uploaded), `issuer`
  (devca or acme), `status`, chain and key PEMs (the key is never returned by
  the API), validity window, `renew_after`, and retry bookkeeping.
- **Challenge**: system-managed ACME material (http-01 or dns-01) that the
  compiler publishes to the edges.

**Versioning** works at five levels:

1. The store **Rev** is global and increases by one per committed transaction.
2. Each object has a **Version**, used for the ETag and `If-Match`; a mismatch
   returns 412.
3. A config's **Rev** is the store Rev it was compiled from. **Epoch** is the
   store's identity, so a reset store is detected.
4. `edgeconfig.SchemaVersion` guards against version skew between the CP and
   the edges.
5. The SOA serial is the zone's `ContentRev`.

---

## 5. Interfaces and why each one exists

| Interface | Why it exists (the real second implementation) |
|---|---|
| `store.Store` / `store.Tx` | Memory+file today. Postgres, SQLite and etcd are on the roadmap. Backends see only `(kind, id, scope, version, data)` documents; typed access is generic code on top. |
| `configsync.Source` | Three implementations today: in-process Hub, HTTP long-poll, file. A relay or fan-out tier is next. |
| `certs.Issuer` | DevCA and ACME today. Vault, an origin CA or other CAs later. |
| `certs.Solver` | http-01 and dns-01. |
| `proxy` balancer | Four strategies. EWMA latency and others later. |

These are deliberately **not** interfaces: the compiler (a function), the
snapshot, the DNS resolver (a pure function over the snapshot), the route
matcher, health probes (a switch over http, https and tcp), nameserver
assignment (rendezvous hashing), the activation checker, the wire codec,
logging (`log/slog`) and metrics. There is also no event bus (`Store.Watch`
plus direct calls is enough) and no plugin registry.

---

## 6. Flows

### 6a. Zone onboarding and activation

1. `POST /api/v1/zones {"name":"Example.COM."}`. The name is normalised
   (lowercase, trailing dot removed, A-labels only, at least two labels) and
   must not fall under the platform zone.
2. Inside the transaction, a duplicate or **overlapping** zone (a parent or
   child of an existing zone) is rejected with 409.
3. Nameservers are assigned by rendezvous-hashing the zone name over the
   configured nameserver pool and taking the top two. The result is stable.
4. The zone is created with status `pending` and default settings. It is
   compiled and published immediately, so edge DNS answers SOA and NS at once.
   There is no gap when the registrar switches NS.
5. If the zone's issuer is the dev CA, the automatic `[apex, *.apex]`
   certificate is created and issued right away, so HTTPS works before
   activation. If the issuer is ACME, the automatic certificate is created
   only when the zone becomes active, because the wildcard needs dns-01 and
   the CA can only see the platform's DNS once the zone is delegated (§6d).
6. The **activation checker** checks pending zones with backoff (1m, 5m, 15m,
   then hourly). It queries the parent zone's nameservers without recursion
   for `NS <zone>` and requires the referral to **equal** the assigned set. On
   success the zone becomes `active`. Active zones are re-checked daily; if the
   delegation is gone, the zone becomes `moved`.
7. `POST /zones/{id}/activation_check` forces a check. `POST /zones/{id}/activate`
   force-activates a zone and is available in dev mode only.

### 6b. DNS query handling (`dnsserver`, pure `Resolve`)

1. A non-QUERY opcode gets NOTIMP; QDCOUNT ≠ 1 gets FORMERR (except a
   cookie-only query, below). RA is always 0.
2. Find the zone by longest suffix. If none matches, answer **REFUSED** (no
   recursion, no root referrals).
3. If the query falls at or below a delegation (an NS cut below the apex),
   return a referral: AA=0, the NS set in authority, glue in additional.
4. If the name exists:
   - and has an RRset of the queried type, answer it with AA=1;
   - and holds a CNAME, answer it and chase in-zone targets (at most 8 hops);
   - and the query is ANY, give a minimal response (RFC 8482);
   - otherwise return **NODATA**: NOERROR, with the SOA in authority, TTL
     min(SOA TTL, minimum).
5. If the name does not exist:
   - an empty non-terminal returns NODATA;
   - otherwise, if a wildcard exists at the closest encloser, synthesise from
     it;
   - otherwise return **NXDOMAIN** with the SOA.
6. **Proxied names** answer A and AAAA with the platform's edge addresses at
   `ProxiedTTL`, and are subject to the same wildcard and NODATA logic. Origin
   addresses are never exposed. These answers are **steered**
   (`dnsserver.SteeringOptions`, decision D7). Per address family:
   - an address whose `NodeID` a fresh health feed (§6f) lists as down is
     withheld, but at most 50% of the family's addresses are withheld
     (`MaxRemovedPercent`, rounded down) and at least min(2, total) stay
     (`MinAnswers`); when the cap or the floor applies, the down addresses
     are withheld in (NodeID, IP) order: the first ones in that order are
     withheld and the later ones stay in the answer;
   - if the feed lists every address as down, it is ignored (fail open);
   - an address without a `NodeID` (a static platform address) is never
     withheld;
   - a feed older than its `MaxStale` (5m from the control plane; a feed's
     own value is capped at max(1h, the edge's)) is ignored: answers fall
     back to the full set;
   - when more than 8 addresses remain (`MaxAnswers`), each name gets a
     stable subset of 8 chosen by rendezvous hashing over (name, IP).

   The selection is pure, so every edge with the same config and feed gives
   the same answers. The floors have no flags; they are the defaults in
   `dnsserver`. Metrics: `edge_dns_steering_removed_total`,
   `edge_dns_steering_floor_hits_total`, `edge_dns_steering_stale_answers_total`,
   `edge_dns_steering_feed_seq`, `edge_dns_steering_feed_age_seconds`,
   `edge_dns_steering_feed_stale`.
7. EDNS0: the OPT record is echoed and responses are capped at 1232 bytes over
   UDP, with TC set when truncated. The same address also serves TCP.

The compiler synthesises the apex SOA (serial = `ContentRev`, mname = first
assigned NS) and the apex NS set.

**Shedding, cookies and response rate limiting.** The server wraps
`Resolve` with three defenses (`edge.DNSDefenseOptions`; the `-dns-*`
flags of `platform edge`). The DNS library (miekg/dns) screens every
message before any of them runs: a message shorter than a DNS header, or
a response (QR set), is dropped; an opcode other than QUERY and NOTIFY is
answered NOTIMP; a message that does not unpack, or whose counts the
library refuses (a question count other than 1, except the cookie-only
query of step 2; more than 1 answer or authority record; more than 2
additional records), is answered FORMERR. Those answers carry no
answer, authority or additional records, so they are no larger than the
query; they are never shed, cookie-checked or rate-limited, and are not
counted in `edge_dns_queries_total` or any other `edge_dns_*` metric.
A query that passes goes through the defenses in this order. The
in-flight bound and RRL apply to UDP only; cookies (step 2) are checked,
answered and counted for TCP queries as well:

1. **In-flight bound.** A UDP query that finds none of the
   `-dns-udp-inflight` slots (4096) free is dropped unanswered
   (`edge_dns_udp_shed_total`). It is not counted as a query.
2. **Cookies (RFC 7873)**, when the query has exactly one OPT record with
   EDNS version 0. The client cookie is 8 bytes; client and server cookie
   together are 16 to 40 bytes. Any other length, non-hex content or more
   than one COOKIE option is answered FORMERR with an OPT. The server
   cookie is 16 bytes: version 1, 3 reserved bytes, a 4-byte Unix
   timestamp and the first 8 bytes of HMAC-SHA256(secret, client cookie
   || client IP (16 bytes, IPv4 mapped) || version || reserved ||
   timestamp). It is valid under the current or the previous secret
   while its timestamp is within [now-1h, now+5m], and refreshed once it
   is 30 minutes old. The secret is 32 random bytes per process, rotated
   every hour. Only the platform's own server cookies can be valid; an
   invalid one is answered as if there were none, with a fresh cookie:
   the server never sends BADCOOKIE (D23). With cookies on, a query with no
   question but a COOKIE option (RFC 7873 §5.4) is answered NOERROR with
   only the OPT and a server cookie; without a COOKIE option it is FORMERR.
3. `Resolve`; then the cookie is attached and the response truncated again
   to the client's UDP size (at most 1232 bytes, 512 without EDNS).
4. **Response rate limiting (RRL)**, skipped over TCP, for a valid server
   cookie, for an exempt prefix (`-dns-rrl-exempt`; loopback always) and
   for an unknown source. The key is (client prefix, class, name, type),
   the prefix being the IPv4 /24 or IPv6 /56: answers and NODATA by query
   name and type, NXDOMAIN by zone apex, referrals by delegation point,
   errors and no-question queries one key per prefix. Each key has a token
   bucket of `-dns-rrl-rate` (20) responses a second, with a burst of the
   same; every response also draws on a bucket of 10 times the rate for
   its prefix, and is sent only when both have a token. The buckets live
   in a table of 65,536 (64 shards, the least recently used evicted; an
   evicted bucket comes back full), allocated once (about 2.5 MiB plus a
   512 KiB index). The clock is monotonic, so a wall-clock step neither
   refills nor freezes a bucket.
5. **Slip.** A limited response counts on the bucket that refused it: the
   key's, or the prefix's when only the prefix budget ran out. Every
   `-dns-rrl-slip`-th one (2) is sent as a minimal reply with TC=1 (same
   ID, question and RCODE, no records, only the OPT with its cookie); the
   others are dropped. A resolver over budget is pushed to TCP, which is
   never limited, and gets a cookie on the way (D22).

Responses RRL drops are not counted in `edge_dns_queries_total`,
`edge_dns_answered_total` or the telemetry summary; slipped replies are.
Metrics: `edge_dns_rrl_dropped_total`, `edge_dns_rrl_slipped_total`,
`edge_dns_udp_shed_total` and `edge_dns_cookies_total{result}` (`valid`,
`invalid`, `new`, `malformed`; absent with cookies off). The `dns` object
of `/status` adds `RRLDropped`, `RRLSlipped`, `CookiesValid`,
`CookiesInvalid`, `CookiesNew`, `CookiesMalformed` and `UDPShed`. The alarm
`dns_rrl_active` (§6g) is raised once RRL has been limiting responses for
a minute without a pause over 10s, and clears a minute after the last
limited response.

What it does not stop: the budgets are per client prefix, not per victim
network, so a spoofer that spreads forged sources over many /24s (or
/56s) of one network gets each prefix's budget (`TestRRLBudgetIsPerPrefix`:
spread over the 256 /24s of a /16, the amplification is 26.7x, as with
RRL off; from one source, 0.76x). There is no coarser budget. RRL does not
protect the link, and miekg/dns starts a goroutine per UDP packet before
the in-flight bound applies. A random-subdomain flood under a wildcard
makes one key per name, bounded only by the prefix budget and the table.
The cookie secret is per process, so a resolver that reaches another edge
gets a new cookie.

### 6c. An HTTP(S) request through the edge

Before any of this, the connection passes the connection guard (§6h):
per-client and global connection caps at accept, HTTP/2 stream limits,
and a write-idle timeout around the whole handler chain.

1. **TLS.** `GetConfigForClient` normalises the SNI and finds the zone. If
   there is no zone, or `ssl_mode=off`, the handshake fails. Otherwise it uses
   a per-zone `tls.Config` (`MinTLSVersion`, ALPN `h2` and `http/1.1`) with a
   certificate index. Lookup tries the exact SAN first, then the wildcard.
   Among candidates it prefers priority (uploaded over managed), then the
   latest `NotAfter`, and requires `SupportsCertificate`. An expired
   certificate is used only as a last resort.
2. **Ingress.** Set the request ID, client IP (from the connection), host and
   zone. A URI or header block over its bound gets 414 or 431
   (`request_too_large`). A path that the WAF, the router and the origin
   could read differently (a dot-segment, an encoded slash or backslash, a
   raw backslash, a `;`) gets **400** (`ambiguous_path`). Answer ACME
   http-01 tokens. A TLS host whose zone differs from the
   SNI zone gets **421**; an unknown host also gets **421**. A `CDN-Loop` that
   already contains our token gets **508**. Plain HTTP with
   `always_use_https` is redirected (301 for GET and HEAD, 308 otherwise). A
   websocket request when websockets are disabled gets 403. The security
   phases (access, firewall, firewall_managed, ratelimit; §7) run between
   ingress and the router; the cache phase and the cache stage run between
   the router and the forwarder.
3. **Router.** Within the host, the first matching route (by priority, then
   longest prefix, then age) supplies the pools in failover order.
4. **Dispatch.** Pick the first pool that has at least `min_healthy` healthy,
   un-ejected origins, falling back to the next pool. If every pool is down,
   fail open on the first pool. Then the balancer picks an origin.
5. **Forward** with `httputil.ReverseProxy` using `Rewrite`:
   - **Host header:** the visitor's Host, unless the route sets an override.
   - **X-Forwarded-\*:** the inbound `X-Forwarded-For` chain is preserved and
     the client IP is appended; `X-Forwarded-Host` and `X-Forwarded-Proto` are
     set by the edge.
   - **Edge headers:** `X-Edge-Client-IP` and `X-Edge-Request-ID` are added,
     and `CDN-Loop` is appended.
   - **Client-IP headers:** `X-Real-IP` and `True-Client-IP` are always
     set to the socket client IP, the value of `X-Edge-Client-IP` (which
     stays the header origins should trust); if the client IP is invalid,
     all three are deleted. There is no passthrough setting (D27). On the
     wire the names are in Go's canonical form, `X-Real-Ip` and
     `True-Client-Ip`.
   - **Stripped:** hop-by-hop headers, any inbound `X-Edge-*` header, and
     any inbound header whose name, read with `_` as `-` and ignoring
     case, starts with `x-edge-` or is `x-real-ip`, `true-client-ip`,
     `x-forwarded-for`, `x-forwarded-host` or `x-forwarded-proto` (such as
     `X_Real_IP`): CGI-style servers map both spellings to one variable,
     and Go writes headers sorted with `_` after `-`, so the visitor's copy
     could override or pollute the edge's. Other headers with `_` pass.
   - **Scheme to the origin**, by `ssl_mode`: off and flexible use HTTP; full
     uses HTTPS without verification; strict uses HTTPS, verified against
     the pool's `origin_ca_pem` when it has one (alone, in place of the
     edge's roots), else against the edge's roots (`-origin-ca-file`, or
     the system pool). See "Per-pool origin CA" below.
   - **Transports** are cached by (scheme, SNI, verify, CA), outside
     snapshots; CA is the full SHA-256 of the pool's bundle when verifying
     with one, so pools with different bundles never share a transport or
     a pooled connection.
   - **Origin dial policy** (`internal/edge/egress`): every connection to
     an origin, and every active health probe, is judged at connect time,
     after DNS resolution, so hostnames and DNS rebinding cannot get around
     it. Always refused: unspecified, link-local (169.254.0.0/16, the cloud
     metadata services), the other cloud metadata addresses, multicast,
     broadcast and the edge's own addresses. Loopback is refused unless the
     edge runs with `-origin-allow-loopback`; private ranges (RFC 1918,
     fc00::/7, 100.64.0.0/10 and other non-global ranges) unless it runs
     with `-origin-allow-private`. `-origin-allow-cidr` opens a range
     (including an always-refused one) and `-origin-deny-cidr` closes one,
     whatever else says. `platform dev` allows loopback and private
     origins. Tunnel origins are not dialed and are not affected. The
     address classes live in `internal/edgeconfig/originaddr`, which the
     control plane shares to judge pool origins at save time (§7).
   - **Retries:** only after a dial failure and only for requests without a
     body, to one alternate origin.
   - **Errors**, each with `X-Edge-Error`: 502 `origin_unreachable`, 504
     `origin_timeout`, 502 `origin_tls_invalid`, 502 `origin_forbidden` (the
     dial policy refused the address; counted in
     `edge_proxy_origin_forbidden_total`, not an edge fault) and 502
     `tunnel_unavailable` (a tunnel origin with no connector that could take
     the request). `origin_tls_invalid` covers every failed TLS handshake
     with an origin: a certificate that does not verify, a TLS alert
     (protocol version or group mismatch, a required client certificate;
     in TLS 1.3 that alert arrives on the first read), a reply that is not
     TLS (plain HTTP on the HTTPS port, formerly `origin_unreachable`), the
     origin closing the connection during the handshake (seen by an
     `httptrace` `TLSHandshakeDone` hook), and a strict pool whose bundle
     is unusable. Since Go 1.25 (`tlssha1`, RFC 9155) the edge offers no
     SHA-1 signature in TLS 1.2, so an origin that can sign its TLS 1.2
     handshake only with SHA-1 answers a `handshake failure` alert: 502
     `origin_tls_invalid`, and its health checks fail the same way.
     `GODEBUG=tlssha1=1` in the edge's environment restores SHA-1 for the
     whole process, visitors' TLS 1.2 handshakes included. `classifyError`
     checks, in order: the dial policy (`origin_forbidden`), a tunnel dial
     error (`tunnel_unavailable`), a certificate verification error, a
     timeout of the error or of the traced handshake (504
     `origin_timeout`), the traced handshake error, a
     `tls.RecordHeaderError` or a `*net.OpError` with Op `remote error`
     (`origin_tls_invalid`), and otherwise `origin_unreachable`. TLS
     failures are not dial errors, so they are never retried.
   - **Slow reads:** a write to the client that stalls for
     `ResponseWriteIdleTimeout` (60s) fails the response (§6h); the time
     between writes is not counted.
   - **Client aborts:** when the visitor goes away or its request body
     breaks mid-request, the response is aborted (never sent as an empty
     200). The access log and telemetry record status **499** with
     `client_closed`; 499 is never sent to anyone, and it is not counted
     as an edge response.
   - **Slow bodies:** the edge's HTTP servers fail a request whose body
     sends nothing for `RequestBodyIdleTimeout` (60s between two reads; an
     upload that keeps sending is never cut). Request headers must arrive
     within 10s.
   - **Passive health:** each origin outcome is recorded.
6. **Access log.** One structured `slog` line per request.

Only `internal_error` and `policy_unavailable` count as edge faults
(`edge_proxy_edge_errors_total`), which the watchdog acts on. The other
codes are the tenant's configuration or traffic: `origin_forbidden`,
`tunnel_unavailable`, `policy_limited` (§7, a rule cost or CPU limit failed
a mitigating phase closed, 503) and the origin errors. The rollout's 5xx
gate (§6e) counts every 5xx, but compares the candidate with the edges on
the stable revision, so a cause present under both cancels out.

A pool whose `strategy` is empty in a hand-written edge config (the
compiler always fills it in) is balanced round-robin with the load warning
`pool <id>: unknown strategy "", using round_robin`, which raises the
`load_warnings` alarm.

**Per-pool origin CA** (`origin_ca_pem`, D28). The published pool carries
the bundle and `origin_ca_id`, the hex of the first 8 bytes of its SHA-256
(both omitted when empty). A bundle enters the published config as soon
as an enabled route of any zone, in any `ssl_mode`, targets the pool; the
compiler re-checks only its size (at most 64 KiB).
- **Proxying.** In zones on strict, the pool's origins are verified
  against the bundle alone, in place of `Options.OriginRootCAs`
  (`-origin-ca-file`) or the system pool. full never verifies, and off and
  flexible use HTTP.
- **Health checks.** The pool's https checks that verify (no
  `skip_verify`) use the bundle in place of the checker's roots in every
  `ssl_mode`, because the health checker does not know zone modes: a
  bundle that does not cover the pool's origins marks them unhealthy even
  while their zones are on full.
- **Parsing.** The edge parses each distinct bundle once, keyed by the
  full SHA-256 of its text, and reuses it across loads. The 64-bit
  `origin_ca_id` is only a consistency check, never a cache key.
- **An unusable bundle fails only its pool, closed.** A bundle that does
  not parse, breaks a limit, or has an `origin_ca_id` that is missing its
  PEM or does not match it, does not reject the config. Its pool trusts no
  root at all, so its strict requests get 502 `origin_tls_invalid` (never
  the edge's or the system roots), and the load warning `proxy: pool <id>:
  origin CA bundle unusable, its origins fail verification in ssl_mode
  strict: <reason>` raises `load_warnings` at every load. Every other pool
  and tenant is unaffected. The health checker parses as strictly, and
  every probe of such a pool fails with `the pool's origin CA bundle is
  unusable: <reason>`. Rejecting the whole config instead would freeze
  every tenant on its last good config, for example after a store restore
  or on an edge whose x509 parser is stricter.
- **Older edges.** An edge built before these fields does not ignore them:
  `edgeconfig.Decode` recomputes the digest from the fields it knows, so it
  rejects every config that carries a bundle (`edgeconfig: digest
  mismatch`), keeps its last good config for every tenant and reports
  `Rejected`, which halts a staged rollout (§6e). Configs without a bundle
  are unaffected. Upgrade every edge before any pool that an enabled route
  targets gets an `origin_ca_pem` (`TestOriginCAFieldsBreakOlderEdges`;
  capability gating is not built, §11).

### 6d. Certificate issuance and renewal

The CP certificate manager handles managed certificates that are `pending`,
or `active` and past `RenewAfter`, once their `NextTry` has passed. It runs
at start, every `-cert-loop-interval` (30s) and whenever a write nudges it,
with at most 16 issuances in flight and at most 30 minutes per issuance.

1. Generate a fresh ECDSA P-256 key and call `Issuer.Issue`.
2. **Dev CA:** sign immediately, with a 30-day lifetime.
3. **ACME** (`-acme-directory`, §2): run the order through the issuer.
   - **Challenge preference:** in an active zone dns-01 first, then
     http-01; in a pending or moved zone http-01 first, then dns-01. The
     platform's own authoritative DNS serves dns-01 TXT records under
     `_acme-challenge`; the edges serve http-01 tokens on port 80.
   - **Wildcards wait for the delegation.** A wildcard name needs dns-01,
     which the CA can only see once the zone is delegated to the platform's
     nameservers. An ACME certificate with a wildcard is not attempted while
     its zone is not active; its `last_error` says it is waiting for the
     delegation, and its attempt count does not grow. The automatic
     `[apex, *.apex]` certificate is created when the zone becomes active
     (§6a).
   - **One revision per order.** The solvers (`control/solvers.go`) are
     `certs.BatchSolver`s: all of an order's challenges of a type are
     stored in one transaction (at most 64), so the edges get them in one
     revision, and withdrawn in one. `PresentAll` returns once every live
     edge has applied that revision (`Hub.WaitApplied`); only then is the
     CA told to validate. Such a revision takes the `challenge` rollout lane
     (§6e) when it differs from the stable revision only in challenge
     material, so it reaches every edge without bakes.
   - The ACME HTTP client (`certs.NewACMEHTTPClient`) requires TLS 1.2,
     bounds each request to 30s and response headers to 64 KiB, and trusts
     the system roots, or only the CAs in `-acme-ca-file`. An account the CA
     no longer knows is registered again and the call retried once.
4. **On success:** store the chain and set `RenewAfter = NotAfter -
   lifetime/3`. The old and new certificates coexist, and selection prefers
   the later `NotAfter`. A renewal requested while an issuance is in flight
   keeps that issuance's result.
5. **On failure:** retry with exponential backoff (1m, doubling, at most
   24h, ±10% jitter), or after the CA's `Retry-After` when it sends one.
   From the third failure in a row the failure is logged at ERROR
   (`certificate issuance failed`) instead of WARN, and the certificate is
   listed in the `warnings` of `GET /config/status` (at most 20 lines, then
   `and N more certificates whose issuance keeps failing`). There is no
   expiry warning there; the edges raise `cert_expiring` and
   `cert_expired` alarms (§6g).
6. **Activation resets the backoff.** When a zone becomes active (delegation
   check, or a dev-mode forced activation), every ACME certificate of the
   zone that wants issuance and is not in flight gets `attempts` 0 and
   `next_try` now, in the activation's own transaction (so it survives a
   restart), and the manager is nudged. Without this, a certificate that
   failed while the zone was pending would wait out its backoff.
7. **Uploaded certificates** are validated (the key matches the leaf, the
   chain is ordered, every SAN is in the zone) and are never renewed.

The ACME path has been run end to end against Pebble, a test ACME CA
(`internal/e2e/acme_pebble_test.go`, with `PLATFORM_PEBBLE` set to a Pebble
binary; skipped otherwise): dns-01 for the automatic `[apex, *.apex]`
certificate of an activated zone, http-01 for a pending zone, a failed
validation (recorded, retried with backoff, challenge withdrawn), renewal of
short-lived certificates, a CA that forgot the account (registered again),
and issuance on the staged rollout lane. With 1s stage bakes, activation to
the certificate on every edge took 3.2-3.6s, 1.1-1.2 rollouts (about 6-7
minutes at the default 2m bakes); without the challenge lane it took
6.3-12.5s, 2.1-4.2 rollouts (same machine, 2026-12-13). It has not been run against Let's Encrypt
itself, and Pebble does not check CAA records.

### 6e. Config change propagation

1. API write, then `store.Update`, which validates, dry-runs the compile,
   bumps the zone's `ContentRev` and commits revision N.
2. The store's `Watch` fires. The single publisher goroutine compiles under a
   `View`, signs the config with every `Options.SigningKeys` key (after the
   digest is final; unsigned in dev), checks its size and calls
   `Hub.Publish(cfg)`. Then it proposes the revision to the staged-rollout
   controller (`internal/rollout`, wired in `control/rollout.go`).
3. **Guard and change budget.** `rollout.CheckWithBudget` compares the new
   config with the **stable** revision's config (the last one that
   completed a rollout), never with the previous proposal: configs are full
   state, so a held change would otherwise ride in with the next write. A
   violation **holds** the candidate: no edge is served it until
   `POST /config/rollout/approve`. The rules (`rollout.DefaultLimits`; no
   flags, `control.Options.RolloutLimits` in code):
   - `emptied`: a section (or artifact) went from non-empty to empty,
     whatever its size.
   - `shrink`: a section with at least 10 items (`MinItems`) lost more than
     20% of them (`MaxShrinkPercent`). Synthesized records (each zone's
     apex SOA and NS, and ACME dns-01 TXT records) are not counted.
   - `grow`: a section's encoded size became at least 2x (`MaxGrowFactor`,
     `>=`, so an exact doubling is held) and is at least 1 MiB
     (`MinGrowBytes`), or an empty section received 1 MiB.
   - Each **generated artifact** is also judged on its own, with the same
     rules: each list (under `list_items`) and each managed ruleset (under
     `managed_rules`). Its growth counts when the new artifact has at least
     50 rows (`MinArtifactItems`) or 64 KiB (`MinArtifactBytes`), so a 60-row
     feature file that doubles is held even next to a 1,000-row list.
     Per-zone collections written by tenants through the API are judged
     only through their sections.
   - The **change budget** (`budget_shrink`, `budget_emptied`): a candidate
     is also held when it would leave a section more than 20% below the
     most items it had in the stable revisions of the last hour
     (`BudgetWindow`), or empty one that had items, or when more than 20%
     of a keyed section's members (zones, lists, tunnels, edge addresses)
     were removed within the window by name, whatever was added. Small
     steps therefore cannot add up to a large withdrawal. A budget hold
     pins the window's end, however late the budget is checked, until an
     operator approves a revision or the change is reverted; when an
     approved revision becomes stable, the history restarts from it. The
     history and the hold are saved in the rollout state file.
   - `internal`: the guard failed or the control plane cannot compare the
     change (for example the stable config is unknown after a restart):
     held, fail closed.
   - The `http_challenges` section is exempt.

   Sections: zones, records, proxied, hosts, routes, pools, origins, certs,
   http_challenges, rules, lists, list_items, managed_rules, tunnels,
   edge_addrs and total.
4. **Lanes** (`rollout.Lane`). A stage passes once it targets at least one
   live edge, every edge it targets runs the candidate, and its bake has
   elapsed with the gate holding.
   - `normal`: canary, 10%, 50%, 100%, with a 2m bake after each stage
     but the last (three bakes, at least 6m; percentages of the non-canary
     edges, rounded up; canary edges are in every stage).
   - `emergency`: the same stages with 30s bakes, for a change of cache
     purges only (and the SOA serials they bump).
   - `challenge`: the canary, then every edge, without bakes, for a
     revision that differs from the stable revision only in the control
     plane's own ACME challenge material (http-01 tokens, the TXT records
     of its dns-01 challenges, and the SOA serials they bump). The guard,
     the change budget and sticky halts do not hold it; the canary must
     still apply it with the gate holding. TXT records a tenant writes under
     `_acme-challenge` names are not challenge material and take the
     normal lane.
   - `immediate`: one 100% stage. It is the dev-mode lane
     (`-rollout-lane immediate`), and any revision whose content is the
     stable revision's completes in one immediate stage.
   - A revision with purge or challenge material **and** any other change
     takes the normal lane. `-rollout-lane` sets the default lane (normal,
     emergency or immediate); `Options.RolloutPlans` overrides a lane's
     stages.
5. **Release train.** While a candidate rolls, newer revisions wait: the
   latest is kept as `deferred` and proposed once the candidate completes
   or halts. It carries every change made meanwhile (configs are full
   state). A held candidate (no edge runs it) is superseded at once, and a
   rolling one only by content identical to the stable revision's (a
   revert). Without the train a steady stream of writes would restart the
   rollout at the canary forever. A challenge-only revision waits too.
6. **Halts.** The candidate halts, and every edge goes back to the stable
   revision, when:
   - an edge reports it rejected (`Status.Rejected`) or reverted it, or an
     edge running it reports a panic;
   - its 5xx ratio exceeds the control group's (edges on the stable
     revision) by more than 0.02 (`MaxErrorRateDelta`), once both groups
     served 200 requests (`MinRequests`); below that the comparison
     abstains;
   - a targeted edge has not applied it 2m after it was first targeted
     (`ApplyTimeout`);
   - an edge it targets stops reporting: silent edges are counted as not
     running it, so a candidate that kills the edges it reaches halts at
     the first one;
   - a targeted edge not running it reports a rejection that names no
     revision (a config it could not even decode) which differs from the
     rejection it reported when the candidate was first offered. The same
     text again cannot be told apart from an old rejection; the apply
     timeout catches that edge instead.

   `POST /config/rollout/abort` halts by hand. **Halts are sticky:** every
   later revision is held for approval with a notice of the halt, unless
   its content is the stable revision's (the change was reverted);
   revisions with the halted content itself stay halted. The notice goes
   once a later revision completes.
7. **Serving targets.** The Hub retains up to 16 configs of the current
   epoch (the latest ones, always including the stable and candidate
   revisions). It serves each edge its target.
   `HubOptions.Target` (wired to `Service.RolloutTarget` by the composition
   root) names the target: the candidate for edges in a passed or current
   stage, else the stable revision. It returns 0 (hold: the edge keeps what
   it runs) while nothing is approved, and never falls back to the latest
   revision. A target may be older than what the edge runs (after a halt).
   `Hub.Retarget` wakes the long-polls when targets move. In-process edges
   use `Hub.SourceFor(edgeID)`; `Hub` itself still serves the latest
   revision. Without the Target hook, every edge gets the latest revision,
   and `rollout.enforced` is false.
8. The edge runs `Load`. If the digest is unchanged, it just records the new
   revision. Otherwise it builds a new snapshot and swaps it in atomically,
   then reconciles health checks, writes the LKG file and reports the applied
   revision. The rollout loop reads the reports every `-rollout-tick` (2s),
   and sooner when woken: after each publish, approve or abort, and, while
   a candidate rolls in a lane without bakes, whenever the Hub sees an edge
   report (at most one run per 100ms).
9. `GET /api/v1/config/status?wait_rev=N` blocks until every live edge has
   applied revision N. Tests use it. With staging, that takes the whole
   rollout, and never ends for a held revision.

**Restart safety.** The rollout controller lives in memory; its state is
saved in `-rollout-state-file` (default: the store file plus `.rollout`,
mode 0600): the stable revision and its config, a halt, and the change
budget's history and hold. Approvals are not saved: a candidate approved
before a restart is held again. At start (lanes other than immediate) every
edge is held for one report round (`-rollout-seed-wait`, 30s, at most 10m;
longer if no edge has reported), then the stable revision is decided from
what the live edges report:
- The saved stable revision is trusted (its config re-signed with the
  current keys and published) unless most live edges of this epoch run
  newer revisions, which means the file is stale.
- Otherwise, if every live edge runs the same revision of this epoch, that
  one. If they run different ones, the stable revision is unknown and the
  next candidate is held for approval.
- If every live edge runs a revision of another store epoch, the store was
  reset: the latest revision completes at once.
- **Seed hold.** If no live edge runs a revision of this epoch (a first
  deployment, new edges) or some run revisions beyond the store's latest (a
  store restored from a backup), nothing tells what the fleet runs: every
  edge stays held, `GET /config/rollout` shows `seed_hold` with the reason,
  and the log says `rollout: SEED HOLD`. Approving the latest revision
  (`POST /config/rollout/approve {"rev":N}`) sends it to every edge at
  once. A first deployment without a state file needs that approval.

**Endpoints** (`GET /config/rollout` and `POST /config/preview` need the
read permission; approve and abort need the rollout permission, held by
the approver and admin roles, §7):

- `GET /config/rollout`: the state (`phase` idle, held, rolling, complete or
  halted; `candidate`, `stable`, `lane`, `stage`, `held` violations,
  `halt`, `deferred`, `seeding`, `seed_hold`, `restored`, `budget`), plus
  each edge's target and applied revision.
- `POST /config/rollout/approve {"rev":N}`: 409 `rollout_conflict` unless N
  is the held candidate (or, under a seed hold, the latest revision).
- `POST /config/rollout/abort` (optionally `{"rev":N}`): 409 unless a
  candidate is held or rolling.
- `POST /config/preview`: compiles without publishing. It returns
  `stats_stable`, `stats_next`, `violations` (guard and budget), `lane` and
  `budget`.

`GET /config/status` includes `rollout`.

### 6f. Fleet

Nodes are desired state (`model.Node`, kind `nodes`). An edge's node ID is
also its edge ID. The control-plane side lives in `control/fleet*.go`. The
wire protocol lives in `configsync`, so edges never import `control` or
`model`. Scaling foundations are in `fleet`.

1. **Enrollment (C3).** An admin creates a join token with
   `POST /api/v1/join_tokens {description, ttl (default 1h, max 7d),
   max_uses (default 1, max 1000), defaults}`.
   - The plaintext `jt_<id>.<secret>` is shown once. Only the secret's
     SHA-256 is stored.
   - The edge calls `configsync.Enroll`, which sends
     `POST /edge/v1/enroll {join_token, name, region, provider, cell, addrs,
     labels, version}`.
   - The control plane checks the secret in constant time, then checks
     expiry and the use count. It increments the use count in the same
     transaction that creates the node, which starts `active`.
     - Placement left empty in the request comes from the token's defaults.
     - The cohort comes only from the token (later from `PATCH`), never from
       the request. With the Hub's `Cohort` hook wired to `svc.NodeCohort`,
       this registry cohort replaces the one edges report in `Hub.Edges`,
       which the rollout reads, so an edge cannot put itself in the canary
       cohort. Without the hook, edges report their cohort themselves.
     - Addresses must be servable to clients: unspecified, loopback,
       link-local (incl. 169.254.169.254), multicast and broadcast
       addresses are refused. Private ranges are allowed.
   - Every token refusal is the same 401, so the endpoint is no oracle.
     Validation errors (422) and a taken name (409) are reported only to a
     caller holding a valid token, and do not use up the token.
   - Attempts are limited to 10 per minute per client address, or per /64
     for IPv6. The table holds at most 10k addresses; when it is full, new
     addresses are refused (fail closed).
2. **Identity.** The answer is an `Identity {node_id, token, issued_at,
   expires_at}`. The edge stores it with `SaveIdentity` (atomic, mode 0600).
   - The node token is 32 random bytes, and only its SHA-256 is stored. It
     lives `-node-token-ttl` (default 720h, 30 days).
   - **Rotation.** Edges rotate at half-life (`RotateAfter`) plus a random
     part of a tenth of the time left, with `configsync.Rotate`, which
     calls `POST /edge/v1/rotate {edge_id, request_id}` with the current
     token as bearer. Before sending, the edge draws a request ID (32
     random bytes, base64url, 43 characters) and saves it in its identity
     file as `rotate_request_id`; it resends the same ID on every retry,
     also after a restart, and a saved pending ID makes the rotation due at
     once. The edge keeps its previous token and the pending ID until it
     has saved the new identity; failures are retried with full-jitter
     backoff from 30s to 30m.
   - **Grace window.** The previous token keeps working until the new token
     is first used (any authorized poll, report, feed fetch or rotation),
     or for at most `-node-token-rotate-grace` (default 24h, never past the
     previous token's own expiry), whichever comes first. A rotation that
     presents the previous token within the window is a retry of a lost
     answer: with the same request ID it gets the same identity and changes
     nothing. The new token is an HMAC derived from the previous token, the
     node ID, a random seed and the request ID, so the store holds only
     digests and the seed (`node_token_rotations` records, which survive a
     restart). A retry with a wrong or missing request ID, when the
     rotation had one, gets the same 401 as any refusal, changes nothing,
     and is logged at WARN ("the previous token may have been stolen"). A
     `request_id` over 128 bytes gets 422. Rotations and retries are
     limited to 10 per minute per node (429).
   - **What a thief can do.** Someone holding a stolen previous token can
     poll within the window (normally until the edge's next poll, seconds;
     up to the grace while the answer stays lost), but cannot start a
     rotation (only the current token can) and cannot fetch the new token:
     that takes the request ID, which leaves the edge only inside the
     rotation request. An edge too old to send a request ID is answered
     unbound, as before, with a WARN line: then whoever presents the
     previous token within the window gets the node's live identity.
   - Admins re-provision with `POST /api/v1/nodes/{id}/rotate_token`, which
     issues a fresh token (no request ID) and ends any grace window.
     Disabling or deleting the node ends it too, and revokes what a thief
     obtained.
   - The Hub authenticates poll and feed requests per edge through
     `HubOptions.Authorize = svc.Authorize`. Behind it is an in-memory index
     of node ID → token digest and expiry. It is rebuilt from the store at
     start and on every publish, and patched on every node write. Full
     loads are serialized with node writes, and concurrent first loads
     (edges reconnecting after a restart) share one read. Lookups compare
     in constant time.
   - Disabling or deleting a node revokes its token immediately. A held
     poll or feed request is authorized again before it is answered, so a
     node revoked while waiting gets 401, not the config its revocation
     published. Re-enabling a node needs a new token.
   - Without `Authorize`, the shared `EdgeToken` mode still works (dev and
     simple deployments).
   - An expired identity blocks config fetch and reporting, never serving.
3. **Drain and steering inputs.** The publisher compiles
   `Platform.EdgeAddrs` from two sources, sorted by IP:
   - the static platform addresses;
   - one entry per address of every `active` node, carrying `NodeID`,
     `Region` and `Weight`.

   Drain (`POST /nodes/{id}/drain`, and `undrain`) is desired state. It
   travels through the normal staged snapshot pipeline:
   - The node keeps serving and fetching config, but its addresses leave
     steering answers. This makes scale-in make-before-break.
   - **Floor:** if no active node and no static address covers an address
     family (IPv4 or IPv6), the addresses that draining nodes have in that
     family stay in the answers. `ConfigStatus.warnings` reports this.
     Steering answers therefore never become empty while any non-disabled
     node has addresses.
   - Disabled nodes are always excluded, and drain and undrain refuse them.
4. **Health feed (C4).** Every `FeedInterval` (default 5s) the fleet loop
   publishes `Feed.Down`: the nodes with addresses whose edge the Hub does
   not see as live, whatever their state. Down only masks addresses, so a
   dead node stays masked when it is drained, disabled or deleted, on edges
   whose config still has it.
   - Edges fetch it through `POST /edge/v1/feed`, using `Hub.NextFeed` or
     `HTTPSource.NextFeed`, outside the staged rollout.
   - Grace periods: nothing at all is published during the first
     `LiveWindow` (90s) after the control plane starts, so edges keep their
     last feed (and its down list) rather than take a newer one from a
     control plane that has not heard from anyone yet. No node is marked
     down during the first `LiveWindow` after it enrolls.
   - At most max(1, ⌈34%⌉) of the *steered* nodes (active nodes, and
     draining nodes kept by the floor) are *added* to `Down` per minute.
     Nodes outside steering answers are added at once, since masking them
     withdraws no capacity.
   - A node seen live again leaves `Down` at once. A node deleted (or
     stripped of its addresses) while down stays listed until every live
     edge has applied a revision without it. The list is bounded by
     `MaxEdges`; such leftovers give way first.
   - After a restart the down list is rebuilt from what the new control
     plane observes, at the add rate above.
   - The feed is republished (`Seq`+1) on every change and at least every
     60s as a heartbeat, with `MaxStale` 5m. Edges can therefore tell a
     fresh feed from a stale one.
   - Edges enforce the floors on their side (§6b): at most 50% of a
     family's addresses withheld, at least min(2, total) kept, an all-down
     feed ignored, and a stale feed ignored. A wrong feed therefore cannot
     withdraw more than half of the capacity a name is answered with.
5. **Scaling (C11, dry run only).** `fleet.Provider` adapters implement
   list, create and destroy.
   - `StaticProvider` covers manually managed fleets.
   - `ExecProvider` runs any cloud CLI with JSON on stdin and stdout. It
     uses no shell, a timeout, and at most 1 MiB of output. The command
     runs in its own process group, which a timeout kills whole; a timeout
     still does not prove that nothing happened. Error messages carry a
     1 KiB stderr excerpt, cut only after the bootstrap payload and
     anything shaped like a join token have been redacted.
   - `fleet.Plan` is a pure function. It creates the shortfall per
     (provider, region) target. It drains, rather than destroys, any
     instance whose node is active. It destroys draining nodes' instances
     first, then pending ones, then the newest.
   - A running instance that matches no node (by the `instance_id` label or
     a shared address) is never removed, since it cannot be drained first;
     the plan reports it as held and takes the next candidate.
   - Plans are bounded by `Guards`: at most `MaxActions` actions,
     `MaxDestroyPercent` per group and `KeepMinPerRegion`. An empty target
     list plans nothing.
   - `GET /api/v1/fleet/plan` shows the plan. Plans are not executed yet. A
     reconcile loop will execute them behind a flag once the dry run has
     been exercised.

### 6g. Config sync, reports, alarms and analytics

**Fetching config.** An edge long-polls `POST /edge/v1/poll` through
`configsync.HTTPSource` (in-process edges use the Hub directly; standalone
edges can watch a file).
- Failures are retried with full-jitter backoff (`configsync.Backoff`):
  retry n waits a random delay in [d/10, d], d = 1s·2^(n-1) capped at 30s.
  Edges that lost a control plane together therefore do not come back in
  the same instant (replay R7). Enrollment retries the same way. A
  response from the control plane restarts the failure count; for the
  health feed, any contact does (`FeedContactReporter`).
- A config received in full that cannot be decoded (an unsupported schema,
  a corrupt or truncated encoding, a digest mismatch, a content type that
  is not a config) is a `configsync.RejectError`: the edge keeps serving
  what it runs and reports `Status.Rejected` (the version the envelope or
  the response headers claim) and `Status.Error`. Transport errors, HTTP
  errors and bodies cut short are not rejections; they are retried.
- `configsync.FileSource` (`platform edge -config-file`) checks the file
  every second. A file that cannot be read or decoded is skipped (the last
  good config keeps serving); if it is still the same file at the next
  check (not a file being written), it is reported once as a rejection.
  The source reports contact on every check that finds a good config, so
  an edge raises `stale` once the file has been bad or missing for longer
  than `MaxStale`.
- The `stale` alarm is raised when the source has not confirmed the config
  for longer than `MaxStale` (edge default 15m; a config's own `MaxStale`
  takes precedence).
- The edge's private HTTP transports (for config, enrollment and rotation)
  are closed when it stops.

**Reports (C2).** Every 15s (`ReportInterval`) the edge sends
`POST /edge/v1/report` with its `configsync.Status`: applied and rejected
versions, gate counters since the applied revision, unhealthy origins,
connected tunnels, alarms, the telemetry summary of the interval (C5, at
most 64 KiB) and `summary_dropped`, the count of summaries it dropped for
size since it started (drops are counted, never silent). The first
periodic report comes at a random point of the first interval, so a fleet
started together does not report together. A state change (swap, revert,
rejection) is reported at once. At shutdown, a report in flight gets up to
2s to finish and a final report follows; no new periodic report starts.

**Alarms** (`Status.Alarms`, also on the admin `/status`; alarms never stop
serving):

| Alarm | Raised when |
|---|---|
| `stale` | the source has not confirmed the config for longer than `MaxStale` |
| `load_warnings` | the live config loaded with module warnings (degradations that did not reject it) |
| `watchdog_no_fallback` | the watchdog judged a revision faulty but has no last good config to revert to |
| `lkg_write_failed` | the last-known-good file could not be written |
| `reverted_write_failed` | the list of reverted revisions could not be saved, so a restart could re-apply one |
| `cert_expiring:<id>` | a name stops being covered by a valid certificate within the lead: max(7 days, min(25% of that certificate's validity, 30 days)), inclusive |
| `cert_expired:<id>` | no certificate of a name is valid, and a handshake serves this one as a last resort |
| `zone_throttled:<zone_id>` | the zone's policy CPU share has been failing its phases for a minute, without a pause of 10s; clears after 10s without one; at most 16 zones named |
| `dns_rrl_active` | DNS response rate limiting has been limiting responses for a minute, without a pause over 10s (a reflection attack, a random-subdomain flood, or a large resolver over its budget); clears a minute after the last limited response (§6b) |
| `conn_limited:<listener>` | the listener (`http`, `https` or `tunnel`) refused connections in every second of the last minute (gaps of at most 2s; a wait at the global cap counts throughout); clears after a minute without a refusal; at most 3 (§6h) |
| `admin_plaintext` | the admin listener serves plain HTTP on a non-loopback address without `-admin-insecure-plaintext` (§6h) |

**Edge metrics** (admin `/metrics`, Prometheus text): config (`edge_config_rev`,
`edge_config_age_seconds`, `edge_last_contact_age_seconds`, `edge_alarms`,
`edge_config_warnings`, `edge_ready`, `edge_watchdog_state`,
`edge_rejects_total`, `edge_reverts_total`, `edge_report_errors_total`,
`edge_summary_dropped_total`, `edge_status_truncated_total`), proxy
(`edge_proxy_*`, including `edge_proxy_origin_forbidden_total`), security
(`edge_security_*`, including `edge_security_budget_exceeded_total`,
`edge_security_zone_throttled_total`, `edge_security_limit_fail_closed_total`,
`edge_security_zone_cpu_seconds_total` and the gauge
`edge_security_zones_throttled`), cache (`edge_cache_*`), DNS and steering
(`edge_dns_*`, §6b), tunnels and origin health. The connection guard
(§6h) adds:

| Metric | Type | Labels |
|---|---|---|
| `edge_conns_open` | gauge | none: open connections of the HTTP and HTTPS listeners |
| `edge_conn_refused_total` | counter | `listener` (`http`, `https`, `tunnel`) and `reason`: `per_ip`, `per_prefix` and `global` for http and https; `preauth_global`, `preauth_per_ip` and `preauth_per_prefix` for tunnel (9 series used, at most 16) |
| `edge_response_write_timeouts_total` | counter | none: responses failed by the write-idle timeout (not the server's own final flush, below) |
| `edge_http2_errors_total` | counter | `type`: one of 33 net/http error names (such as `over_max_streams`, `too_many_early_resets`, `stream_idle`; since Go 1.27 also `bodyless_content_length` and `duplicate_content_length`, request smuggling shapes, `trailers_too_large` and `unparsable_priority_update`, and since Go 1.26 `userinfo_in_authority`), `frame` for malformed frames, or `other` (at most 41 series) |

DNS defenses (§6b) add `edge_dns_rrl_dropped_total`,
`edge_dns_rrl_slipped_total`, `edge_dns_udp_shed_total` (counters, no
labels) and `edge_dns_cookies_total{result}` (`valid`, `invalid`, `new`,
`malformed`; all four at 0 from start, absent with cookies off).

**Summaries and analytics.** The Hub queues each edge's telemetry summaries
for one reader, the analytics collector: up to 4 per edge besides the
newest, and at most 32 MiB in all, oldest evicted first. Every
`-analytics-interval` (default 5s, at most 15s) the collector folds every
summary that arrived since its last pass into a rolling window
(`-analytics-window`, default 60m, at most 3h). Evicted summaries are
counted (`ingestion.hub_evicted`) and show up as gaps and partial results.
`GET /api/v1/analytics` and `GET /api/v1/zones/{zone_id}/analytics` serve
it (§7).

### 6h. Connection guard, tunnel pre-auth and the admin listener

The edge bounds what one client can hold (`internal/edge/connguard`,
wired in `internal/edge/connguard_wiring.go`; `edge.Options.MaxConns` and
the fields after it; the flags of `platform edge`). At start it logs the
effective limits once: INFO `connection limits` with `max_conns`,
`max_conns_per_ip`, `max_conns_per_ipv6_48`, `conn_limit_exempt` (a
count), `response_write_idle_timeout`, `http2_max_streams`,
`tunnel_preauth_max`, `tunnel_preauth_per_ip` and
`tunnel_preauth_per_ipv6_48` (negative: no cap). Flag value 0 means no cap
or off (`-max-conns`, `-max-conns-per-ip`,
`-response-write-idle-timeout`); in `edge.Options` and
`assemble.EdgeConfig`, zero means the default and a negative value off.

**Visitor connections** (HTTP and HTTPS):

```
TCP accept -> connguard.Limiter (one count for both listeners) -> [https: TLS, ALPN h2, http/1.1]
  -> http.Server (HTTP2Config) -> connguard.WriteIdle -> request body idle timeout -> handler (§6c)
```

- **Per-client caps.** After the inner Accept returns, the client key is
  the IPv4 address (/32) or the IPv6 /64. A key at `MaxConnsPerIP` (512)
  is refused with reason `per_ip`; a key under its cap whose IPv6 /48
  already holds 4 times that (2048) with reason `per_prefix`. IPv4 has no
  aggregate. A refused connection is reset (SO_LINGER 0, so an RST) and
  Accept goes on with the next one. Prefixes in `ConnLimitExempt` (at
  most 1000) skip both caps (D19).
- **Global cap.** At `MaxConns` (32768) Accept holds: it accepts nothing
  until a slot frees, and new connections wait in the kernel's listen
  backlog (D20). Each wait counts once as a `global` refusal, and as
  refusing throughout for the alarm.
- **Pressure.** From ceil(0.9 × MaxConns) open connections (29,492 by
  default) the visitor servers turn keep-alives off
  (`SetKeepAlivesEnabled(false)`: `Connection: close`, idle HTTP/1
  connections closed), and back on below ceil(0.8 × MaxConns) (26,215).
  One goroutine applies the switch, a few milliseconds after the
  crossing. While under pressure the guard also closes, every second, the
  visitor connections that have had no request in flight for 1s (tracked
  through `http.Server.ConnState`). That covers HTTP/2 connections, which
  `SetKeepAlivesEnabled` does not close (Go issue 26303), and new HTTP/2
  connections that never open a stream, which would otherwise hold a slot
  for the 120s idle timeout. It closes the TCP connection under TLS
  without a GOAWAY, so a request arriving at that instant fails. Logs:
  WARN `visitor connections near the cap; keep-alives off` and INFO
  `visitor connections below low water; keep-alives on`.
- **HTTP/2** (`http.Server.HTTP2` on both visitor servers; cleartext h2c
  is not enabled, so only HTTPS uses it): at most `HTTP2MaxStreams` (100,
  1 to 1000) concurrent streams per connection; a PING after 60s without a
  frame and 15s for its answer; a connection to which no byte could be
  written for 30s, with data waiting, is closed; protocol errors are
  counted in `edge_http2_errors_total{type}`.
- **Write-idle timeout** (`connguard.WriteIdle`, the outermost handler;
  `ResponseWriteIdleTimeout`, 60s; D21). Each write and flush of a
  response is armed with a write deadline of now+d through
  `http.ResponseController` and disarmed after. Writes are cut into
  16 KiB pieces, each armed apart, so a slow but steady reader is never
  cut, and the time between writes (SSE, long polls) is never counted. A
  write that fails after its deadline counts once per request in
  `edge_response_write_timeouts_total`: on HTTP/1 the connection is
  closed, on HTTP/2 the stream is reset (RST_STREAM INTERNAL_ERROR), and
  the origin request is cancelled through the request context. WebSockets
  (hijacked connections) never get a deadline. After the handler returns:
  - HTTP/1 arms one last deadline for net/http's final flush.
  - HTTP/2, with bytes not yet flushed: when the handler set
    Content-Length or the headers already went out, WriteIdle flushes the
    rest itself under the deadline (one extra empty DATA frame then
    carries END_STREAM); otherwise (a small response that net/http gives a
    Content-Length) it only arms the stream's write timer, so a stalled
    final flush resets the stream after d. The stream is never touched
    after the handler returns.
  - Stalls of the server's own final flush (HTTP/1, and the second
    HTTP/2 case) are not counted in the metric.

  A slow-reading leader of a collapsed cache fill no longer holds its
  followers: its write fails after d, which abandons the fill, and the
  followers fetch again.
- **Refusal log.** A client refused over a per-client cap is logged at
  WARN `connection refused: client over its connection cap; exempt its
  prefix (ConnLimitExempt, -conn-limit-exempt) if it is a NAT or a load
  balancer`, with `listener`, `reason`, `client` (the /32, /64 or /48) and
  `limit`: each client at most once a minute and at most 16 a minute, then
  one WARN `more clients refused over their connection caps this minute;
  not logged until the next`. Global refusals are not logged per client.

**Tunnel pre-auth.** The tunnel registry admits each accepted connection
before its TLS handshake:

1. The key is the IPv4 address or the IPv6 /64. Addresses in
   `ConnLimitExempt` skip steps 2 and 3.
2. Per key, fewer than `TunnelPreAuthPerIP` (4) connections in their
   handshake, else reset (`preauth_per_ip`).
3. Per IPv6 /48, fewer than 4 times that (16), else reset
   (`preauth_per_prefix`).
4. One of `TunnelPreAuthMax` (256) slots, taken without waiting, else
   reset (`preauth_global`).

The TLS handshake and the hello must finish within 5s (`PreAuthTimeout`;
10s before, as `HandshakeTimeout`, now a deprecated alias); the slot is
freed when the handshake ends, either way. Refused connections are reset
at once instead of queueing in the backlog. Refusals feed
`edge_conn_refused_total{listener="tunnel"}`, `conn_limited:tunnel` and
the refusal log. Measured: a real connector attached in about 6ms during
a flood of 300 idle connections from 1 or from 30 addresses (the old
registry did not attach within 2s). `TunnelPreAuthMax` still bounds what
many addresses hold together (§11, known limitations).

**Admin listener.** With `-admin-cert-file` and `-admin-key-file`
(`Options.AdminTLS`) it serves TLS 1.2 or later; a plain-HTTP client gets
Go's 400 `Client sent an HTTP request to an HTTPS server.`. Without TLS on
a non-loopback address (wildcards included) the edge logs a WARN once
(`admin listener serves plain HTTP on a non-loopback address: ...`) and
raises `admin_plaintext` while serving, unless `-admin-insecure-plaintext`
(`AdminInsecurePlaintext`: a TLS proxy in front) acknowledges it, which
leaves one INFO line. A loopback bind (127.0.0.0/8, ::1) never alarms
(D29).
The admin listener has no connection limiter, no write-idle timeout and
no idle sweep; `/livez`, `/readyz` and `/metrics` stay open, `/status` and
`/debug/*` need the admin token.

---

## 7. Control-plane REST API (`/api/v1`)

```
POST   /zones                               {name, settings?} -> 201
GET    /zones                               GET|DELETE /zones/{zone_id}
PATCH  /zones/{zone_id}/settings
POST   /zones/{zone_id}/activation_check    POST /zones/{zone_id}/activate (dev)
GET|POST             /zones/{zone_id}/dns_records
GET|PUT|PATCH|DELETE /zones/{zone_id}/dns_records/{record_id}
GET|POST             /zones/{zone_id}/routes
GET|PUT|DELETE       /zones/{zone_id}/routes/{route_id}
GET|POST             /pools
GET|PUT|DELETE       /pools/{pool_id}
GET                  /pools/{pool_id}/health
GET|POST             /zones/{zone_id}/certificates
GET|DELETE           /zones/{zone_id}/certificates/{cert_id}
POST                 /zones/{zone_id}/certificates/{cert_id}/renew
GET                  /dev_ca                       the dev CA certificate (PEM); 404 not_configured without -dev-ca
GET    /config/status?wait_rev=N&timeout=30s
GET    /config/rollout                     POST /config/rollout/approve {"rev":N}
POST   /config/rollout/abort {"rev":N}?    POST /config/preview
GET|POST             /join_tokens          GET|DELETE /join_tokens/{token_id}
GET                  /nodes                GET|PATCH|DELETE /nodes/{node_id}
POST                 /nodes/{node_id}/drain | undrain | rotate_token
GET                  /fleet/feed           GET /fleet/plan
GET                  /analytics?since=15m&until=0m&step=1m
GET                  /zones/{zone_id}/analytics?since=15m&step=1m
GET    /healthz                            at the root, not under /api/v1; no auth
```

Edge-facing endpoints (outside `/api/v1`, mounted by the Hub's handler):
`POST /edge/v1/poll` (long-poll; body `{edge_id, have, status, wait_ms}`),
`POST /edge/v1/report`, `POST /edge/v1/feed`, `POST /edge/v1/enroll`
(join token in the body) and `POST /edge/v1/rotate` (§6f). All but enroll
take the node token (or, except rotate, the shared edge token) as bearer;
rotate takes only the node's current token, or its previous one within
the grace window (§6f).

**Conventions:**

- A single object is returned bare. Lists return
  `{"items":[...],"next_cursor":""}`.
- Errors return `{"error":{"code","message","details":[{field,message}]}}`.
- Status codes:

  | Code | Meaning |
  |---|---|
  | 201 | created |
  | 204 | deleted |
  | 400 | malformed request (`bad_request`), including an invalid query parameter |
  | 401 | `unauthorized`: a missing or unknown token; `token_expired`: an expired token |
  | 403 | `forbidden`: a token whose role or zones do not allow the route (before the handler runs, the same answer whether the object exists or not), `activate` outside dev mode, `activation_check` without a delegation resolver |
  | 404 | not found (`not_found`), or a feature not configured (`not_configured`) |
  | 405 | method not allowed, with an `Allow` header |
  | 409 | `already_exists` (or overlaps), `in_use`, `rollout_conflict` |
  | 412 | `If-Match` failed |
  | 413 | `too_large`: request body over its bound (1 MiB for most writes) |
  | 422 | validation failed |
  | 429 | `rate_limited` (enrollment, rotation) |
  | 502 | `config_rejected`: `wait_rev` saw an edge reject the revision |
  | 503 | `canceled`: the request was canceled (e.g. at shutdown); `unavailable`: no control service configured; `audit_unavailable`: the audit log cannot be written, so the change was refused and nothing changed |
  | 504 | `timeout`: `wait_rev` timed out |

- `ETag` carries the object Version. Every write returns `X-Config-Revision`.
- **Auth:** bearer tokens with a role and optionally zones, compared in
  constant time; every route is checked against one permission table, and
  every change is written to a hash-chained audit log before it runs (see
  "Authorization and the audit log" below). Edges use a separate token:
  their node token, or the shared `-edge-token-file` token.

**Config status** (`GET /config/status`): `epoch`, `store_rev`,
`published_rev`, `digest`, `last_error`, `edges` (each edge's applied
revision and liveness), `rollout` (§6e) and `warnings`:
the steering floor notice (§6f), the certificate manager's failing
issuances (§6d), or `certificate issuance status unavailable: <err>` when
the store cannot be read, and one line per zone of the published config
on `ssl_mode` full with a route to a pool holding a non-tunnel origin:
`zone <name>: ssl_mode full does not verify the origin certificate
(origin_unverified)`, in name order, at most 20, then `... and N more
zones (origin_unverified)`. These lines follow the published config, so
they change only when a revision is published. It carries no per-edge
telemetry summary.
`?wait_rev=N` waits until every live edge has applied N (`timeout` default
30s, at most 60s; 504 `timeout`, 502 `config_rejected`).

**Pools and the origin dial policy.** Pool writes judge each origin IP
with the same classes as the edges' dial policy (§6c), mirrored by
`platform control` flags of the same names (`-origin-allow-loopback`,
`-origin-allow-private`, `-origin-allow-cidr`, `-origin-deny-cidr`):
- an address no edge would ever dial (link-local, metadata, unspecified,
  multicast and the like, unless `-origin-allow-cidr` covers it) is 422
  `validation_failed` on `origins[i].address`;
- a loopback or private address that the control plane's flags do not
  allow is saved, with `warnings`
  `[{kind: origin_loopback|origin_private, field, address, edge_option, message}]`
  naming the edge flag that would allow it; requests routed to it fail
  with 502 `origin_forbidden` on edges without that flag.

Hostnames and `tunnel:<id>` origins are not checked at save time; the
edges judge hostnames after resolving them. `platform dev` allows loopback
and private origins.

**Pool origin CA** (`origin_ca_pem`, §6c). A PEM bundle of 1 to 20
certificates (`model.MaxOriginCACerts`), at most 65,536 bytes
(`model.MaxOriginCABytes`), `CERTIFICATE` blocks only, without PEM
headers, nothing but whitespace between blocks, each an X.509
certificate; stored trimmed with one trailing newline (empty: none).
Expiry and CA-ness are not checked. A refused bundle is 422
`validation_failed` on `origin_ca_pem` with a message starting
`invalid_origin_ca: ` (for example `block 1: PEM type "PRIVATE KEY" is
not allowed (only CERTIFICATE)`); the bundle text is never quoted. Pool
create and update (POST, PUT) answer the warning
`{kind: origin_ca_unused, field: origin_ca_pem, message}` (GET of a pool
and the pool list do not carry it) while no enabled
route of a zone on strict targets the pool (a new pool always has it):
proxied requests do not use the bundle then, but the pool's verifying
https health checks already do.

**Zone warnings.** `GET /zones/{zone_id}` and `PATCH
/zones/{zone_id}/settings` add, for a zone on `ssl_mode` full,
`"warnings":[{"kind":"origin_unverified","field":"settings.ssl_mode","message":...}]`
(full encrypts to the origin but does not verify its certificate; use
strict, with the pool's `origin_ca_pem` for a private CA). The key is
absent otherwise, and on zone create and zone list.

**Analytics** (`GET /analytics`, `GET /zones/{zone_id}/analytics`, the
read permission): platform totals, per-minute series, and top zones,
hosts, paths and client IPs (per zone: its top hosts and paths), from the
collector's
window (§6g). `since` (default 15m, at most the window) and `until`
(default 0m) are whole minutes before now; `step` is 1m (default), 5m or
15m and must divide `since - until`. A bad parameter is 400; an unknown
zone 404. Results carry `window`, `partial` (a summary was truncated, a
minute is still open, or ingestion dropped data), `edges_reporting` and,
for the platform, the `ingestion` counters (`passes`, `summaries`,
`duplicates`, `late`, `future`, `schema_rejected`, `malformed`,
`oversize`, `sketch_errors`, `gaps`, `hub_evicted`, ...).

### Authorization and the audit log

**Tokens.** `Authorization: Bearer <token>`. The control plane accepts
every legacy admin token (`api.Options.Tokens`, or a legacy
`-admin-token-file`) and every token of the v2 token files
(`api.TokenStore`), together; a token is compared as a SHA-256 digest, in
constant time, against all of them. Each `-admin-token-file` is legacy or
v2, chosen by its first line that is neither blank nor a `#` comment (a
leading UTF-8 byte order mark is ignored):

- **Legacy** (that line does not start with `{`): the whole file, trimmed,
  is one admin token named `token:<i>` (`i`, the file's index among the
  flags). It is one line of at most 4096 bytes of printable ASCII without
  spaces, quotes, braces or brackets; anything else is an error (`a legacy
  token is printable ASCII without spaces, quotes, braces or brackets; is
  this a damaged v2 file? ...`), so a damaged v2 file never becomes an
  admin token whose secret is the file's text (D25). A token under 32
  characters is warned about at every load. Blank lines around the token
  are allowed, comments are not: a `#` line next to the token is an error
  (`a legacy token file holds one line ...`), and a token that starts with
  `#` makes the file read as comments only, a file with no token.
- **v2** (that line starts with `{`): one JSON object per line, unknown
  fields rejected, `{"name","sha256","role","zones","expires"}`. `name`:
  1-64 characters of `[a-z0-9._-]`, unique across the files. `sha256`: the
  64 lowercase hex digits of SHA-256(token), unique across the files.
  `role`: viewer, editor, operator, approver or admin. `zones`: viewer and
  editor only, at most 100 zone IDs without duplicates, required for an
  editor; a present but empty list is an error for every role (an empty
  selector never means all). `expires`: optional, RFC 3339. Errors name
  the file and the line, never its content. A file of only comments holds
  no token, which revokes the tokens it held.
- At start the files must hold at least one token. A reload may leave
  none (every line removed, every file deleted): it is accepted with WARN
  `admin tokens reloaded: the token files hold no token; ...`, every API
  call then gets 401, and the next start fails until a file holds a
  token. A file is at most 1 MiB, and the files hold at most 1000 tokens
  together.

**Roles** (`api.Role.Allows`) grant permissions; zone scope is checked
apart:

| Role | read | zone_write | global_write | rollout | fleet |
|---|---|---|---|---|---|
| viewer | yes (only its zones when it has zones) | | | | |
| editor | its zones | its zones | | | |
| operator | yes | every zone | yes | | |
| approver | yes | | | yes | |
| admin | yes | yes | yes | yes | yes, and routes missing from the table |

**The permission table** (`routePermissions` in `internal/api/auth.go`):
76 entries keyed `METHOD PATTERN` exactly as registered, each naming the
permission and the path parameter of its zone; HEAD follows GET. The
route registration looks each route up and wraps it with the check, so no
route is served without one; a route missing from the table needs admin
and is logged at WARN `route missing from the permission table: only
admin tokens may call it` (D24). `TestRoutePermissionTableComplete` fails
on an unmapped route and on an entry that is not registered.

- **read:** the zone reads (the zone, records, routes, certificates,
  rulesets, access, service tokens, zone analytics) and `POST
  .../rulesets/{phase}` (it serves only `rulesets/test`, which changes
  nothing); the global reads (pools and their health, lists, tunnels,
  managed rulesets, `dev_ca`, analytics, config status and rollout) and
  `POST /config/preview` (it compiles and publishes nothing); `GET /zones`.
- **zone_write:** zone settings, `activation_check` and `activate`,
  records, routes, certificates (create, delete, renew), ruleset PUT and
  DELETE, access, service tokens (create, delete, rotate), cache purges.
- **global_write:** creating and deleting zones, pools, lists and their
  items, tunnels and `rotate_secret`.
- **rollout:** `POST /config/rollout/approve` and `/abort`.
- **fleet:** join tokens, nodes (with drain, undrain and `rotate_token`),
  `GET /fleet/feed` and `GET /fleet/plan`.

**Zone scope.** A token limited to zones (a viewer with zones, every
editor) may call only the routes whose `{zone_id}` is one of its zones,
plus `GET /zones`, which then lists its zones only. Every other route
answers 403, global reads included, because they reveal other tenants.

**Answers.** 401 `unauthorized` with `WWW-Authenticate: Bearer
realm="api"` for a missing or unknown token; 401 `token_expired` with
`WWW-Authenticate: Bearer realm="api", error="invalid_token"` from the
instant `expires` is reached; 403 `forbidden` (`this token is not allowed
to do this`) before the handler runs, with the same body whether the
object exists or not. `X-Request-ID` (16 hex characters) is set on
audited calls, on 401 and 403 answers, and on `/edge/v1/enroll` and
`/edge/v1/rotate`, when the control plane has an audit log (always in
`platform control`; never in `platform dev`, whose access log then has
an empty `request_id`); reads get none. The access log line (`http
request`, component `api`) adds `principal` (the token name, `token:<i>`,
`join:<id>` or `node:<id>`), `role` and `request_id`. Expiry: WARN `admin
token expires soon; issue a new one (platform token new)` within 7 days,
at most once per 24h per token name, at load, on use and at each poll;
afterwards WARN `admin token has expired; remove it from its file`.

**Reload.** Every `-admin-token-reload` (5s; 0: never) the files'
modification times and sizes are checked. On a change every file is
parsed again and the token set swapped atomically: INFO `admin tokens
reloaded` (`tokens`, `per_role`) and an audit `token_reload` entry. A
reload is all or nothing: a parse or read error in any file keeps the
previous set of all files, including tokens just removed from another
file: ERROR `admin token reload failed; the previous tokens stay in use`
and an audit `token_reload_failed` entry, once per attempt. The next
attempt comes when a file changes again, so a revocation takes effect
only once every file parses. A deleted file revokes its tokens at the
next poll (WARN `admin token file is gone: its tokens are revoked`); at
start a missing file is still an error.

**Audit log** (`api.AuditLog`; `-audit-log`, default `audit.jsonl` next
to `-store-file`, mode 0600). `platform control` always has one;
`platform dev` and testenv by default have none. JSON Lines, one write and
one fsync per entry, under a mutex. Fields, in a fixed order: `seq`,
`time` (RFC 3339 with nanoseconds, UTC), `kind`, `principal`, `role`,
`method`, `path`, `remote` (the IP only), `request_id`, `status`,
`dropped`, `node`, `reason`, `counts`, `prev`, `hash`; all but `seq`,
`time`, `kind`, `prev` and `hash` are omitted when empty. `hash` is
SHA-256(`prev`'s 32 bytes || the entry's JSON with `hash` empty); a new
chain starts at `seq` 1 with `prev` 64 zeros. What is written:

- **Changes** (a permission other than read, on a method other than
  GET): an `intent` entry before the handler and an `outcome` entry after
  it, with the status (500 if the handler panicked; the panic is
  re-raised). No intent, no change: when the intent cannot be written the
  call gets 503 `audit_unavailable` and the handler does not run (D26). A
  failed outcome write is logged at ERROR, and the next write first cuts
  the partial line. Changes keep the request URI with its query. Fleet
  reads need the fleet permission but are reads: not audited, no
  `X-Request-ID`, and they keep working when the log cannot be written.
  Request bodies and tokens are never written.
- **Refusals** (`auth_failure`; reasons `missing_token`, `invalid_token`,
  `token_expired`, `forbidden`, `enroll_refused`, `rotate_refused`): one
  token bucket of 10 a second, burst 20, for everyone; failures beyond it
  are counted in `dropped` of the next entry of any kind. Since anyone can
  cause them, they keep only the escaped path without its query, at most
  256 bytes; the method is kept like any entry string, up to 2048 bytes.
  JSON escaping writes `&` (legal in a method and in a path) as `\u0026`,
  so one such line can reach about 14 KB (measured: 14,144 bytes; 605
  with an ordinary method and path). At 10 a second that is up to about
  140 KB/s: a 256 MiB file fills in about half an hour of sustained
  refusals, and the fill after that refuses changes unless `.1` was
  archived (rotation, below).
- **Edges:** `enroll` (principal `join:<join token id>`, `node` the new
  node ID) and `rotate` (principal `node:<edge id>`). A failed audit write
  is logged; the edge is not refused.
- **Token reloads:** `token_reload` (tokens per role) and
  `token_reload_failed` (the error).
- Strings are capped at 2048 bytes and made valid UTF-8; lines read back
  are capped at 1 MiB.

**Rotation.** When a write would take the file past
`-audit-log-max-bytes` (256 MiB, at least 1 MiB), the file is renamed to
`<file>.1` and a new file continues the chain: its first `prev` is the
old file's last hash, and `seq` goes on. This logs WARN `audit log
rotated; the new file continues the chain` with `rotated_to`, `seq`,
`last_hash` and the `action` to take. The log never replaces an existing
`.1` and never deletes an entry (D26): when `.1` is still there and a
rotation is needed, the write fails (`the log is full and <file>.1 is
still there: archive or remove it (the log never overwrites it)`), so
changes get 503 `audit_unavailable`, refusals are only counted in
`dropped`, and edge and reload entries are logged as not recorded, until
the operator moves `.1` away; the next write then rotates. Disk use stays
under about twice `-audit-log-max-bytes`.

**Open and anchors.** At open the chain resumes from the last entry. An
incomplete last line (a crash mid-write) is cut off with a WARN; a last
line that is not a valid entry stops the control plane. If the file holds
no entry and `.1` exists, the chain continues from `.1`'s last entry (to
start a fresh chain, remove both). The last hash is logged, with `seq` and
`last_hash`, at open (`audit log opened`), at each rotation and at close
(`audit log closed`). The chain has no key: rewriting every later hash,
or cutting the tail, is detectable only against such an anchor kept
elsewhere. `platform audit verify [-file F] [-prev H]` recomputes the
chain: stdout `ok entries=N first_seq=F last_seq=L last_hash=H` (exit 0),
or stderr `platform audit verify: <file>: chain broken at line N:
<reason>` (exit 1); an unreadable file exits 1 and a malformed `-prev` 2.
Measured on a virtio disk: about 64 µs per entry (write and fsync) and
about 384 bytes per intent entry; a change writes two entries.

### Security, cache and access configuration

```
GET                  /zones/{zone_id}/rulesets                  rulesets of the zone, in pipeline order
GET|PUT|DELETE       /zones/{zone_id}/rulesets/{phase}          GET and PUT answer {...ruleset, warnings, phase_cost}; PUT {"rules":[...]} [?dry_run=true] -> 201|200
POST                 /zones/{zone_id}/rulesets/test             evaluate a sample request (read-only)
GET|POST             /lists                                     GET returns summaries (item_count, no items); POST [?dry_run=true]
GET|PUT|DELETE       /lists/{list_id}                           PUT [?dry_run=true]
POST                 /lists/{list_id}/items                     {"add":[...],"remove":[...]}
GET|PUT|DELETE       /zones/{zone_id}/access                    PUT creates (201) or replaces (200)
GET|POST             /zones/{zone_id}/service_tokens            POST -> {client_id, client_secret, service_token}
GET|DELETE           /zones/{zone_id}/service_tokens/{token_id}
POST                 /zones/{zone_id}/service_tokens/{token_id}/rotate   -> new client_secret
GET|POST             /tunnels                                   POST -> {tunnel_id, tunnel_secret, tunnel}
GET|DELETE           /tunnels/{tunnel_id}
POST                 /tunnels/{tunnel_id}/rotate_secret         -> new tunnel_secret
POST                 /zones/{zone_id}/purge_cache               exactly one selector
GET                  /managed_rulesets                          managed WAF rules (IDs, paranoia, tags)
```

**Zone settings** (`PATCH /zones/{zone_id}/settings`; nested objects merge):

- `security.fail_mode` `open` (default) | `closed`.
- `security.bot` `{mode: off|log|challenge|block, threshold: 1..99 (30)}`. A
  mode other than `off` appends the implicit rule `platform-bot`
  (`bot.score < threshold and not bot.verified and not bot.cleared`) after
  the user's firewall rules.
- `security.waf` `{mode: off|log|block, paranoia: 1..4 (1), disabled: [rule
  IDs]}`; at most 100 disabled IDs, each must exist in the managed ruleset
  (`GET /managed_rulesets`). A mode other than `off` adds the implicit
  `platform-waf` rule (`true`, `execute` `platform-core`) to
  `firewall_managed`. Detail fields index the normalised (sorted) ID list.
  The managed ruleset is `platform-core` 2026.12.2 (51 rules, embedded in
  `internal/compile/managed`); its rules match `http.path` (decoded, dot
  segments removed, as the edge computes it), the decoded query and
  arguments, selected headers and text-like bodies. A request corpus
  (`managed/testdata/corpus.json`: attacks per rule and benign requests,
  including known false positives) runs against it in the compiler tests
  and through the edge in `internal/conformance`. The rules executed at
  paranoia 1..4 cost about 56.5M, 67.1M, 73.9M and 74.9M units (static
  cost, which prices every regex at its worst case over its field's full
  length, and the scan of its prefilter). The CPU they take is far less,
  by how much depends on the text: a regex runs only when its input
  contains one of the literals every match of it holds. Through the edge
  (`BenchmarkPolicyCPU`, reference machine, 2026-12-13, paranoia 1 and 4)
  requests that hold none of these literals take 20 and 29 us for a 2 KiB
  JSON body and 0.37 and 1.0 ms for an 8 KiB query (364 us, 486 us, 5.2 ms
  and 9.7 ms before the prefilters). Ordinary English text holds some of
  them (an apostrophe, "and", "or", "on", the "select" of "selection"):
  2 KiB JSON bodies of prose take 87-265 and 101-265 us (330-340 and
  430-470 us before), and 8 KiB queries of search terms or sentences
  1.1-1.4 and 2.2-2.3 ms (4.2 and 7.4-7.6 ms before); inputs full of the
  literals of some regexes take more (3.5-3.6 ms for 16 KiB of `' or `).
  Managed rules are accounted
  apart from the zone's: they have their own ceilings (12,000,000 units
  per rule and 100,000,000 per phase, checked when the managed ruleset is
  validated, with 15% headroom kept by its tests) and their own
  evaluation budget at the edge (uncapped by default; a zone's aggregate
  policy CPU, the WAF's included, is bounded by its policy CPU share, a
  quarter of the edge by default). They never count against the zone's
  cost limits, so enabling the WAF or raising the paranoia level never
  fails because of the zone's own rules.
- `cache` `{enabled, max_object_size: 1..1 GiB (32 MiB), query_string:
  include|sort|ignore, stale_while_revalidate: 0..24h, stale_if_error:
  0..7d}`. New zones get `enabled: true`; zones stored before caching existed
  decode with `enabled: false` and keep caching off until it is enabled
  (every other new setting normalises to its default).

**Rulesets** (one per zone and phase: `access`, `firewall`,
`firewall_managed`, `ratelimit`, `cache`):

- At most 200 rules per phase; rule IDs `^[a-z0-9][a-z0-9_-]{0,63}$`, unique
  within the zone across phases, not starting with `platform-`; generated
  (`r` + 16 base32 characters) when omitted. `enabled` defaults to true;
  `simulate` records without acting. Descriptions at most 500 bytes,
  expressions at most 4096.
- Every expression (enabled or not) must compile with the existing lists;
  errors are reported per rule (`rules[i].expression`) with the caret
  rendering of the policy compiler. The action must be allowed in the phase
  (`execute` is reserved for the managed WAF). Parameters must match the
  action: `block` `{status: 400..499 (403)}`; `skip` `{phases: later
  phases}`; `rate_limit` `{characteristics: 1..5 field references, period:
  1s..1h, requests: 1..1,000,000, mitigation: block|challenge, timeout:
  0..24h}`; `cache` `{bypass | edge_ttl, browser_ttl: 0..1y, ignore_query}`.
  Rule cost (one unit is about one regex NFA step: a regex costs its
  instructions per input byte, a character class of two to four ranges
  counting as two and a larger one, such as `\pL`, as three; every string
  is priced at its field's maximum length: 8 KiB for the URI, path, query,
  arguments, headers and cookies, 16 KiB for the body): each enabled rule
  must cost at most 750,000 units, and the enabled rules, with the room
  reserved for the implicit rule the zone settings may add to the phase
  (`platform-bot`, 21 units, in `firewall`; `platform-waf`, 1 unit, in
  `firewall_managed`), at most 750,000 per phase; otherwise the PUT is 422
  with a detail naming the costliest rule and what drives its cost (the
  operation, its field and length bound, e.g. `matches over
  http.request.body (up to 16384 bytes, a regex of 15 instructions, ...)`)
  and how to make it cheaper. Disabled rules must compile but are not
  costed (they are not published). The phase limit is the edge's default
  evaluation budget, so whatever is admitted is evaluated whole for any
  input: on the shared 4-vCPU reference machine when quiet, a phase at the
  limit takes about 3.3-3.6 ms of CPU for most regex classes and up to
  7.6 ms for the priciest, case-folded literals with every NFA thread live
  (`(?i)a{88}x` over an 8 KiB URI), about 1.4 times that when the host is
  busy (above the 5 ms target; the limit is the smallest round number
  that admits, in one phase, three
  case-insensitive body regexes (SQL injection, script tags, path
  traversal), a path regex, twenty `contains` rules over 8 KiB fields and
  an IP list lookup, and a zone's total is bounded by its policy CPU
  share). The managed WAF's rules are not
  counted (see `security.waf`). A regex compiles to at most 2,048
  instructions (`[a-z]{1000}` is about a thousand). A regex with a
  prefilter (literals every match contains, found by a scan before the
  regex runs) is priced at its worst case plus the scan, 1,366 units per
  scan pass at 8 KiB and 2,731 at 16 KiB; the edge charges the scan, and
  the regex only when the scan finds a literal. Pricing the scans raised
  the cost of such regexes, so a tenant phase stored within the sum of its
  scans of the phase limit is now over it (for example, the set of rules
  the phase limit is sized for, described above, with 22 `contains` rules
  instead of 20, went from 745,997 to 756,922 units): it is
  reported and kept like the rules below, and a write that raises its cost
  is refused. Rules stored under the
  earlier, higher limits or priced by the earlier cost model (including
  regexes of up to about 40,000 instructions over short fields such as
  `http.host`) keep compiling, publishing and running. The edge's budget
  pays for them on inputs up to the budget over their cost times each
  field's length bound and stops them beyond (a mitigating rule then
  fails its phase closed, 503 `policy_limited`): for a phase stored at
  many times the limit that is an ordinary length (50 case-insensitive
  body signatures stored under the earlier model cost about 20 times the
  limit, and POST bodies over about 830 bytes are answered 503). A PUT of
  any phase of the zone reports them as `over_budget` warnings (each rule
  over the per-rule limit or with a regex over the size limit, and each
  phase over the phase limit, naming its costliest rule, its cost driver
  and the share of the input lengths the budget pays for), and each edge
  lists such phases in its load warnings. A write of their phase may keep
  them unchanged (same ID and expression, enabled): written again,
  reordered, disabled, or with rules added in an emergency, as long as the
  phase's other enabled rules fit the phase limit or the write does not
  raise the phase's cost; rules the write adds, changes or enables must
  fit the limits.
- The zone is dry-run compiled. The response adds `warnings` (never
  blocking: `duplicate` and `shadowed` rules over the zone's whole compiled
  policy, `no_access` for an enabled rule reading `auth.*` while the zone
  has no Access configuration and `no_client_cas` for one reading
  `tls.client.*` without client CAs; such rules fail closed, as those
  fields are known false at the edge; `over_budget` for rules and phases
  stored over the cost or regex size limits) and `phase_cost` (the phase's own cost: its enabled rules
  and the implicit rule the settings add, without the managed rules).
  `?dry_run=true` validates and compiles but commits nothing:
  the response has `dry_run: true` and `X-Config-Revision` is the current,
  unchanged revision. `GET .../rulesets/{phase}` returns the same analysis
  (`warnings` and `phase_cost`), with the ruleset version as `ETag`, so
  rules stored over today's limits are visible without a write. When the
  zone's stored configuration does not compile at all (a rule naming a
  deleted list, a broken rule in another phase, a record, a pool), GET
  still answers 200 with the ruleset, `phase_cost` 0 and one warning
  `{kind: "not_compiled", phase, message}` carrying the compiler's error,
  so the rules can be read and fixed with a conditional PUT.
- `POST .../rulesets/test` takes `{method, url, headers{}, client_ip, body?,
  signals{}}` (signals set fields such as `bot.score`; absent signals are
  unknown) and returns, per phase and rule, `{rule_id, action, result:
  true|false|unknown, reached}` (managed rules under the execute rule), the
  `first_terminating` `{phase, rule_id, managed_rule_id?, action}` (or
  null), and the derived `fields`. Rate-limit rules never terminate here.

**Evaluation limits at the edge** (`internal/edge/security`, DECISIONS
D11, D12). Each phase of each request has a cost budget: the zone's own
rules 750,000 units (`DefaultPhaseBudget`, equal to the API's phase
limit), the managed rules their static cost (no cap by default). Each zone
also has a policy CPU share: 25% of the edge's CPUs on average
(`security.Options.ZoneCPUShare`; no flag), with a 250 ms burst, and at
most ceil(0.25 × GOMAXPROCS) of its phases evaluating at once. GOMAXPROCS
follows the container's CPU limit and changes while the edge runs (Go
1.25 `containermaxprocs`, `updatemaxprocs`); the share and the slots are
recomputed at every config Build and at most once a second while phases
run, so a zone keeps a quarter of the CPUs the edge has now. When a limit
stops a rule that blocks, challenges, rate-limits or executes managed block
rules (not simulated), its phase fails closed with 503 `policy_limited`;
other rules stopped by a limit are skipped as if they had not matched, and
a phase without mitigating rules is skipped while its zone is over its
share. A limit never lets a request past a mitigating rule. A zone held
back for a minute raises the `zone_throttled:<zone_id>` alarm (§6g).
Faults (a broken phase, an evaluation error, a panic) follow the zone's
`security.fail_mode` and answer `policy_unavailable` when closed; the
access phase, and any phase reading `auth.*` or `tls.client.*`, always
fails closed.

**Lists** (global, referenced as `$name`): names `^[a-z][a-z0-9_]{0,63}$`,
unique; kind `ip` (addresses and CIDR prefixes, normalised, IPv4-mapped
IPv6 unmapped) or `string` (exact, at most 1024 bytes each); at most
100,000 items and 8 MiB per list, 64 MiB for all lists, 1000 lists; items
are de-duplicated and sorted. Deleting a list any rule references (any
zone, enabled or not) is 409 `in_use`; changing its kind or name while
referenced is 422. Writes dry-run every zone that references the list and
report `used_by`. `POST .../items` changes at most 10,000 items; an item may
not be both added and removed. Only referenced lists are published.

**Access**: one configuration per zone with 1..10 JWT validators (`name`,
`issuer`, `audiences`, `jwks` with 1..20 public signature keys, exactly
the keys the edge verifies with: RSA (RS256; 2048..4096-bit modulus, odd
exponent 3..65537), EC P-256 (ES256, point on the curve) or OKP Ed25519
(EdDSA); `alg`, when present, must be that key type's algorithm and `use`,
when present, `sig`; key material is strict unpadded base64url (no
non-canonical trailing bits); symmetric and private keys are rejected;
`header` default `Authorization`, optional `cookie`) and/or `client_cas`
(PEM bundle of 1..20 CA certificates). `internal/conformance` checks that
every accepted key verifies at the edge and every rejected one would be
refused or skipped there. **Service tokens** (at most 100 per
zone, names unique per zone, optional `expires_at` in the future and at
most 5 years ahead): the client secret (32 random bytes, base64url) is
returned only by create and rotate; only its SHA-256 is stored and
published. Expired tokens are not published (the edge also enforces
`expires_at`) and cannot be rotated; token responses carry a computed
`status` (`active` or `expired`). Access warnings (`no_access`,
`no_client_cas`, as for rulesets) for rules that would fail closed are
returned by `PUT`/`DELETE /zones/{zone_id}/access`, `DELETE` of a service
token and `GET .../service_tokens` (`warnings`, always present); deletes
answer 204, or 200 with `{"warnings": [...]}` when they leave such rules.
`GET /zones/{zone_id}/access` is 404 while only service tokens exist.

**Tunnels** (global): names DNS-label-like and unique; the connector secret
(32 random bytes, base64url) is shown only on create and `rotate_secret`;
only its SHA-256 is stored and published. Pool origins `tunnel:<id>` must
name an existing tunnel (pool writes and dry runs check); deleting a
referenced tunnel is 409 `in_use`. All tunnels are published.

**Cache purge**: the body has exactly one of `{"purge_everything": true}`,
`urls`, `prefixes`, `tags` or `hosts` (1..100 values). URLs and prefixes
are normalised to `host/path[?query]` (http/https scheme and fragment
dropped, host lowercased without port, path in its escaped form as in the
edge's cache keys) and their hosts, like `hosts`, must lie in the zone; a
leading `scheme://` is a scheme only when it comes before the first `/` or
`?`, so a URL carrying another URL in its path or query keeps it (the edge
parses purge values the same way). Tags are trimmed, lowercased, at most
1024 bytes. The response's `values` are the normalised values. A zone
keeps targeted purges for 7 days and at most 1000 purges (10,000 values,
4 MiB); all zones together keep at most 64 MiB of purges and one million
values. Older or excess purges (platform-wide, the oldest first) fold into
their zone's `purged_before` watermark (over-purging, never
under-purging). Purges travel to the edges in the config snapshot like
any other change, so they take effect with rollout latency; a fast purge
channel is future work. Purges are stamped with the request time plus
`MaxClockSkew` (control option, default 2s, at most 1h): an edge whose
clock runs at most that far ahead of the control plane's still
invalidates every entry stored before the request (one running `d`
further ahead may keep entries stored up to `d - MaxClockSkew` before
it); entries stored up to `MaxClockSkew` after the request may be
invalidated too. The publisher refuses to publish a config larger than
`MaxConfigBytes` (control option, default half the edge's 512 MiB
decoding limit): the edges keep the previous config and
`GET /config/status` reports the error in `last_error`.

**Secrets**: the platform secret (32 random bytes, a system item created on
first start) derives each zone's challenge key
(`base64(HMAC-SHA256(secret, "challenge|" + zone_id))`); it is never
returned or logged. Service token and tunnel secrets appear only in their
create/rotate responses — never in GET or list responses, and never in logs.

---

## 8. Concurrency model

- **Edge.** `atomic.Pointer[Snapshot]` is never nil. Each request, handshake
  and query does one `Load`, and a snapshot is never mutated after it is
  published.
- **State that must survive a swap** lives outside snapshots and is keyed by
  stable keys: health and outlier state by origin key, transports by
  (scheme, SNI, verify, CA), parsed origin CA bundles by the SHA-256 of
  their text, in-flight counters by origin key. The connection guard's
  counts and the DNS rate limiter's buckets live in the edge's runtime
  and survive swaps too.
- **Listeners** are never touched by a reload. Shutdown drains with
  `http.Server.Shutdown` and `dns.Server.ShutdownContext`.
- **Control plane.** `store.Update` is serialised. One publisher goroutine
  keeps publishes monotonic. Watch coalescing means a burst of writes costs at
  most about two compiles. Background loops are single-instance for now; a
  store lease will come with CP high availability.
- All tests run with `-race`.

---

## 9. Testing strategy

- **Unit tests** are table-driven and use no network. They cover model
  validation, the compiler (golden files), `dnsserver.Resolve` (NXDOMAIN versus
  NODATA, empty non-terminals, wildcards, CNAME, delegation, truncation), the
  cert index, balancers and health state machines.
- **Component tests** run an edge from a hand-built config against
  `httptest` origins. They cover headers, SSL modes, failover, websockets, and
  the 421, 508 and redirect cases.
- **Degradation tests** cover a failing source, a corrupt config (nack and
  keep the old snapshot), an LKG restart, and an unsupported schema.
- **End-to-end tests:** `testenv.Start(t)` boots the full `dev` wiring on
  ephemeral ports. Tests then create a zone, records, a pool and a route, wait
  for the revision to apply, query DNS, make HTTPS requests and observe
  failover.
- **Architecture:** `archtest` enforces the import rules. Fuzz targets cover
  the resolver, config decoding and host normalisation.
- **Conformance:** `internal/conformance` (tests only; one of the
  composition roots and test harnesses `archtest` lets import anything,
  §3) drives a control plane and the edge
  runtimes together where each side validates or interprets the same data:
  JWKS keys the control plane accepts verify at the edge (`access.New`),
  normalised purge values invalidate exactly the edge cache entries they
  name, and representative zones (every security, access and cache
  feature; a phase at the cost limit) build in the edge security and cache
  runtimes without warnings, with the managed WAF corpus run through them.
- **ACME against a real CA:** `internal/e2e/acme_pebble_test.go` runs the
  control plane, edges and Pebble together (§6d). It needs a Pebble binary
  in `PLATFORM_PEBBLE` and is skipped otherwise.
- **Incident replays:** `internal/replay` (`make replay`) replays the fault
  classes behind past large-scale outages against an in-process fleet with
  real listeners, the real long-poll sync, API and rollout gates: a panic
  in a rare path (R1, R1b), a generated artifact that grows or doubles (R2,
  R2b, R2c), mass deletes (R3a-c), unparseable and expiring data (R4,
  R4b), a topology feed that withdraws capacity (R5), loss of the control
  plane (R6), a reconnect herd (R7), signing key rotations (R8a, R8b) and a
  CPU-explosive rule (R9). Each scenario passes only if the protection held.
  Results, numbers and the findings fixed so far are in
  [`docs/research/replay-results.md`](research/replay-results.md).

---

## 10. Limits (defaults)

| Item | Limit |
|---|---|
| Records per zone | 3,500 |
| Origins per pool | 64 |
| Pools per route | 5 |
| SANs per cert | 50 |
| Encoded config | 512 MiB |
| TXT chunk | 255 bytes |
| Record content | 4 KiB |
| DNS UDP payload | 1232 bytes |
| CNAME chase | 8 hops |
| Rule cost (zone rules) | 750,000 units per rule and per phase (the edge's default evaluation budget); 2,048 instructions per regex (40,000 for rules stored under earlier limits) |
| Rule cost (managed rules) | 12,000,000 units per rule, 100,000,000 per phase executed; no evaluation budget cap at the edge by default |
| Zone policy CPU share (edge) | 25% of the edge's CPUs on average, a 250 ms burst, and ceil(0.25 × GOMAXPROCS) phases evaluating at once (1 on a 4-CPU edge) |
| Request headers / body | 10s to read the headers; 60s idle between two reads of a body |
| Visitor connections (edge, §6h) | 32,768 open HTTP and HTTPS connections in all (at the cap Accept holds); keep-alives off from 90% (29,492), back on below 80% (26,215); under pressure, connections idle for 1s are closed every second |
| Connections per client (edge) | 512 per IPv4 address or IPv6 /64, 2,048 per IPv6 /48 (over: reset); at most 1,000 exempt prefixes |
| Response write stall (edge) | 60s per write, written in 16 KiB pieces; the time between writes is not counted |
| HTTP/2 (edge) | 100 concurrent streams per connection (1 to 1,000); PING after 60s, answered within 15s; 30s write-byte timeout |
| Tunnel pre-auth (edge) | 256 connections in their TLS handshake or hello, 4 per IPv4 address or IPv6 /64, 16 per IPv6 /48; 5s for the TLS handshake and hello |
| Connection refusals | `edge_conn_refused_total` at most 16 series; `edge_http2_errors_total` at most 41; the refusal log names each client at most once a minute, 16 clients a minute |
| DNS rate limiting (edge, §6b) | 20 UDP responses a second per client prefix (/24, /56) and class, 200 per prefix in all (rate at most 10,000); slip 2; 65,536 buckets; at most 1,000 exempt prefixes (the DNS server itself takes 1,024) |
| DNS UDP in flight (edge) | 4,096 queries |
| DNS cookies | 8 bytes (client cookie only) or 16 to 40 bytes; valid up to 1h old (and up to 5m in the future); refreshed after 30 min; secret rotated hourly |
| Admin token files | 1 MiB per file, 1,000 tokens in all, 100 zones per token, names of 1-64 characters, legacy tokens at most 4,096 bytes (a warning under 32); checked every 5s |
| Audit log | 256 MiB per file (at least 1 MiB), then `.1`; about 2 x that on disk; refusals recorded at 10 a second, burst 20; entry strings 2,048 bytes; refusal paths 256 bytes (a refusal line up to about 14 KB); lines read back 1 MiB |
| Pool origin CA | 1 to 20 certificates, 64 KiB |
| DNS steering (edge) | at most 50% of a family withheld; at least 2 answers; at most 8 addresses per answer; feed stale after 5m |
| Rollout guard | shrink > 20% (sections or artifacts of 10+ items); grow ≥ 2x (sections ≥ 1 MiB; artifacts ≥ 50 rows or 64 KiB); change budget over 1h |
| Rollout stages | normal: canary, 10%, 50%, 100%, 2m bakes after the first three stages; emergency: the same with 30s bakes; challenge: canary then 100%, no bakes |
| Rollout gate | 5xx delta 0.02 over the control group, from 200 requests per group; apply timeout 2m |
| Node tokens | 720h lifetime, rotation at half-life, previous token valid up to 24h after a rotation |
| ACME issuance | 16 in flight, 30 min each, retries from 1m to 24h; 64 challenges per batch |
| Edge summaries queued at the Hub | 4 per edge besides the newest, 32 MiB in all |
| Analytics window | 60m (at most 3h), collected every 5s (at most 15s) |

---

## 11. Roadmap and extension points

The full capability analysis and the evidence behind it are in
`docs/research/` (`capability-map.md` for what is built against each
contract). Status at this revision:

| Capability | Status |
|---|---|
| Authoritative DNS, proxied names, steering | Built (§6b). No anycast: the platform hands out edge addresses by DNS; the operator provides the edges' networking |
| HTTP(S) proxy, routing, load balancing, health | Built (§6c) |
| Certificates | Dev CA built. ACME built and run end to end against Pebble (§6d), not yet against Let's Encrypt itself |
| Caching / CDN | Built: a `cache` stage between the router and the forwarder; purges travel in the snapshot as data (rollout latency; a fast purge channel is future work) |
| WAF, rate limiting, bot, access | Built: a small, typed, cost-bounded policy language (`internal/policy`) shared by the CP (validation, cost) and the edge (evaluation, budgets). Modules contribute **signals** (bot score, identity) and **actions**; rules make the **decisions**. The managed WAF is small (51 rules) |
| Secure tunnels | Built: outbound-only connectors (`platform connector`); `tunnel:<id>` origins dispatched over multiplexed HTTP/2 |
| Traffic analytics | Built: mergeable per-edge summaries in `Status`, folded into a rolling window on the CP (§6g, §7) |
| Distributed fleet | Built: node registry, enrollment and identity with safe rotation, staged config rollout with guard and change budget, health feed with steering floors, drain (§6e, §6f). Scaling plans are a dry run only |
| Control plane | One process with a JSON file store. No high availability yet: a store lease and a database backend (`store.Store`) are the extension points |
| DDoS absorption | Not built beyond per-rule rate limiting, per-zone CPU shares, per-client connection caps (§6h) and DNS response rate limiting (§6b). These bound what one client or prefix holds or reflects; nothing absorbs a flood that fills the link |
| Edge compute, storage, queues | Research only (see the research notes); nothing in the edge runs tenant code |
| Security review | Not audited by a third party |

### Known limitations

The connection, DNS, admin and origin defenses (§6b, §6c, §6h, §7) leave
these gaps open. Each is a design decision still to make, not an
oversight.

- **Tunnel pre-auth is shared.** The `TunnelPreAuthMax` (256) slots are one
  pool. 64 IPv4 addresses with 4 idle connections each, or 16 IPv6 /48s
  with 16 each, that redial every connection within the 5s pre-auth
  timeout (about 51 connections a second) keep new connectors out. The
  per-address and per-/48 bounds only raise the number of sources needed.
  Options not yet chosen: reserve slots for client keys that authenticated
  recently, a larger `TunnelPreAuthMax` with a memory budget, or a short
  deadline for the first bytes.
- **IPv4 has no aggregate cap.** 64 IPv4 addresses at 512 connections
  each fill `MaxConns` (32768), and Accept then holds for everyone else.
- **DNS rate limits are per client prefix, not per victim network.** A
  spoofer that spreads forged sources over many /24s (or /56s) of one
  victim network gets every prefix's budget: over the 256 /24s of a /16
  the measured amplification is 26.7x, the same as with RRL off, against
  0.76x from one source (`TestRRLBudgetIsPerPrefix`). There is no coarser
  budget (per /16 or /40); it would make many honest resolvers in one /16
  share one budget. RRL also does nothing against a flood that fills the
  link, and the DNS library starts a goroutine for each UDP packet before
  the in-flight bound applies.
- **A zone-scoped editor or viewer can probe global lists.** A zone's
  rules and routes may name global lists and pools its scoped tokens
  cannot read. Any token that can read the zone, a zone-scoped viewer
  included, can call `POST /zones/{zone_id}/rulesets/test` with a chosen
  `client_ip` to learn whether the address is in a global list the
  zone's stored rules name (a read, so not audited). An editor can also
  test list names by saving a rule: a rule naming a list that does not
  exist is 422 `unknown list $<name>`; and the reference pins the list
  (deleting it is 409 `in_use`). Closing this
  needs per-object permissions on lists and pools, which are not built.
- **Older edges reject new optional snapshot fields.** `edgeconfig.Decode`
  recomputes the digest from the fields it knows, so an edge built before
  a field was added rejects every config that carries it (`edgeconfig:
  digest mismatch`), keeps its last good config and halts the rollout
  (§6c, Older edges). `origin_ca_pem` is the first such field. Until
  capability gating lands (`docs/research/modern-defenses.md` §4.7), every
  edge must be upgraded before any config uses a new field.
- **Admin tokens and the audit log.**
  - A stolen admin token, or an operator token (every zone), is not
    contained: two-person approval is not built.
  - The hash chain is unkeyed: whoever can write the file can rewrite it
    and recompute the hashes, and cutting the tail leaves a valid shorter
    chain. Only a last hash kept elsewhere (`platform audit verify -prev`)
    detects that. Nothing ships entries to a remote sink.
  - A token with `zone_write` can fill the log quickly with refused
    changes. Nothing is erased and the entries name the token, but once
    `.1` exists and the current file is full, every change is 503
    `audit_unavailable` until `.1` is archived. There is no per-token
    limit on changes and no metric or alarm for `audit_unavailable`,
    rotation or token reload failures (logs and audit entries only).
  - Failed authentications are recorded through one global bucket (10 a
    second, burst 20), not one per source; under a flood most are only
    counted in the next entry's `dropped`.
  - A token file edit that keeps both modification time and size is
    missed until the next change. With `-admin-token-reload 0` an unused
    token never warns about its expiry after start.
  - Unknown `/api` paths (404) and wrong methods (405) are answered to any
    valid token: they show that a route exists, never an object.
  - `platform dev` runs without token files or an audit log.
- **Origins.** A pool's bundle is not checked for expiry or CA flags at
  save: such a bundle fails at handshake as `origin_tls_invalid`. The
  `origin_unverified` zone warning appears on GET and PATCH settings, not
  on zone create or list.
- **HTTP/2 write-idle residue.** For about 4% of small HTTP/2 responses
  without Content-Length that the handler never flushed, the stream's
  write timer fires after the stream closed and sends one redundant
  RST_STREAM(INTERNAL_ERROR) one write-idle timeout later, which clients
  ignore.
