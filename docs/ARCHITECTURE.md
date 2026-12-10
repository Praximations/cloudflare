# Architecture

> Status: living document. This file describes what exists and the rules it
> follows. Proposals and research go in `docs/research/`; we promote them here
> only when they are built.

A networking and internet-infrastructure platform written in Go. It covers
domains, authoritative DNS, reverse proxying, traffic routing, load balancing,
health checking and TLS certificates. Security, caching, a distributed fleet
and edge compute are being added in stages (see [Roadmap](#11-roadmap-and-extension-points)).

The working product name is "the platform". The binary is called `platform`.

---

## 1. Guiding principles

1. **Three kinds of state, each with exactly one owner.**
   - **Desired state** (zones, records, routes, pools, certificates, and later
     rules and nodes) belongs to the control plane (CP). It lives in a `store`.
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
                       activation checker, cert manager         |
                       (devCA / ACME via our own DNS)           |  POST /edge/v1/poll
                                                                |  (long-poll, gzip JSON,
                                                                |   status piggybacked)
                     DATA PLANE  (platform edge)                v
   sync loop: Source.Next -> edge.Load -> atomic swap -> write LKG file -> Report
   dnsserver (UDP+TCP)   proxy (HTTP, HTTPS)   health checker   admin (/readyz, /metrics)
```

**Modes**

- `platform dev --data ./data` runs the CP and an edge in one process. The
  edge's `Source` is the `*configsync.Hub` itself, wrapped in
  `configsync.RoundTrip` so that every config goes through encode and decode;
  this catches wire-format bugs early. Certificates come from the dev CA, whose
  root is written to `./data/devca.pem`. Default listeners:

  | Listener | Address |
  |---|---|
  | API | 127.0.0.1:8080 |
  | DNS | :5353 |
  | HTTP | :8000 |
  | HTTPS | :8443 |
  | Edge admin | 127.0.0.1:9091 |

- `platform control` runs the API, store, publisher, Hub endpoint, activation
  checker and certificate manager.
- `platform edge --control-url URL --edge-id ID --state-dir DIR` runs DNS, the
  proxy and health checks. It uses `HTTPSource` and keeps the LKG file in the
  state directory. `--config-file` (`FileSource`) runs a standalone edge from a
  static file.

**Process config versus desired state.** Process config comes from flags and
environment variables and changes only on restart: listen addresses, the state
directory, tokens, the ACME directory, and platform parameters (edge IPs,
nameserver hosts, platform zone). Desired state is changed through the API and
takes effect without a restart. Platform parameters are CP process config that
the compiler copies into each snapshot, so all edges agree on them.

**How an edge degrades**

| Situation | Edge behaviour |
|---|---|
| CP unreachable at start, LKG present | Load the LKG and become ready; report staleness; retry with backoff (1s to 30s, with jitter) |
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
cmd/platform/              subcommands dev | control | edge; flags -> wiring only
internal/
  model/                   desired-state types, normalisation, per-object Validate()
  store/                   doc-store interface (Store/Tx/Doc) + typed generic helpers; memory.go (+file)
  compile/                 PURE: desired state -> edgeconfig.Config (deterministic); golden tests
  edgeconfig/              THE CONTRACT (stdlib only)
  configsync/              Source iface, Hub (CP side + HTTP handler), HTTPSource, FileSource, RoundTrip, LKG I/O
  certs/                   Issuer/Solver ifaces, DevCA, ACMEIssuer, upload parsing
  control/                 application services, background loops (publisher, activation, certs)
  api/                     REST handlers (Go 1.22 ServeMux patterns), auth, envelopes
  edge/                    data-plane composition root: Snapshot, Load, sync loop, servers, admin
  edge/reqctx/             per-request state shared by pipeline stages (the edge's internal contract)
  edge/dnsserver/          authoritative zone tables, pure Resolve(), UDP/TCP servers
  edge/proxy/              TLS/SNI cert index, ingress, router, balancers, forwarder
  edge/health/             active health checker + passive outlier tracker (lock-free reads)
  testenv/                 in-process full stack on 127.0.0.1:0 for end-to-end tests
  archtest/                test-only: enforces the import rules below
```

**Import rules (enforced by `archtest`)**

| Package | May import (internal) |
|---|---|
| `edgeconfig` | nothing (stdlib only) |
| `model` | nothing (stdlib + miekg/dns for RDATA parsing) |
| `store` | `model` |
| `compile` | `model`, `edgeconfig` |
| `certs` | nothing (stdlib + x/crypto/acme) |
| `configsync` | `edgeconfig` |
| `control` | `model`, `store`, `compile`, `configsync`, `certs`, `edgeconfig` |
| `api` | `control`, `model`, `store` (errors only), `configsync` (handler mount) |
| `edge/...` | `edgeconfig`, `configsync`, `edge/...`. **Never** `model`, `store`, `control`, `compile` or `api` |
| `cmd`, `testenv` | anything (composition roots) |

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
  random, ip_hash, least_requests), `min_healthy`, `health_check`, and
  `outlier` (passive health).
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
5. A dev CA issues a certificate for `[apex, *.apex]` right away, so HTTPS
   works before activation.
6. The **activation checker** checks pending zones with backoff (1m, 5m, 15m,
   then hourly). It queries the parent zone's nameservers without recursion
   for `NS <zone>` and requires the referral to **equal** the assigned set. On
   success the zone becomes `active`. Active zones are re-checked daily; if the
   delegation is gone, the zone becomes `moved`.
7. `POST /zones/{id}/activation_check` forces a check. `POST /zones/{id}/activate`
   force-activates a zone and is available in dev mode only.

### 6b. DNS query handling (`dnsserver`, pure `Resolve`)

1. A non-QUERY opcode gets NOTIMP; QDCOUNT ≠ 1 gets FORMERR. RA is always 0.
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
   addresses are never exposed.
7. EDNS0: the OPT record is echoed and responses are capped at 1232 bytes over
   UDP, with TC set when truncated. The same address also serves TCP.

The compiler synthesises the apex SOA (serial = `ContentRev`, mname = first
assigned NS) and the apex NS set.

### 6c. An HTTP(S) request through the edge

1. **TLS.** `GetConfigForClient` normalises the SNI and finds the zone. If
   there is no zone, or `ssl_mode=off`, the handshake fails. Otherwise it uses
   a per-zone `tls.Config` (`MinTLSVersion`, ALPN `h2` and `http/1.1`) with a
   certificate index. Lookup tries the exact SAN first, then the wildcard.
   Among candidates it prefers priority (uploaded over managed), then the
   latest `NotAfter`, and requires `SupportsCertificate`. An expired
   certificate is used only as a last resort.
2. **Ingress.** Set the request ID, client IP (from the connection), host and
   zone. Answer ACME http-01 tokens. A TLS host whose zone differs from the
   SNI zone gets **421**; an unknown host also gets **421**. A `CDN-Loop` that
   already contains our token gets **508**. Plain HTTP with
   `always_use_https` is redirected (301 for GET and HEAD, 308 otherwise). A
   websocket request when websockets are disabled gets 403.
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
   - **Stripped:** hop-by-hop headers and any inbound `X-Edge-*` header.
   - **Scheme to the origin**, by `ssl_mode`: off and flexible use HTTP; full
     uses HTTPS without verification; strict uses HTTPS, verified.
   - **Transports** are cached by (scheme, SNI, verify), outside snapshots.
   - **Retries:** only after a dial failure and only for requests without a
     body, to one alternate origin.
   - **Errors:** 502 (unreachable), 504 (timeout), 502 (`origin_tls_invalid`),
     each with `X-Edge-Error`.
   - **Passive health:** each origin outcome is recorded.
6. **Access log.** One structured `slog` line per request.

### 6d. Certificate issuance and renewal

The CP certificate manager handles certificates that are `pending`, or
`active` and past `RenewAfter`, once their `NextTry` has passed.

1. Generate a fresh ECDSA P-256 key and call `Issuer.Issue`.
2. **Dev CA:** sign immediately, with a 30-day lifetime.
3. **ACME:** run the order through the issuer. A wildcard needs dns-01, which
   our own authoritative DNS serves. For http-01 the edge serves the token.
   `Solver.Present` writes a `Challenge` and waits until every live edge has
   applied that revision (`Hub.WaitApplied`) before telling the CA.
4. **On success:** store the chain and set `RenewAfter = NotAfter -
   lifetime/3`. The old and new certificates coexist, and selection prefers
   the later `NotAfter`.
5. **On failure:** retry with exponential backoff and jitter (1m to 24h).
6. **Uploaded certificates** are validated (the key matches the leaf, the
   chain is ordered, every SAN is in the zone) and are never renewed.

### 6e. Config change propagation

1. API write, then `store.Update`, which validates, dry-runs the compile,
   bumps the zone's `ContentRev` and commits revision N.
2. The store's `Watch` fires. The single publisher goroutine compiles under a
   `View`, signs the config with every `Options.SigningKeys` key (after the
   digest is final; unsigned in dev), checks its size and calls
   `Hub.Publish(cfg)`. Then it proposes the revision to the staged-rollout
   controller (`internal/rollout`, wired in `control/rollout.go`).
3. The rollout guard (`rollout.Check`) compares the new config with the
   stable revision's config. A change that empties, shrinks or grows a
   section past `Options.RolloutLimits` is **held**: no edge is served it
   until `POST /config/rollout/approve`. Otherwise it rolls out in a lane:
   `normal` (canary, 10%, 50%, 100%, with a bake at each stage), `emergency`
   (a change of cache purges only, short bakes) or `immediate` (dev mode, and
   content identical to the stable revision's). A stage passes once it
   targets at least one live edge, all of them have applied the candidate
   and its bake has elapsed. The candidate **halts** on any of these:
   - an edge rejects or reverts it, or panics on it;
   - its 5xx ratio exceeds that of the edges on the stable revision by
     more than the gate allows;
   - an edge fails to apply it within the apply timeout.

   On a halt, every edge goes back to the stable revision.
   `POST /config/rollout/abort` does the same by hand.
4. The Hub retains up to 16 configs of the current epoch (the latest
   ones, always including the stable and candidate revisions). It serves
   each edge its target.
   `HubOptions.Target` (wired to `Service.RolloutTarget` by the composition
   root) names the target: the candidate for edges in a passed or current
   stage, else the stable revision. It returns 0 (hold: the edge keeps what
   it runs) while nothing is approved, and never falls back to the latest
   revision. A target may be older than what the edge runs (after a halt).
   `Hub.Retarget` wakes the long-polls when targets move. In-process edges
   use `Hub.SourceFor(edgeID)`; `Hub` itself still serves the latest
   revision. Without the Target hook, every edge gets the latest revision,
   and `rollout.enforced` is false.
5. The edge runs `Load`. If the digest is unchanged, it just records the new
   revision. Otherwise it builds a new snapshot and swaps it in atomically,
   then reconciles health checks, writes the LKG file and reports the applied
   revision. Its reports feed the controller every `RolloutTick` (2s).
6. `GET /api/v1/config/status?wait_rev=N` blocks until every live edge has
   applied revision N. Tests use it. With staging, that takes the whole
   rollout, and never ends for a held revision.

**Restart safety.** The stable revision and its config are saved in
`Options.RolloutStateFile` (0600). A halted candidate is saved too. On
start, the stable config is re-signed, published and re-proposed before any
new revision. Without a usable file, the publisher waits one poll round
(`RolloutSeedWait`, 30s), and longer if no edge has reported. It then
takes the revision most live edges report as stable. If that revision's
config is unknown, the next revision is held for approval. The first
revision of a new store epoch completes at once.

**Endpoints (admin token):**

- `GET /config/rollout`: the state, plus each edge's target and applied
  revision.
- `POST /config/rollout/approve {"rev":N}`: 409 unless N is the held
  candidate.
- `POST /config/rollout/abort` (optionally `{"rev":N}`): 409 unless a
  candidate is held or rolling.
- `POST /config/preview`: compiles without publishing. It returns
  `stats_stable`, `stats_next`, `violations` and `lane`.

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
     lives `NodeTokenTTL` (default 30 days).
   - Edges rotate at half-life with `configsync.Rotate`, which calls
     `POST /edge/v1/rotate` with the current token as bearer. The old token
     stops working at once.
   - Admins re-provision with `POST /api/v1/nodes/{id}/rotate_token`.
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
   - Edges enforce the floors on their side: at least k addresses, never
     empty, and a cap on how much is removed per interval. A stale feed is
     ignored. A wrong feed therefore cannot withdraw more than a bounded
     share of capacity.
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
GET    /config/status?wait_rev=N
GET    /healthz
Edge-facing: POST /edge/v1/poll (long-poll; body {edge_id, have, status, wait_ms}; edge bearer token)
```

**Conventions:**

- A single object is returned bare. Lists return
  `{"items":[...],"next_cursor":""}`.
- Errors return `{"error":{"code","message","details":[{field,message}]}}`.
- Status codes:

  | Code | Meaning |
  |---|---|
  | 201 | created |
  | 204 | deleted |
  | 400 | malformed request |
  | 401 | unauthenticated |
  | 404 | not found |
  | 409 | already exists or overlaps |
  | 412 | `If-Match` failed |
  | 422 | validation failed |

- `ETag` carries the object Version. Every write returns `X-Config-Revision`.
- **Auth:** static bearer tokens, compared in constant time. A `Principal` is
  placed in the request context; this is the hook for RBAC later. Edges use a
  separate token.

### Security, cache and access configuration

```
GET                  /zones/{zone_id}/rulesets                  rulesets of the zone, in pipeline order
GET|PUT|DELETE       /zones/{zone_id}/rulesets/{phase}          PUT {"rules":[...]} [?dry_run=true] -> 201|200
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
  The managed ruleset is `platform-core` 2026.12.2 (52 rules, embedded in
  `internal/compile/managed`); its rules match `http.path` (decoded, dot
  segments removed, as the edge computes it), the decoded query and
  arguments, selected headers and text-like bodies. A request corpus
  (`managed/testdata/corpus.json`: attacks per rule and benign requests,
  including known false positives) runs against it in the compiler tests
  and through the edge in `internal/conformance`. The rules executed at
  paranoia 1..4 cost about 56.5M, 67.1M, 73.9M and 74.9M units (static
  cost, which prices every regex at its worst case over its field's full
  length, and the scan of its prefilter). The CPU they take is far less:
  a regex runs only when its input contains one of the literals every
  match of it holds, so through the edge (`BenchmarkPolicyCPU`, reference
  machine, 2026-12-10) a 2 KiB JSON body takes about 22 us at paranoia 1
  and 29 us at paranoia 4, and an 8 KiB query 0.36 ms and 1.05 ms (385 us,
  489 us, 6.0 ms and 10.0 ms before the prefilters); inputs full of the
  literals of some regexes take more (3.5 ms for 16 KiB of `' or `).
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
  instructions (`[a-z]{1000}` is about a thousand). Rules stored under the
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
  unchanged revision.
- `POST .../rulesets/test` takes `{method, url, headers{}, client_ip, body?,
  signals{}}` (signals set fields such as `bot.score`; absent signals are
  unknown) and returns, per phase and rule, `{rule_id, action, result:
  true|false|unknown, reached}` (managed rules under the execute rule), the
  `first_terminating` `{phase, rule_id, managed_rule_id?, action}` (or
  null), and the derived `fields`. Rate-limit rules never terminate here.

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
  (scheme, SNI, verify), in-flight counters by origin key.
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
- **Conformance:** `internal/conformance` (tests only; the one package
  `archtest` lets import anything) drives a control plane and the edge
  runtimes together where each side validates or interprets the same data:
  JWKS keys the control plane accepts verify at the edge (`access.New`),
  normalised purge values invalidate exactly the edge cache entries they
  name, and representative zones (every security, access and cache
  feature; a phase at the cost limit) build in the edge security and cache
  runtimes without warnings, with the managed WAF corpus run through them.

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
| Rule cost (zone rules) | 750,000 units per rule and per phase (the edge's default evaluation budget); 2,048 instructions per regex |
| Rule cost (managed rules) | 12,000,000 units per rule, 100,000,000 per phase executed |

---

## 11. Roadmap and extension points

The full capability analysis and the evidence behind it are in
`docs/research/`. Summary:

| Capability | Where it plugs in |
|---|---|
| Caching / CDN | A `cache` stage between router and dispatch; purges travel in the snapshot as data |
| WAF, rate limiting, bot, access | A small, typed policy language (`internal/policy`) shared by CP (validation) and edge (compiled evaluators). Rule phases run as pipeline stages. Modules contribute **signals** (bot score, identity) and **actions**; rules make the **decisions** |
| Secure tunnels | Outbound-only connectors; `tunnel:<id>` origins dispatched over multiplexed HTTP/2 |
| Traffic monitoring / analytics | Per-edge metrics and sampled logs, aggregated summaries in edge `Status` |
| Distributed fleet | Node registry, enrollment and identity, health-gated **progressive config rollout**, DNS-based traffic steering (provider-agnostic), drain |
| Edge compute | WebAssembly (WASI) runtime as a dispatch target; experimental |
| Storage, queues | Independent services with their own failure domains; see the research notes |
