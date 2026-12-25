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
    wire protocol), `x/crypto/acme` (ACME) and `x/net`. Tunnels run
    net/http's own HTTP/2 (D43); from `x/net` the product uses only
    `http2.StreamError` and `http2.ErrCodeRefusedStream` (to recognise a
    refused stream and retry it) and `netutil.LimitListener` (the control
    plane's connection cap); tests also use its HTTP/2 `Framer`,
    `hpack`, the deprecated `http2.Transport`/`ClientConn` as fake peers,
    and `x/net/http/httpproxy`. Every new dependency needs a written
    justification.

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
  ID from then on; with a shared `-token-file` it is known by `-edge-id`. An
  edge ID has 1 to 128 bytes of valid UTF-8 without control characters
  (`configsync.CheckEdgeID`): an edge does not start with another one, and
  the control plane answers it with 400, because it goes into log lines and
  warnings. `-config-file` (`FileSource`) runs a standalone edge from a
  static file.

**Process config versus desired state.** Process config comes from flags and
changes only on restart: listen addresses, the state directory, tokens and
keys (read only from files), the ACME directory, the edge's origin dial
policy (`-origin-allow-*`, `-origin-deny-cidr`, §6c), its connection and
DNS limits (§6b, §6h) and platform parameters (edge IPs, nameserver hosts,
platform zone). Two exceptions: the control plane's admin token files are
re-read when they change (§7), and an account key rollover replaces the
file behind `-acme-account-key-file` while the control plane runs (§6d).
Desired state is changed through the API and takes effect without a
restart. Platform parameters are CP process config that the compiler
copies into each snapshot, so all edges agree on them.

Flags that go into the compiled config (the platform parameters
`-edge-addr`, `-nameserver`, `-platform-zone`, `-hostmaster`,
`-proxied-ttl` and `-cdn-loop-token`, and `-zone-hsts`) reach the edges
with the next write after the restart, not with the restart itself: a
stable revision is not published again. While such a change is pending, a
WARN at start and a line of `GET /config/status` say so: `zone hsts: ...`
for `-zone-hsts` (§6c), `platform parameters: ...` for the others. For the
latter the control plane compiles the revision it serves again at start,
with its own flags and as of the time it was first compiled
(`control/platform_pending.go`). A different digest means that a flag
changed, or that this build compiles the same data differently; the line
does not say which. Any write publishes it.

The exception is a latest revision that was not stable yet when the control
plane stopped: held, rolling or halted. The restart itself publishes what
it compiles to now, as an ordinary rollout. If that differs from what some
edges may run already, it takes a new revision number, because an edge
never fetches a number again that it runs (§6e, "Restart safety";
`control/rollout_renumber.go`).

**How an edge degrades**

| Situation | Edge behaviour |
|---|---|
| CP unreachable at start, LKG present | Load the LKG and become ready; raise `stale` after `MaxStale`; retry with full-jitter backoff (retry n after a random delay in [d/10, d], d = 1s·2^(n-1), at most 30s; §6g) |
| CP unreachable at start, no LKG | Start with an empty snapshot; `/readyz` returns 503; DNS answers REFUSED; HTTP returns 503 |
| CP unreachable while running | Keep serving the current snapshot; health checks continue locally |
| Config fails `Load` | Reject it, keep the old snapshot, report the error, wait for a newer revision |
| The control URL answers a config that does not decode, or that no trusted key signed | Refuse it, with trusted keys before it is decoded (§6j). Keep the old snapshot, report the error at once, ask for the config again after a pause that grows to 30s (§6g) |
| Config holds a setting this edge does not know | Use everything else, leave the setting out, report it in `ignored_settings` (§4) |
| A zone needs something this edge does not have (`Zone.Requires`) | For a name that starts with `dns:`, answer REFUSED to the zone's DNS queries (§6b); for any other name, answer 503 `edge_too_old` for the zone's hosts (§6c). Serve everything else, report the names in `unmet_requirements` (§4) |
| Config schema newer than the edge supports | Reject it as an unsupported schema |
| Restart, and the revision on offer is one the watchdog reverted | With an LKG: keep running it, refuse the revision. Without one: run the revision, because a config with a fault is better than none (WARN `running a revision the watchdog reverted earlier: the edge ran no config`); it no longer counts as reverted |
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
  tlskex/                  TLS key exchange: per-path measurement, start-up self-test, Require (§6i)
  testenv/                 in-process full stack on 127.0.0.1:0 for end-to-end tests
  e2e/, conformance/       end-to-end and cross-component tests
  replay/                  the incident replay harness (test-only)
  archtest/                test-only: enforces the import rules below
```

**Import rules (enforced by `archtest`; the longest matching prefix wins)**

| Package | May import (internal) |
|---|---|
| `edgeconfig`, `edgeconfig/originaddr`, `policy`, `model`, `certs`, `connector`, `tlskex` | nothing (leaves; `model` uses miekg/dns for RDATA parsing, `certs` x/crypto/acme; `tlskex` the standard library only) |
| `store` | `model` |
| `configsync` | `edgeconfig` |
| `compile` | `model`, `edgeconfig`, `policy` |
| `rollout` | `edgeconfig`, `configsync` |
| `fleet` | `model`, `edgeconfig`, `configsync` |
| `control` | `model`, `store`, `compile`, `configsync`, `certs`, `edgeconfig`, `policy`, `rollout`, `fleet` |
| `api` | `control`, `model`, `store`, `configsync`, `edgeconfig`, `policy`, `rollout`, `fleet`, `tlskex` |
| `edge/...` | `edge/...`, `edgeconfig`, `configsync`, `policy`, `tlskex`. **Never** `model`, `store`, `control`, `compile` or `api` |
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
  `min_tls_version`, `auto_certificates`, `cert_issuer`, `websockets`,
  `hsts` (§6c), and the security, cache and pool settings of §7), and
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
- **Tunnel**: `name`, `description`, the SHA-256 of its current secret and,
  during a rotation's grace, of the previous one with its end; `auth`
  (secret, secret_or_key or key) and up to 8 connector public keys
  (§6k).

**Versioning** works at five levels:

1. The store **Rev** is global and increases by one per committed
   transaction. The store skips numbers that an edge names beyond its
   latest, normally only after it was restored from a backup (§6e).
2. Each object has a **Version**, used for the ETag and `If-Match`; a mismatch
   returns 412.
3. A config's **Rev** is the store Rev it was compiled from. **Epoch** is the
   store's identity, so a reset store is detected.
4. A config's **schema** guards the edges against a config they must not
   read. `edgeconfig.SchemaVersion` is the newest one a build reads. The
   compiler writes the lowest one the config needs
   (`edgeconfig.RequiredSchema`, 1 for every config so far).
5. The SOA serial is the zone's `ContentRev`.

**How an edge reads a config that is newer than itself** (D60;
`edgeconfig.Decode`, `edgeconfig/kept.go`). The digest of a config is
accepted in one of two cases:

1. It matches the settings this build knows, or the config has no digest (a
   file written by hand). If the file holds other settings too, no digest
   covers them, and they are dropped (`dropped_settings` of `check-config`):
   the edge's saved copy does not hold them either.
2. It matches the bytes that were received. The edge then runs the settings
   it knows and keeps the received content whole, with the settings it does
   not know (`Config.IgnoredSettings`: their paths, never a value).
   Everything that writes this config again (the last-known-good
   file, `configsync.WriteFile`) writes the received content, so its digest
   and its signatures stay valid. A build that decoded such a config cannot
   edit it: encoding a changed one fails (`edgeconfig.ErrEditedConfig`).

Otherwise the config is refused whole (`edgeconfig: digest mismatch`). A
signature covers the digest, so it covers the ignored settings too. For the
second case the first members of a config are `schema`, `epoch`, `rev`,
`digest` and `generated`, in this order, and the last one is `signatures`.

A config of a later schema is refused as such (`edgeconfig: unsupported
schema N (this build supports 1..1)`), also when a member in it has a type
this build cannot read.

**An edge with trusted keys is stricter with what its control URL answers**,
because it checks the bytes before it decodes them (§6j, D61). It knows only
the second case, so a setting that no digest covers is a digest mismatch
there, not dropped. It accepts one form of the encoding (below), and nothing
after it but one newline. `Decode` alone, which reads config files, the
last-known-good file, the in-process Hub's configs and the answers to an edge
without trusted keys, accepts white space, and in the first case any order of
the members. It reads one JSON value and nothing after it: extra bytes after
the config, or after the gzip stream it came in, or a damaged end of that
stream, do not matter to it if the config is whole. A config that is cut off
is refused either way.

**The form of the encoding is part of the contract**, not only its members
(`edgeconfig.Encode`). Edges in use refuse a config of another form that
their control URL answers:

- JSON as `encoding/json` writes it: no white space, HTML characters
  escaped. At most one newline follows.
- First `schema`, `epoch`, `rev`, `digest` and `generated`, in this order,
  in less than 4 KiB. The digest is 64 lowercase hex digits.
- Last `signatures`, absent when there are none: at most 8, in less than 1
  MiB. No signature has a member named `signatures`, at any depth.
- The digest is the SHA-256 of these same bytes, without the newline, with
  `rev` 0, `digest` empty, `generated` the zero time and `signatures`
  absent.

So a config that a JSON tool or a proxy wrote again is refused, even if it
says the same. If the form must change, raise the schema: edges then say that
they do not support the config, and still read its `epoch` and `rev`, which
have to stay where they are. `TestEncodingForm` fails when the form changes.

Edges older than this version know only the first case: they refuse a whole
config, for all zones, when it holds any setting they do not know, keep
their last good one, and the rollout halts.

**Adding to the config contract.** The rule: *for every new setting, and
for every new value of an old setting, decide what an edge does that does
not know it.* There are three decisions:

| Decision | When | What an edge does that does not know it |
|---|---|---|
| **ignore** | nobody is less protected than they think, and nothing wrong reaches a visitor, when the setting is left out | serves without it, reports it in `ignored_settings` |
| **requires** `<name>` | leaving it out is not safe, and the setting belongs to zones | refuses one service of the zones that need it (`Zone.Requires`), serves everything else, reports the name in `unmet_requirements` |
| **schema** `<number>` | leaving it out is not safe, and the setting belongs to no zone | refuses the whole config (`edgeconfig: unsupported schema N`), keeps its last good one for all zones; the rollout halts |

The name of a **requires** says which service the edge refuses
(`edgeconfig.Unmet`):

- A name that starts with `dns:` (`edgeconfig.RequiresDNS`) is for a setting
  of the zone's DNS answers. The edge answers REFUSED to every DNS query for
  the zone (§6b); HTTP goes on.
- Any other name is for HTTP and HTTPS. The edge answers 503 `edge_too_old`
  for the zone's hosts (§6c); DNS goes on.
- A setting that concerns both needs a name of each kind. Its line in
  `contract.txt` holds one of them.

A **schema** has a price: one connected edge that refuses the config halts
the rollout, and the edges that took the config go back. So while one such
edge is connected, the setting is in force nowhere, and no tenant's change
goes out. If the setting concerns the whole platform and older edges must
not serve without it, put a **requires** on every zone instead.

Ignoring is usually **not** safe for a member that narrows a rule (a rule
that skips other rules then skips more), a further request header in the
cache key, a limit on a service token, or a flag that takes an origin out
of service. If you cannot say why it is safe, use `requires`.

A new **value** in an old string is not an ignored setting: the edge knows
the setting, and each part of the edge does its own thing with a value it
does not know. A rule with an unknown action breaks its whole phase for the
zone, and with the default `fail_mode` most broken phases let every request
pass (the `access` phase, and one whose rules read access signals, block;
the `cache` phase bypasses the cache); an unknown `ssl_mode` is read as
`full`; an unknown phase is left out. Read that code before you decide. For
an edge that is already in use, run `check-config` of its version on a
config that has the value.

Checklist for a change of the contract:

1. Make the new member optional: absent when empty (`omitempty`; `omitzero`
   or a pointer for a struct or a time), and empty means the old behaviour.
   Never change the type or the meaning of a member, never remove or
   rename one, and never add a name that differs from another only in
   upper and lower case. A new member at the top level goes between
   `generated` and `signatures`. A signature may get a new member, but none
   named `signatures`. The contract has no maps: use a list of
   objects with a name, sorted by it. No member may be left out of the
   digest, except `rev`, `digest`, `generated` and `signatures`: edges in
   use would refuse a config that has such a member and a setting they do
   not know.
2. Decide, and write the decision into
   `internal/edgeconfig/testdata/contract.txt` (a new member) or
   `internal/conformance/testdata/vocabulary.txt` (a new value), at the end
   of its line: ` = ignore: <why>`, ` = requires: <name>` or
   ` = schema: <number>`.
3. For **requires**: add the name to `implements`
   (`internal/edgeconfig/config.go`), and let the compiler add it to
   `Zone.Requires` of every zone that uses the setting, also through a
   pool, a list or a tunnel, and of no other zone. The name starts with
   `dns:` if the setting concerns DNS answers; add two names if it concerns
   both. Test that an edge without the name answers 503 (or REFUSED to DNS
   queries) for that zone and serves the others.
4. For **schema**: raise `SchemaVersion`, and return the number from
   `RequiredSchema` for the configs that use the setting, and only for
   those. Every other config keeps the lower number, so older edges still
   read it.
5. A new string member with a fixed set of values also goes into the list
   `vocabulary` in `internal/conformance/vocabulary_test.go`.
6. Test that a config without the setting is unchanged, and that an edge
   restarts from a saved config that has it.
7. Write in the README's upgrade notes what an older edge does, and what to
   do before a downgrade.

What the tests ask. `TestContract` compares every member of the config with
`contract.txt`, the bodies of extension lines included, and `TestVocabulary`
compares every value that an edge interprets with `vocabulary.txt`. A new
one fails until its line is there with a decision; a new member must also
be absent when empty. The lines without a decision are what every edge of
this version knows; a hash in the test guards them, so a member or value
among them that is removed, renamed, moved or gets another type (the width
of a number included) always fails.

**After a release, never remove or change any line, also one with a
decision**: the edges of that release know the setting. The tests cannot
see it when a member or value with a decision and its line change together.
They also cannot see whether a decision is carried out: that the compiler
adds the name, or that `RequiredSchema` returns the number, is up to your
own test. `TestVocabulary` finds a new value only if it is written as a
string in `internal/model`, `internal/policy`, `internal/compile` or
`internal/edgeconfig`.

No setting uses `requires` or a higher schema yet. Whatever the decision,
an edge older than this version refuses the whole config, so every such edge
must be upgraded before the first control plane that sends a new setting
(README, "For this version").

**Extension lines** (`internal/edgeconfig/ext.go`, D49) are an older way to
add data: inside a string field that every edge decodes and treats as an
opaque name. Two features use them, because edges older than this version
accept them. New data does not need them; it gets a member of its own.

```
<name>
<ext-name> "/" <major> " " <body>
```

The first line is the field's old meaning. Readers skip lines whose
ext-name they do not know; a reader that knows the name but not the
major (1 to 4 digits) refuses that extension only. A restricting change
bumps the major; an addition that is safe to ignore keeps it. What
"refuse" means is up to the extension and always the safe side.

| Carrier | Extension | Body | If it cannot be read |
|---|---|---|---|
| `Policy.Bot.Version` | `challenge-keys/1` (§6l) | `{"accept":["<base64 key>"]}`, at most 1024 bytes, 1 key | only the signing key is accepted; load warning `zone <name>: accept-only challenge keys ignored: ...` |
| `Tunnel.Name` | `tunnel-auth/1` (§6k) | JSON: `mode`, `previous_secret_sha256`, `previous_secret_expires_at`, `keys` (`id`, `alg`, `spki`); at most 64 KiB, 8 keys | the tunnel refuses every connector; it never falls back to the secret |

An entry without such data holds the plain name alone. The members of
the two bodies are part of the contract and have lines in `contract.txt`.
An edge that ignores an extension line, or a member of its body, does not
report it anywhere: not in `ignored_settings`, not in `dropped_settings`
and not in the log. If ignoring it is not safe, raise the major.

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
   recursion, no root referrals). If the zone needs something for its DNS
   that this edge does not have, answer REFUSED too (below).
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

**REFUSED for a zone this edge is too old for** (§4). When a zone's
`requires` holds a name that starts with `dns:` and that this edge does not
have, the edge answers REFUSED to every query at or below the zone's apex,
over UDP and TCP, and does not read the zone's records. HTTP goes on.

- The answer has no records and no SOA. It is as large as the query, or 16
  bytes larger if the query carries only a client cookie.
- It says nothing about names, so a resolver tries the zone's other
  nameservers. A parent zone in the same config does not answer for the
  refused one. If the parent is the refused one, a DS query for a served
  child zone is REFUSED as well.
- TXT records for ACME dns-01 are refused too. If every edge refuses the
  zone, dns-01 cannot succeed.
- It counts in `edge_dns_queries_total{rcode="REFUSED"}` and under the
  zone's name in telemetry. It is no fault for the watchdog and halts no
  rollout.
- All REFUSED answers to one client prefix share the error budget of the
  response rate limit (below). A resolver network that asks for more gets
  some queries dropped or answered truncated, and after a minute
  `dns_rrl_active` is raised without an attack. It ends with the edge's
  upgrade.
- The load warning `dns: zone <name> needs "<what>", which this edge does
  not have: its DNS queries are answered REFUSED; upgrade this edge` raises
  `load_warnings`. The first 8 zones are named, then one line counts the
  rest.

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
   certificate is used only as a last resort. The key exchange follows
   Go's defaults (the post-quantum hybrids first; never enforced for
   visitors) and is counted under path `visitor` once the handshake
   completed (§6i).
2. **Ingress.** Set the request ID, client IP (from the connection), host and
   zone. A URI or header block over its bound gets 414 or 431
   (`request_too_large`). A path that the WAF, the router and the origin
   could read differently (a dot-segment, an encoded slash or backslash, a
   raw backslash, a `;`) gets **400** (`ambiguous_path`). Answer ACME
   http-01 tokens. A TLS host whose zone differs from the
   SNI zone gets **421**; an unknown host also gets **421**. A `CDN-Loop` that
   already contains our token gets **508**. A zone that needs something this
   edge does not have gets **503** (`edge_too_old`, below). Plain HTTP with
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
     a pooled connection. A transport takes at most 128 KiB of response
     headers from a direct origin, instead of net/http's 10 MiB: a tenant
     chooses what its origin answers, and each request would hold that much.
     Origins behind a tunnel have a limit of 1 MiB (§6h).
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
     failures are not dial errors, so they are never retried. Response
     headers over the limit are `origin_unreachable`, and a failure for the
     passive health checks (`server response headers exceeded 131072 bytes;
     aborted`). The WARN line `origin request failed` holds at most 512 bytes
     of the error, because net/http quotes what an origin sent.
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
6. **Access log.** One structured `slog` line (`http`) per request when
   `edge.Options.AccessLog` is set; it is off by default and no
   `platform` flag sets it. Its `tls_kex` field is the key-exchange
   label of the visitor's connection (§6i; `plaintext` for plain HTTP).

Only `internal_error` and `policy_unavailable` count as edge faults
(`edge_proxy_edge_errors_total`), which the watchdog acts on. The other
codes are the tenant's configuration or traffic: `origin_forbidden`,
`tunnel_unavailable`, `policy_limited` (§7, a rule cost or CPU limit failed
a mitigating phase closed, 503), the origin errors, and `edge_too_old`. The
rollout's 5xx gate (§6e) counts every 5xx as an error except
`edge_too_old`, and compares the candidate with the edges on the stable
revision, so a cause present under both cancels out.

**503 `edge_too_old`** (`edgeconfig.Unmet`, §4). When a zone's `requires`
holds a name that this edge does not have and that does not start with
`dns:`, the edge answers every request for
the zone's hosts that passes the checks before it (step 2) with 503,
`X-Edge-Error: edge_too_old` and `Cache-Control: no-store` (and the zone's
HSTS header over HTTPS). That includes WebSocket upgrades. No security
phase, no cache and no origin sees the request. DNS,
TLS handshakes, ACME http-01 answers and all other zones work as usual, and
DNS goes on sending the zone's visitors to this edge. The load warning
`proxy: zone <name> needs "<what>", which this edge does not have: its
requests are answered 503 edge_too_old; upgrade this edge` raises
`load_warnings`; the first 8 zones are named, then one line counts the
rest. The answers are counted in
`edge_errors_total{code="edge_too_old"}` and as `EdgeTooOld` in the `proxy`
section of `/status`. In the edge's gate figures they are requests, but not
errors: an old edge in the fleet neither halts a rollout for this reason
nor reverts its config.

A pool whose `strategy` is empty in a hand-written edge config (the
compiler always fills it in) is balanced round-robin with the load warning
`pool <id>: unknown strategy "", using round_robin`, which raises the
`load_warnings` alarm.

**Active health checks** are `http`, `https` or `tcp`. A `tcp` check passes
when the origin accepts a connection. For an origin without a port it dials
80 and 443 at the same time, each with the check's whole timeout, and
passes if one accepts: a pool does not know the `ssl_mode` of the zones
that use it. For an exact check, give the origin a port. A check of a type
this edge does not know runs as a `tcp` check, and the load warning says so
(`health: pool <id>: unknown health check type "<type>": it runs as a tcp
check, which only sees whether an origin accepts connections; upgrade this
edge`). Tunnel origins have no active checks.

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
- **Older edges.** An edge built before these fields rejects every config
  that carries a bundle (`edgeconfig: digest mismatch`, §4), keeps its last
  good config for every tenant and reports `Rejected`, which halts a staged
  rollout (§6e). Configs without a bundle are unaffected. Upgrade every
  edge before any pool that an enabled route targets gets an
  `origin_ca_pem`. (`TestContract` guards what such an edge knows, §4.)

**HSTS** (`internal/edge/proxy/hsts.go`, `control/zone_hsts.go`; D50). A
zone's `settings.hsts` (`enabled`, `max_age`, `include_subdomains`,
`preload`; §7) becomes `edgeconfig.ZoneSettings.HSTS` when it is enabled
**and** the control plane does not run with `-zone-hsts=false` (the flag is
on by default; `platform dev` is always on). HSTS protects only browsers
that have already received the header over HTTPS, not a visitor's first
visit (§11).

- **The edge owns the header of a zone with a policy.** On every response
  over TLS whose SNI is in the zone of the `Host` it sets
  `Strict-Transport-Security: max-age=N[; includeSubDomains][; preload]`,
  replacing the origin's: origin responses, cache hits (the header is set
  when a response is served, never cached), redirects, blocks and the
  edge's own errors. Everywhere else, plain HTTP included, it removes the
  header. The SNI rule keeps an answer on a connection opened for another
  zone's name from setting a policy.
- **A zone without a policy** is served as before: an origin's header
  passes through.
- **Older edges.** An edge built before `edgeconfig.ZoneSettings.HSTS`
  rejects every config in which a zone has a policy (`edgeconfig: digest
  mismatch`, §4). `GET /config/status` names the connected edges that are
  too old for HSTS as soon as the control plane sends it, or will with the
  next write (§7). `-zone-hsts=false` is for a fleet that still has such
  edges, and for an operator who does not want HSTS at all.
- **The flag changes the config, not the revision.** Changing it does not
  publish a revision that edges already run again; the next write does,
  and that can be one of the control plane's own, such as a certificate
  renewal or retry, seconds after the start. If the latest revision never
  became stable, the restart itself publishes it with the new flag value,
  under a new number (§2), and after a halted rollout it is then held for
  approval. At start, and in the `zone hsts: ...` lines of `GET
  /config/status` (§7), the control plane says when what it published does
  not match the flag. Browsers keep a policy for its `max_age`, so an
  operator who does not want stored settings sent gives `-zone-hsts=false`
  on the first start (README, "HSTS").
- **Turning it off is a rollout too**: an edge downgraded to a build
  without HSTS support while its last good config carries HSTS cannot read
  its LKG file (alarm `lkg_corrupt`) and serves nothing until a config
  without it arrives. The order is in README, "Downgrading an edge".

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

**Account key rollover** (`certs/acme_rollover.go`,
`control/secret_acme.go`; RFC 8555 §7.3.5; D52). `POST
/acme_account/rollover` replaces the account key; the account, its URL
and all certificates stay. It is make-before-break on disk:

1. Generate a key of the current key's type, write it to `<key
   file>.pending` (0600, synced, never over an existing file).
2. Send the key change to the CA (both keys sign it).
3. The CA agreed: rename the pending file over the key file and use the
   new key. The CA refused (a definite error): remove it; nothing changed.
4. The answer is unknown (a transport error, a timeout, 5xx, 408, 409,
   429): keep the pending file and ask the CA at once which key it knows
   (below). If it knows the new one, the rollover succeeded (200, with a
   warning). If the outcome stays open, the answer is 503
   `acme_rollover_unresolved` and the check repeats every minute.

A pending key is resolved by asking the CA which key it knows
(`newAccount` with `onlyReturnExisting`), at start, every minute, and
before an issuance if the last check is a minute old:

| The CA knows | Result |
|---|---|
| the pending key | it becomes the account key |
| only the current key | the current key stays in use; the pending one is removed by a check at least 5 minutes after the attempt (a request may still be in flight) |
| neither | the same, and then the current key is registered again |
| the check fails | unresolved; warning `acme_account_key_rollover_unresolved` in `GET /config/status` |

No account is registered while a key is pending, so a rollover never
leaves an orphaned account; issuance goes on with the current key once
the CA confirms it. A pending file that cannot be read, or that holds a
key this build cannot use, is kept, and read again at each check. One
that was read in full and holds no complete PEM block never reached the
CA and is removed (ERROR `acme: removed a pending account key file that
holds no usable key (the rollover never reached the CA)`). A start with
the key file missing and a pending file present fails: creating a fresh
key there could lose the account. A symbolic link or a file that is not
regular cannot be rolled over (409 `rollover_unavailable`), and neither
can an account the CA does not have yet. The directory URL's userinfo,
query and fragment are stripped from errors, logs and status, and texts
any reader may see name the pending file by its base name only.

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

0. At start, before the first publish: if another build may have compiled
   what the edges run, tunnels with keys, a mode or a grace are written
   again in one revision (§6k, "Rollback and roll forward"). After it, a
   WARN says when `-zone-hsts` or another flag that goes into the config
   differs from what is published (§2, §6c).
1. API write, then `store.Update`, which validates, dry-runs the compile,
   bumps the zone's `ContentRev` and commits revision N.
2. The store's `Watch` fires. The single publisher goroutine compiles under a
   `View`, signs the config with every `Options.SigningKeys` key (after the
   digest is final; unsigned without keys), checks the signed config as an
   edge trusting exactly those keys would (§6j: a config that fails is not
   published), checks its size and calls `Hub.Publish(cfg)`. Then it proposes the revision to the staged-rollout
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
   - None of the three shortcuts is taken while two or more live edges run
     other content under the stable revision's number (Restart safety).
     Such a revision takes the normal lane.
   - A revision with purge or challenge material **and** any other change
     takes the normal lane. `-rollout-lane` sets the default lane (normal,
     emergency or immediate); `Options.RolloutPlans` overrides a lane's
     stages.
5. **Release train.** While a candidate rolls, newer revisions wait: the
   latest is kept as `deferred` and proposed once the candidate completes
   or halts. It carries every change made meanwhile (configs are full
   state). A held candidate (no edge runs it) is superseded at once, and a
   rolling one only by content identical to the stable revision's (a
   revert), unless the candidate has that content too and passes stages.
   Without the train a steady stream of writes would restart the rollout at
   the canary forever. A challenge-only revision waits too.
6. **Halts.** The candidate halts, and every edge goes back to the stable
   revision, when:
   - an edge reports that it refused the candidate (`Status.Rejected`; which
     refusals count, see below) or reverted it, or an edge running it reports
     a panic;
   - its 5xx ratio exceeds the control group's (edges on the stable
     revision) by more than 0.02 (`MaxErrorRateDelta`), once both groups
     served 200 requests (`MinRequests`); below that the comparison
     abstains. Answers 503 `edge_too_old` count as requests, but not as
     errors (§6c);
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

   **Which refusals count.** An edge reports which revision a refused config
   claimed to be, and whoever answers it in place of the control plane can
   claim any number (§6g). So the Hub remembers the highest revision it has
   served each edge, and marks a refusal of a higher one as early when the
   edge first reports it (`EdgeState.RejectedEarly`; `Hub.report`). An early
   refusal halts no rollout and fails no wait (step 9); it only has a status
   line (§7). It stays early while the edge reports the same one, that is the
   same revision and reason, also after the Hub has served the revision.
   - A genuine refusal is therefore early if the edge reported it to this
     process before this process served it the revision, for example from
     before a restart of the control plane, or if the edge still reports a
     claim of the same number with the same reason. The edge does not take
     the revision, so the rollout halts by the apply timeout once it has
     reached the edge's stage. After a restart it begins again at the canary:
     in the normal lane that takes about 2, 4, 6 or 8 minutes for an edge of
     the first, second, third or last stage.
   - A watchdog's refusal of the config that the edge runs, with nothing to
     go back to (alarm `watchdog_no_fallback`), is never early: the edge took
     that config, and no apply timeout could halt the rollout.
   - Requests of an edge can overtake each other. A new refusal in a request
     that was sent (`sent`, §6g) before the last one received is dropped. If
     it still holds, the next request repeats it.

   An edge that ignores settings it does not know, or lacks what a zone
   needs, has applied the revision: that halts nothing (§4). An edge that
   refuses configs stays in the rollout, and halts each one whose revision
   it refuses, until it is upgraded or stopped. A stopped edge still counts
   for the live window (90s, `-live-window`). `GET /config/status` names
   each such edge with its reason (`edge_refuses_config`, §7), and the
   rollout loop logs the same line as a WARN once for each edge and refused
   revision, and again when the line takes its other form. New ones are
   logged at most once a minute for all edges together
   (`control/edge_configs.go`).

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
   One exception: an edge of an earlier build remembers a claimed number as
   fetched, says that it has it, and would never be sent the genuine
   revision. If its target is a revision that it refused early and has not
   been served, the Hub serves it the config it runs (`offerAgainLocked`).
   That changes nothing on the edge, and it asks for the target next.
   `Hub.Retarget` wakes the long-polls when targets move. In-process edges
   use `Hub.SourceFor(edgeID)`; `Hub` itself still serves the latest
   revision. Without the Target hook, every edge gets the latest revision,
   and `rollout.enforced` is false.
8. The edge runs `Load`. It builds a new snapshot and swaps it in
   atomically, then reconciles health checks and reports the applied
   revision. (The revision it already runs is skipped, and its last good
   config comes back without a rebuild.) It writes the LKG file when the
   config has passed the watchdog window. The rollout loop reads the
   reports every `-rollout-tick` (2s), and sooner when woken: after each
   publish, approve or abort, and, while a candidate rolls in a lane without
   bakes, whenever the Hub sees an edge report (at most one run per 100ms).
9. `GET /api/v1/config/status?wait_rev=N` blocks until every live edge has
   applied revision N or a later one, or until one of them refuses such a
   revision (502; early refusals do not count, step 6). With staging, that
   takes the whole rollout, and never ends for a held revision. The solvers
   of ACME challenges wait in the same way (`Hub.WaitApplied`). A halt by the
   apply timeout does not end a wait: it goes on until the edges have the
   revision or a later one, or to its own limit, for a certificate order 30
   minutes.

**Restart safety.** The rollout controller lives in memory; its state is
saved in `-rollout-state-file` (default: the store file plus `.rollout`,
mode 0600): the stable revision and its config, a halt, the change budget's
history and hold, and `compiler`, which numbers what the build that
compiled the running configs puts into them (1: tunnel authentication). A
build from before the member drops it when it rewrites the file, which is
how this one notices that another ran in between (D56). `proposed` is the
last revision proposed after the stable one, with its content digest and
the time it was compiled as of: edges may run it. A control plane that
compiles that revision differently at start, because a flag or the build
changed, first takes a new revision (WARN `rollout: edges may run the
latest revision with other content than this control plane compiles, ...`,
with the reason in `why`; D59), so one number never stands for two
contents. It does the same when nothing says how the latest revision was
compiled: there is no usable state file, or an older build wrote it during
a rollout, or most edges run the latest revision and the file does not tell
of it. The new revision is staged like any change. It waits for an approval
if most edges report other content for the latest revision than this start
compiles and the file does not tell of theirs: that looks like a restored
store (below), though a changed flag or build, or only time (a purge past
its retention, an ended grace), may be all there is to it. If the edges run
revision N and its config is not known, the rollout shows `stable` N with
`stable_known` false until the new revision completes. The guard then
compares the candidate with the config in the state file, if there is one,
and with this process's own compile of the data of N. Edges have no way
back meanwhile: when the candidate halts, those that run it keep it until a
later revision is approved, and an edge that runs nothing yet waits for the
stage that reaches it. The system item `recompiled` holds which revision
took the new number, so another restart before it completes goes on in
stages. It needs an approval if something was written since, or without a
state file, because a halt may have been lost; the latter also takes one
more revision. If the store refuses the new
revision, nothing is published (`last_error` says so) until it accepts one;
the rollout loop keeps trying. The file is not written before the first publish of a start, so
a stop before it leaves the next start what the file said. A file that a
start cannot use (another signing key, store epoch or format, damage, or a
config with settings that this build does not know) is renamed to
`<file>.unusable`: what that start publishes would make it wrong for the
next one. Nothing reads that copy again; it holds a config with its private
keys, so delete it once the cause is clear. The last cause is a downgrade
of the control plane (`... was written by a newer build of the control
plane: its config holds settings this build does not know and cannot
publish (...)`): the control plane edits copies of its stable config, and a
config with settings it does not know cannot be edited (§4). A recorded
halt and the change budget's history are lost with the file, and the next
revision waits for an approval if most edges run the newer content.
Approvals are not
saved: a candidate approved before a restart is held again. At start (lanes
other than immediate) every edge is held for one report round
(`-rollout-seed-wait`, 30s, at most 10m; longer if no edge has reported),
then the stable revision is decided from what the live edges report:
- The saved stable revision is trusted (its config re-signed with the
  current keys and published) unless most live edges of this epoch run
  newer revisions, which means the file is stale.
- Otherwise, if every live edge runs the same revision of this epoch, that
  one. If they run different ones, the stable revision is unknown and the
  next candidate is held for approval, unless the revisions differ only in
  their number (above). So it is if they all run a revision whose data the
  store no longer has as its latest, or one that was halted: a halt that
  the file records stays sticky although the edges run what it stopped.
- If every live edge runs a revision of another store epoch, the store was
  reset: the latest revision completes at once.
- **Seed hold.** If no live edge runs a revision of this epoch (a first
  deployment, new edges), or only ones that the store did not offer them
  and has not skipped (below), nothing tells what the fleet runs: every edge
  stays held, `GET /config/rollout` shows `seed_hold` with the reason,
  and the log says `rollout: SEED HOLD`. Approving the latest revision
  (`POST /config/rollout/approve {"rev":N}`) sends it to every edge at
  once. A first deployment without a state file needs that approval.

**A store restored from a backup** (D59) counts again through numbers that
edges know already, and an edge never fetches a number again that it runs,
that its watchdog reverted, or that did not load although it is signed as the
edge requires. So the store skips them (`store.Tx.SkipTo`,
`passNumbersInUse`): before anything is published if the state file names a
revision (stable, proposed or halted) beyond the store's latest, otherwise
once the edges' reports name one. After a start, that is before the stable
revision is decided. What the store holds is then a change like any other:
- With the state file, which has the config that the edges run, the guard
  compares the two and the change rolls out in stages. If most edges run a
  newer revision than the file's stable one, that one's config is unknown
  and the change waits for approval.
- Without the file it waits for approval too, as nothing tells the config
  that the edges run. So it does if the file came back with the backup,
  also after further starts or writes and if single edges run a revision
  that the backup has: this process's own compile of the store's data
  counts as what the edges run only if most of them do not say otherwise
  (`mostRunOther`). Edges from before `applied_digest` cannot say it for a
  number that the store has reached again, so with them a start or write
  before the approval lets the restored data roll out in stages without
  one. If the restored data was halted before the backup, the notice says
  so.
- If the store refuses the write, nothing is published or approved under a
  number in use. `last_error` says so and every `RolloutTick` tries again.

Edges report the digest of the config they run (`applied_digest`), so an
edge that runs other content under the *latest* number is found too: it was
away while the store was restored, or runs an older build's config that the
state file does not tell of. The latest revision then takes a new number
(WARN `rollout: edges know revisions that this store did not publish`, with
the first edges and the number it goes on with, `skip_to`; so is every skip
that a report causes). Edges from
before `applied_digest` are found by the number alone.

Reports must not be able to use up the numbers, or to keep the store
writing and the fleet waiting (`noteReportsLocked`):
- each edge has one turn per process;
- a number more than 1,048,576 beyond the latest is logged, at most once an
  hour, and otherwise ignored;
- after a turn that moved the store the next one waits a minute, and twice
  as long each time, up to an hour. This bounds the holder of a shared
  edge token, who can report under ever new edge IDs. An honest edge that
  reports meanwhile waits as long, but the highest number named is
  remembered: the next write or turn skips it at once. It also refuses the
  approval of a revision that is not beyond it (409, a later one follows),
  at most once an hour, so that such a holder cannot refuse them all.

Two more rules follow from other content under a number that is still in
service. While two or more live edges run it under the stable number, every
revision passes the stages of the normal lane, also one that changes
nothing, challenge material or purges alone (`assessLocked`): for those
edges it is a change. What holds a revision stays the same: a halt still
does not hold a revert or a challenge. One edge alone, which may not tell
the truth, has no such effect. And `GET /config/status` warns
`other_content:` with the edges, while their target is what they run
already; the next revision that completes its rollout replaces it.

**Stage membership after a restart** (D41). The controller works out each
stage, the canary included, from the edges and cohorts of its last
`Observe`. A stage now starts from a fresh view: before an unheld
candidate is proposed (a publish, the end of the report round, a deferred
proposal) and before a held one is approved, the control plane observes
the edges the Hub counts as live at that moment
(`observeFleetLocked`), and the rollout loop reads the Hub's edges with
the rollout lock held, so its next `Observe` is never older than the
view a stage started from. Before this, a stage could start from the
loop's last view, taken while the canary was still in its jittered
reconnect backoff: the first non-canary edge by rollout order stood in
and was served the candidate first (N1 in
`docs/research/replay-results.md`). Now:
- no stage starts before the report round is over (`RolloutSeedWait`,
  the bounded wait; never shortened);
- the canary stage targets the live edges of the `canary` cohort or, if
  none of them has reported yet, the first live edge by rollout order
  (fnv64a of the edge ID), which stands in until a canary-cohort edge
  reports; the stage then moves to that edge and the stand-in is
  retargeted to the stable revision, even if it already applied the
  candidate (`internal/rollout` recomputes membership at every `Observe`);
- an edge that first reports after the round counts from that report,
  as a new edge does. Set `-rollout-seed-wait` to at least the edges'
  report interval (15s by default) plus their reconnect backoff;
- the immediate lane has no report round, so a canary stage given to it
  through `RolloutPlans` can start right after a restart from the edges
  reported so far (the default immediate plan has no canary); stages
  started while a candidate rolls (a revert, a new epoch) have no canary
  and may use a view up to one tick old.

Cost: one `Hub.EdgesWithoutSummary` snapshot (O(edges), with the cohort
and target hooks per edge) per unheld proposal, per approval and per
loop run, taken under the rollout lock, so API calls that need that lock
can wait that much longer once per `RolloutTick`. Lock order:
rollout → Hub → fleet (read) → controller. That change added no flag,
metric, alarm, endpoint or log line. The state file is still format 1; it
has since gained the optional members `compiler` and `proposed` (above),
which an older build ignores and drops when it rewrites the file.

**Endpoints** (`GET /config/rollout` and `POST /config/preview` need the
read permission; approve and abort need the rollout permission, held by
the approver and admin roles, §7):

- `GET /config/rollout`: the state (`phase` idle, held, rolling, complete or
  halted; `candidate`, `stable`, `lane`, `stage`, `held` violations,
  `halt`, `sticky_halt` (a halt that still holds later revisions although
  the phase is another one, for example after a restart on the halted
  revision), `deferred`, `seeding`, `seed_hold`, `restored`, `budget`), plus
  each edge's target and applied revision, and `signing_keys` with
  `signing_key_algs` (§6j).
- `POST /config/rollout/approve {"rev":N}`: 409 `rollout_conflict` unless N
  is the held candidate (or, under a seed hold, the latest revision), and
  if edges know N with other content (above): the same data follows under a
  later number, which is the one to approve.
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
     `HTTPSource.NextFeed`, outside the staged rollout. Feeds are not
     signed. After a new feed an edge starts its next request at the
     earliest 1s after the last one, so a host that has a new feed ready each
     time cannot keep it busy. Failures are retried with the backoff of §6g.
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
  the same instant (replay R7). Enrollment retries the same way. An
  empty answer, or a config that decodes and is trusted, restarts the
  failure count (`ContactReporter`); for the health feed, any contact does
  (`FeedContactReporter`).
- A config that holds settings this edge does not know is a good config:
  the edge runs it without them (§4). It is fetched once, like any other,
  and logged once per content at INFO: `the config holds settings this edge
  does not know and ignores: a newer control plane wrote it`, with `epoch`,
  `rev`, `digest` and `ignored_settings`.
- With trusted keys, `HTTPSource` checks an answer while it arrives and
  decodes it only if a trusted key signed it (§6j, "Checked before
  decoding").
- **Refused configs.** A config received in full is refused if it cannot be
  decoded (an unsupported schema, a corrupt or truncated encoding, a digest
  mismatch (§4), more bytes than the edge takes) or, with trusted keys, if
  its signatures do not satisfy the policy. It is a `configsync.RejectError`
  with the version that the envelope, or else the response headers, claim.
  The edge keeps serving what it runs, and then (`syncLoop`):
  - it reports `Status.Rejected` and `Status.Error` at once, in a report
    request (`Flusher`, at most 5s), logs ERROR `config rejected; keeping
    the current config` and counts the refusal in `edge_rejects_total`;
  - it waits before the next poll, by a failure count of its own. Only a
    config that is handed to `Load` restarts this count. An empty answer
    does not: it proves nothing about who sends the configs, and checking
    one costs CPU time;
  - it asks for the same config again. No answer that failed the check
    decides what the edge asks for (`have` in the poll): otherwise one
    unsigned answer that names the next revision would make the edge miss the
    genuine config of that number. So an edge takes a revision that is signed
    again, now with a key it trusts. The price: while it refuses, it
    downloads and checks the config after every pause, every 16s on average
    at the longest, and logs, reports and counts each refusal.
- **Refused, but known** (`loadKnown`). The edge needs nothing from a config
  that names the revision it runs or one its watchdog reverted, whether it
  decodes or not. Nor does it from one that names its last good revision and
  has the same content (the digest is right, only the signatures are not):
  that brings the last good config back, as in an aborted rollout. Such an
  answer is no rejection, because the control plane would take one for a
  refusal of its own config and halt its rollout. The edge logs WARN `config
  refused; the edge needs none for this revision` with `epoch`, `rev` and
  `err`, waits as above, and asks from that version on.
- **Refused claims.** The version of a refused config is only what it claims
  to be. When the edge takes a config, it no longer reports a refusal of the
  same revision, or of a later one that was only such a claim
  (`takenLocked`). A signed config that does not load stays reported, and so
  does the refusal of an earlier revision, which the control plane then
  ignores. What it makes of a claim is in §6e, step 6.
- Transport errors, HTTP errors, a content type that is not a config and
  bodies cut short are not rejections; they are retried (WARN `config source
  unavailable; serving the current config`). HTTP has to show the cut: if a
  proxy sends no length and closes the connection early, or ends a chunked
  body there, the config is a corrupt one and is refused. The control plane
  always sends a `Content-Length`. A body that was cut short, or
  that did not arrive before the poll's deadline (45s), and an answer with
  the version the edge has (`configsync.AnswerError`) cost CPU time to check
  as well. They have a failure count of their own, with the same rule.
- A revert by the watchdog ends the poll in flight, or the pause between two,
  so its report does not wait.
- **Limits of the control link** (`configsync.LimitTransport`), for polls,
  reports, the feed, enrollment, rotation and a proxy's answer to CONNECT:
  64 KiB of response headers, and HTTP/2 frames of 16 KiB, because net/http
  quotes a whole GOAWAY frame in its error. Quoted status texts and content
  types are cut to 512 bytes and error texts to 2 KiB, so a log line stays
  short. None has a flag. A control plane sends less than 1 KiB of headers;
  the rest is room for proxies.
- Lines that Go's net/http client writes itself, through package `log`, are
  logged at debug level only (`slog.SetLogLoggerLevel` in `cmd/platform`,
  for all commands). There is one for every HTTP/2 frame it does not know,
  and others quote what a peer sent, so whoever answers for the control
  plane, or a tenant's connector, could fill the disk with them. At debug
  level nothing bounds them.
- `HTTPSource` reads the edge's own clock (`HTTPSourceOptions.Now`, which
  `assemble` sets to `edge.Options.Now`; the system clock otherwise). The
  send time `sent` (below), the last contact behind `stale` and the pause
  after a 404 therefore all move with a skewed edge, as its summaries do.
  Before, a clock given to the edge did not reach the source, which only
  tests could see (D57).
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
versions, the applied config's digest (`applied_digest`), the newest config
schema the edge reads (`max_schema`), what it leaves out of the applied
config (`ignored_settings`) and what zones need and it does not have
(`unmet_requirements`), gate counters since the applied revision, unhealthy
origins, connected tunnels, alarms, the telemetry summary of the interval
(C5, at most 64 KiB) and `summary_dropped`, the count of summaries it
dropped for size since it started (drops are counted, never silent). The
two lists hold paths and names, never a value; the Hub keeps at most 8
entries of 256 bytes of each and cuts the rest. An edge without
`max_schema` is older than this version. A control plane ignores members of
a report that it does not know, so edges may be newer than it. The first
periodic report comes at a random point of the first interval, so a fleet
started together does not report together. A state change (swap, revert,
rejection) is reported at once. At shutdown no new periodic report
starts, and:
1. a periodic or state report in flight gets up to 2s more to finish
   (`inFlightReportGrace`, unchanged);
2. servers, DNS and runtimes drain within `shutdownTimeout` (10s);
3. the final report runs (`finalReport`): its summary is marked `final`
   and handed to the source; a `configsync.Flusher` (`HTTPSource`) is
   flushed at once. A failed delivery is retried after 50ms, doubling up
   to 500ms (`Flush` for a Flusher, `Report` otherwise), until it
   succeeds or `finalReportTimeout` (3s, 2s before) has passed since the
   final report began; shutdown never waits longer for it.

The worst case is about 15.5s: 2s + 10s + 3s, plus up to 250ms of
telemetry rotation settle before each of the two reports. A final report
still undelivered increments `edge_report_errors_total` and is logged
once at WARN `final status report not delivered; the traffic of the last
telemetry interval is missing from the control plane's analytics` with
`err`, `attempts`, `within`, `interval_start`, `interval_end`,
`requests`, `dns_queries`, `boot` and `seq` (it replaces the WARN `final
status report not delivered`, which had `err` only). The counter is
incremented after the admin listener stopped (the HTTP servers are
drained before `finalReport` runs), so a stopping edge's undelivered
final report is visible only in its WARN log line (and, for numbered
edges, as a gap on the control plane).

**Alarms** (`Status.Alarms`, also on the admin `/status`; alarms never stop
serving):

| Alarm | Raised when |
|---|---|
| `stale` | the source has not confirmed the config for longer than `MaxStale` |
| `load_warnings` | the live config loaded with module warnings (degradations that did not reject it). A zone that this edge answers with 503 `edge_too_old` (§6c) or whose DNS queries it answers REFUSED (§6b) is one. Ignored settings alone do not raise it |
| `watchdog_no_fallback` | the watchdog judged a revision faulty but has no last good config to revert to |
| `lkg_write_failed` | the last-known-good file could not be written |
| `reverted_write_failed` | the list of reverted revisions could not be saved, so a restart could re-apply one |
| `cert_expiring:<id>` | a name stops being covered by a valid certificate within the lead: max(7 days, min(25% of that certificate's validity, 30 days)), inclusive |
| `cert_expired:<id>` | no certificate of a name is valid, and a handshake serves this one as a last resort |
| `zone_throttled:<zone_id>` | the zone's policy CPU share has been failing its phases for a minute, without a pause of 10s; clears after 10s without one; at most 16 zones named |
| `dns_rrl_active` | DNS response rate limiting has been limiting responses for a minute, without a pause over 10s (a reflection attack, a random-subdomain flood, a large resolver over its budget, or many queries for a zone this edge answers REFUSED); clears a minute after the last limited response (§6b) |
| `conn_limited:<listener>` | the listener (`http`, `https` or `tunnel`) refused connections in every second of the last minute (gaps of at most 2s; a wait at the global cap counts throughout); clears after a minute without a refusal; at most 3 (§6h) |
| `admin_plaintext` | the admin listener serves plain HTTP on a non-loopback address without `-admin-insecure-plaintext` (§6h) |
| `pq_unavailable` | the start-up key-exchange self-test failed: this process cannot negotiate a post-quantum hybrid, its defaults no longer pick one, or no test certificate is allowed in this process (`tlskex.ErrSelfTestCertificate`; not reachable with Go 1.27.5's `tlsauth` values, under which the self-test now uses an ML-DSA-65 certificate) (§6i) |
| `control_link_classical` | the most recent recorded handshake with the control plane negotiated a classical group; clears when a later one is hybrid (§6i) |
| `control_link_plaintext` | the control plane URL is `http://` to a host that is not loopback (§6i) |
| `control_kex_refused` | with `-control-kex require`: the most recent control-plane request failed in the TLS handshake with the control plane, or was not sent because the self-test failed; never for the handshake with an `https://` proxy or a refused CONNECT (§6i) |
| `tunnel_kex_classical:<tunnel_id>` | the most recent authenticated connector connection of that connected tunnel negotiated a classical group; at most 16 tunnels (§6i) |
| `unsigned_config` | `platform edge -control` runs without `-trusted-key-file`, so config signatures are not checked (§6j) |
| `lkg_untrusted` | the last-known-good config read at start fails the trust policy (a required algorithm without a valid signature, or an invalid signature of a required algorithm) and is not served; trusting a key of an algorithm that is not required never raises it; clears when a verified config is installed (§6j) |
| `lkg_corrupt` | the last-known-good file exists but cannot be read back intact (digest mismatch, bad or truncated encoding, a schema newer than this build, unreadable); it is not served; clears when a new last-known-good file is written (§6j). An edge downgraded to a build older than this version raises it when the file holds a setting that build does not know |
| `sig_alg_unsigned:<alg>` | `<alg>` is trusted but not required, and the live config or the config the last-known-good file holds has no valid signature of it: do not require it yet (§6j) |
| `sig_alg_requirable:<alg>` | `<alg>` is trusted but not required, and the live config and the config the last-known-good file holds carry a valid signature of it: it can be required (§6j) |
| `enrollment_failed:<class>` | only on the enrollment status server, while an edge enrolls: the class of the last failed attempt (`edge.AlarmEnrollmentFailedPrefix`; §6h) |

The list is sorted and holds at most 64 alarms (`configsync.MaxAlarms`);
the ID inside an alarm (certificate, zone, tunnel) is clipped to 128
bytes.

**Edge metrics** (admin `/metrics`, Prometheus text): config (`edge_config_rev`,
`edge_config_age_seconds`, `edge_last_contact_age_seconds`, `edge_alarms`,
`edge_config_warnings`, `edge_ready`, `edge_watchdog_state`,
`edge_rejects_total`, `edge_reverts_total`, `edge_report_errors_total`,
`edge_summary_dropped_total`, `edge_status_truncated_total`), proxy
(`edge_proxy_*`, including `edge_proxy_origin_forbidden_total`, and
`edge_errors_total{code}`, which counts 503 `edge_too_old` under that
code), security
(`edge_security_*`, including `edge_security_budget_exceeded_total`,
`edge_security_zone_throttled_total`, `edge_security_limit_fail_closed_total`,
`edge_security_zone_cpu_seconds_total` and the gauge
`edge_security_zones_throttled`), cache (`edge_cache_*`), DNS and steering
(`edge_dns_*`, §6b), tunnels and origin health. The connection guard
(§6h) adds:

| Metric | Type | Labels |
|---|---|---|
| `edge_conns_open` | gauge | none: open connections of the HTTP and HTTPS listeners |
| `edge_conn_refused_total` | counter | `listener` (`http`, `https`, `tunnel`) and `reason`: `per_ip`, `per_prefix` and `global` for http and https; `preauth_global`, `preauth_per_ip`, `preauth_per_prefix` and `preauth_evicted` (a pre-auth connection reset to give its slot to a new one, §6h) for tunnel (10 series used, at most 16) |
| `edge_response_write_timeouts_total` | counter | none: responses failed by the write-idle timeout (not the server's own final flush, below) |
| `edge_http2_errors_total` | counter | `type`: one of 33 net/http error names (such as `over_max_streams`, `too_many_early_resets`, `stream_idle`; since Go 1.27 also `bodyless_content_length` and `duplicate_content_length`, request smuggling shapes, `trailers_too_large` and `unparsable_priority_update`, and since Go 1.26 `userinfo_in_authority`), `frame` for malformed frames, or `other` (at most 41 series) |

DNS defenses (§6b) add `edge_dns_rrl_dropped_total`,
`edge_dns_rrl_slipped_total`, `edge_dns_udp_shed_total` (counters, no
labels) and `edge_dns_cookies_total{result}` (`valid`, `invalid`, `new`,
`malformed`; all four at 0 from start, absent with cookies off).

Tunnel authentication (§6k) adds, with every series at 0 from the start:
`edge_tunnel_auth_total{method}` (counter: authenticated hellos; `secret`,
`secret_previous`, `key`), `edge_tunnel_auth_failures_total{reason}`
(counter: hellos refused after TLS; `malformed`, `alpn`, `version`,
`unknown_tunnel`, `bad_secret`, `previous_expired`, `secret_not_allowed`,
`key_not_allowed`, `unknown_key`, `bad_signature`, `no_exporter`,
`too_many`, `shutting_down`) and `edge_tunnel_connections{auth}` (gauge:
live connections by the same three methods, as the current config sees
them). They have no tunnel label. No alarm was added.

Config signatures (§6j) add `edge_config_sig_unverified_total{alg,reason}`
(counter: configs accepted without a valid signature of a trusted
algorithm that is not required; `alg` `mldsa65` in practice, as
`ed25519` is always required while trusted; `reason` `unsigned` or
`invalid`) and the gauges `edge_sig_algs_unsigned` and
`edge_sig_algs_requirable` (how many `sig_alg_unsigned:<alg>` and
`sig_alg_requirable:<alg>` alarms are raised).

While an edge enrolls, the enrollment status server (§6h) serves its own
`/metrics`: `edge_ready` 0, `edge_alarms`, `edge_enrolling` (gauge, 1),
`edge_enrollment_attempts_total` (counter),
`edge_enrollment_failures_total{class}` (counter; `class` one of
`kex_refused`, `certificate`, `tls`, `proxy`, `dns`, `connect`,
`timeout`, `http_status`, `other`, a series only once that class failed)
and `edge_tls_handshakes_total{path,group}` (the enrollment requests'
`control_client` handshakes). The `edge_enrolling` and
`edge_enrollment_*` series disappear when the edge's own admin server
takes the listener over.

Key exchange (§6i) adds `edge_tls_handshakes_total{path,group}` (counter;
8 paths × 11 groups, at most 88 series; it includes the handshakes
recorded before the edge registered it) and
`edge_tunnel_kex_classical_untracked_total` (counter, no labels: classical
tunnel connections not tracked for `tunnel_kex_classical` because 16
tunnels already were).

**Summaries and analytics.** The Hub queues each edge's telemetry summaries
for one reader, the analytics collector. The collector declares itself
when it is created (`Hub.QueueSummaries`, in `control.New`, before any
edge can report), unless `-analytics-interval` is negative (collector
off). With the collector off, `Service.Analytics` fails with
`control.ErrNotConfigured` (`not configured: analytics is not collected
(the collector is disabled: negative -analytics-interval); there are no
traffic figures and no gap counts`) and both analytics endpoints answer
404 `not_configured` (§7), after their parameter checks and, per zone,
the zone lookup; before, they answered a window of zeros, every minute
`partial`, which read as no traffic and no gaps. The rule is "interval
negative and no pass has run": `Service.CollectAnalytics`, which nothing
in the product calls, makes queries answer again. The control plane logs
INFO `analytics collector disabled (negative analytics interval): edge
telemetry summaries are not collected and analytics queries answer that
analytics is not configured` (`component=analytics`) at start. An
enabled collector before its first pass still answers 200 with `partial`
true and `passes` 0.
- Queue bounds: up to 4 summaries per edge besides the newest, and at most
  32 MiB of backlog over all edges, oldest dropped first. The newest
  summary is the same bytes as the edge's status, so the Hub's summary
  memory is at most `MaxEdges` × 64 KiB plus 32 MiB.
- Without a reader the Hub keeps only each edge's newest summary.
- A summary dropped unread (pushed out of the backlog, or replaced while
  no reader is declared) is counted (`ingestion.hub_evicted`). The edge's
  next summary carries the count (`dropped`) and `dropped_since`, a time
  on the edge's clock before which none of the dropped ones ended, so the
  collector sees a gap even for an edge it never saw before (shifted by
  the carrier's placement offset for an edge that stamps its send time).

Every `-analytics-interval` (default 5s, at most 15s) the collector folds
every summary that arrived since its last pass into a rolling window
(`-analytics-window`, default 60m, at most 3h). Gaps are counted
(`ingestion.gaps`) and their minutes are marked partial:
- a summary that starts later than the edge's last End;
- for an edge with no End yet, a summary handed out after drops: the gap
  reaches back to `dropped_since`, and at least as many intervals as
  `dropped` of this summary's length (at most the window plus a minute);
- for an edge with no End yet, drops before a summary that cannot be used
  (a duplicate, or one that does not decode): one gap, from
  `dropped_since`'s minute to the current one.

**Numbered summaries** (D39). The edge's summary JSON carries `boot` (16 random
hex characters, new for every telemetry Collector, so at every edge
start, in-process restarts included), `seq` (1, 2, ... per interval, in
the order the intervals end; an interval discarded by `Collector.Reset`,
which has no product caller, uses up its number) and `final` (only on the
summary of the report sent at a graceful stop). The numbering travels
inside the summary bytes, so Hub de-duplication and re-sends are
unchanged. The collector reads `boot` (clipped to 64 bytes) and `seq`
only when both are present and `seq` > 0; summaries without them (older
edges) keep the time chain above exactly. `configsync.EdgeSummary` gains
`received`, when the Hub first queued the summary on its own clock, and
`sent`, the edge's send time (below): the carrier offset places the
control plane's start on the edge's clock (first sight of an edge only)
and, for stamped edges, places each summary on the control plane's
clock; `received` tells when a boot last delivered a summary. For numbered edges the numbers decide:
- a `seq` that skips within a boot (a summary lost in transport, evicted
  by the Hub, dropped as oversize by the edge or rejected as malformed)
  is one gap, `ingestion.missing_summaries` += the skipped numbers (Hub
  drops are not counted again on top), and the minutes from the boot's
  last End to the next Start are partial;
- a contiguous `seq` is never a gap, even when the times jump (a clock
  step: a false gap before);
- if the edge's clock went back across a gap within a boot, the gap
  cannot be placed: `unplaced_gaps` +1 (also in `gaps`), and the minute
  of the summary that showed it (or the current minute, if that one is
  outside the window) is partial instead;
- a clean restart (the previous boot's `final` summary arrived and the
  new boot starts at 1) is no gap; a new boot starting above 1 has its
  own earlier summaries counted missing;
- an edge first seen with `seq` above 1 (PD-1c: for example its first
  summary after a control-plane start, lost in transport): the judgement
  waits for the boot's next summary (normally delivered at once), or
  `analyticsDeliveryGrace` (45s) after the first one's receipt, or the
  boot's end; a summary the Hub dropped just before (`dropped` set) is
  judged at once. Then one gap, `missing_summaries` +=
  min(seq-1, ceil((Start - the control plane's start on the edge's
  clock) / interval length)), and the minutes from the control-plane
  start to Start are partial. The clock offset is the largest carrier
  offset over the boot's summaries (below). Summaries that ended before
  the control plane started are neither counted nor marked.

**Send times, clock offsets and placement.** `HTTPSource` stamps every
poll (`configsync.PollPath`) and report-only request
(`configsync.ReportPath`) with `sent`: the edge's wall clock when the
request is built, UTC, nanoseconds, no monotonic reading (about 40 bytes;
omitted when zero). The handler records it, and the Hub keeps it with
the summary (`EdgeSummary.Sent`, UTC) next to `received` (the Hub's
clock); a re-sent summary keeps the `sent` and `received` of its first
arrival, and `Hub.Report` in process never stamps. The stamp lies
outside the status, so it does not count against `MaxSummaryBytes`
(64 KiB) or the 32 MiB backlog; `MaxRequestBody` (1 MiB) is unchanged. A
`sent` that is not RFC 3339 makes the request malformed (400), as a
malformed `Status.Reported` does; any well-formed time is kept (year 0,
1970, 9999) and bounded by analytics. An older control plane ignores the
field (its decoding allows unknown fields).
- **Carrier offset** (`carrierOffset`): the larger of two lower bounds
  of the edge's clock offset, `sent - received` (low by that request's
  transit) and `reported - received` (low by however long the status
  waited, a wait for a poll included). `reported`'s bound is the larger
  only when the edge's clock stepped back between building the status
  and sending it; with a usable send time it is used only if at most
  +24h. Without a usable send time (an older edge, or one ignored) the
  offset is `reported - received`, unbounded, as before.
- **Bound.** A send time more than 24h (`analyticsMaxClockOffset`) from
  `received` is ignored and counted in `ingestion.send_times_ignored`
  (compared with `time.Sub`, which saturates, so nothing overflows); the
  summary is then treated like an older edge's.
- **First sight.** A boot's offset estimate is the largest carrier
  offset over its summaries: each is a lower bound below the true offset
  by a one-sided, heavy-tailed delay, so the largest is the tightest (a
  minimum-delay estimate; a mean or EWMA would be biased low by every
  slow request). It is used only for the first-sight judgement above,
  which still waits for the next summary, 45s or the boot's end.
- **Placement.** A summary from an edge that stamps its send time is
  filed in the minute of End minus its own carrier's offset
  (`placementOffset`, `ingestJob.adj`), that is at `received - (sent -
  End)` on the control plane's clock, when that offset is more than 1s
  either way (`analyticsSkewTolerance`); otherwise in the minute of its
  End on the edge's clock, as before (NTP-synced edges change nothing).
  It is late by that one request's transit at most and, for an honest
  edge (End not after `sent`), never after it arrived. Each summary uses
  its own carrier's offset, not the boot's maximum: after a backward
  clock step the maximum is stale and would file every later summary
  that much too early (a boot-maximum variant fails
  `TestAnalyticsPlacementFollowsAClockStep`). `late`, `future` and the
  edge's last minute are judged on the placed minute, and every partial
  range of a gap (a skipped `seq`, restart gaps, the first-sight gap, a
  boot's lost last interval, Hub-drop gaps from `dropped_since`) is
  shifted by the same offset (a boot's own, `anBoot.adj`, for the last
  two), so partial markers line up with the data. A summary is placed
  once, when a pass folds it; no count moves afterwards. Before, an edge
  90s behind had its traffic filed 90s early, so a minute already
  answered complete gained requests 45s after it closed, and an edge
  3m30s ahead had every summary dropped as `future`. A stamped summary is
  now `late` or `future` only if it claims to have ended long before or
  after its own request was sent.
- Older edges (no `sent`) keep the previous behaviour exactly: offset
  from `reported - received`, placement on their own clock.
  `analytics_seq_test.go` and `analytics_end_test.go` pass unchanged.

Memory: `configsync` `queuedSummary` 136 to 160 bytes, `EdgeSummary` 128
to 152, `pollRequest` 56 to 80, `reportRequest` 24 to 48; the Hub's heap
with 10,000 edges each holding 5 queued summaries grew from 16,403,664 to
18,964,768 bytes (+256 bytes per edge, the per-edge slice's size class).
The collector's per-edge state is unchanged (`anEdge` 568 bytes,
`anBoot` 144); `ingestJob`, which lives only during a pass, grew from
152 to 184 bytes (go1.27.5, amd64).

**Boots that stop without their final summary.** Such a boot lost its
last interval (its final report was not delivered, or it crashed). The
collector takes it as stopped when:
1. a newer boot of the edge began at or after its last End (a restart:
   the gap runs to the new boot's Start);
2. the Hub no longer counts the edge as live (`HubOptions.LiveWindow`,
   `-live-window`, default 90s after its last poll or report): the edge
   stopped for good or is cut off;
3. a newer boot of the edge reports and the Hub has received none of
   this boot's summaries for `LiveWindow` plus the boot's longest
   interval (a restart across which the edge's clock went back, or two
   processes under one edge ID, the older of which stopped);
4. a third boot of the edge appears (two boots are kept per edge).

In cases 2 to 4: `gaps` +1, `missing_summaries` unchanged (the lost
interval's number is unknown), and the minutes from the boot's last End
to last End plus its longest interval are partial, on the boot's own
clock. The gap is counted once: if the boot reports again later (a
partition that healed), the numbers it skipped go into
`missing_summaries` without a second gap, and a restart after that
continues the same gap. Detection takes about `LiveWindow` after the
edge's last contact (case 2), or `LiveWindow` plus one interval after the
old boot's last summary (case 3). An edge that delivers no summary for
longer than the live window and then continues the same boot without a
skip (a suspended host) is counted once as such a gap, and not
un-counted. Older edges mark no final summary and are never judged this
way.

**Forgotten edges.** An edge analytics forgets (not live, no data left in
the window, for example a partition longer than the window) keeps its
two boots: at most `configsync.MaxEdges` (10,000) such edges, a few
hundred bytes each, then an arbitrary one is dropped. When it reports
again under the same boot its numbers continue (`missing_summaries`
counts exactly the skipped numbers); an edge whose boots were dropped is
judged as a first sight.

There are no control-plane metrics for ingestion (there were none
before); `missing_summaries` and `unplaced_gaps` are on `GET
/api/v1/analytics` only, and the counters only increase.

Before this revision the Hub queued nothing until the collector's first
pass (one interval after start), so an edge that sent two or more
summaries in that time (a periodic report and a final one at a graceful
stop, or a report interval shorter than the analytics interval) lost all
but the last, with no gap and no eviction counted.

On the edge, `telemetry.Collector.Rotate` waits for observations still in
progress on the interval it ends (at most 250ms of real time). Past that
the summary is marked truncated (the control plane shows its minute as
partial) and the edge logs at warn `telemetry interval ended with an
observation still in progress; its summary is marked truncated`. Before,
an observation being written at the moment of a rotation could be lost
or counted in the totals but not in its zone, silently. (A request is
recorded when it completes, so a request still running at a rotation
simply counts in the next interval.)

`GET /api/v1/analytics` and `GET /api/v1/zones/{zone_id}/analytics` serve
the window (§7).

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
   `ConnLimitExempt` skip steps 2 and 3, and only those.
2. Per key, fewer than `TunnelPreAuthPerIP` (4) connections in their
   handshake, else reset (`preauth_per_ip`).
3. Per IPv6 /48, fewer than 4 times that (16), else reset
   (`preauth_per_prefix`).
4. One of `TunnelPreAuthMax` (1024; 256 before) slots, taken without
   waiting. When none is free, **fair eviction** (D37): every connection,
   exempt or not, belongs to a client group, its IPv4 address (/32) or
   IPv6 /48. A newcomer whose group holds n slots takes the oldest
   pre-auth connection of a group holding the most slots, if that group
   holds at least n+2; the evicted connection is reset
   (`preauth_evicted`, counted once per evicted connection, keyed by its
   group). Otherwise the newcomer is reset (`preauth_global`). A group
   holding one slot is never evicted, so a reconnect storm after an edge
   restart still completes its handshakes. An exempt address holding
   every slot loses its oldest to each newcomer; an IPv6 /48 mixing
   exempt and non-exempt /64s is one group for eviction, and the caps of
   steps 2 and 3 count only its non-exempt slots.

The victim is found in O(1) (groups kept in levels by slot count); giving
a slot back costs O(slots of its group), at most `TunnelPreAuthMax` in
all, with at most `TunnelPreAuthMax`+1 levels. The TLS handshake and the
hello must finish within 5s (`PreAuthTimeout`; 10s before, as
`HandshakeTimeout`, now a deprecated alias). The slot is given back as
soon as the hello is authenticated, before the OK reply, the HTTP/2 setup
and registration (before, when the handshake function returned). A
handshake that fails gives its slot back before the client can see the
end: before the one-line refusal (ALPN not negotiated, hello line too
long, malformed hello, unknown tunnel, bad secret, per-tunnel connection
limit) or, without one, before the close (TLS failure, `PreAuthTimeout`).
A connector that sees the refusal or the close and dials again at once
finds the slot free; before, with every slot taken, that redial could be
reset in the microseconds before the slot came back (the cause of the
`TestHandshakeTimeout` flake; `TestPreAuthSlotFreeWhenClientSeesClose`).
A TLS alert that crypto/tls writes inside the failing handshake still
reaches the client before the slot is given back. A connection being
refused is uncounted only while the edge writes its refusal (1s write
deadline) and closes. An
evicted connection is closed at once (`connguard.Reject`: linger 0, then
close): one in its TLS handshake fails it (`tunnel tls handshake failed`,
at debug; info with `-tunnel-kex require`), one awaiting its hello is
rejected as `bad hello` (info `tunnel connection rejected`). Only one
evicted after its hello was read and authenticated, but before it gave
its slot back, is logged at info `tunnel connection rejected` with
`reason` `pre-auth slot evicted` (and `tunnel`, `connector`, `remote`)
and fails with `tunnel: pre-auth slot evicted`. The eviction itself is
always counted (`preauth_evicted`) and logged by the refusal WARN line
(below). Refused connections are reset at once instead of queueing in the backlog.
`OnRefuse` (metric, alarm, log) now runs before the reset, for every
reason, so a client never sees the RST before the refusal is counted
(this was the `TestPreAuthGlobal` flake). Refusals and evictions feed
`edge_conn_refused_total{listener="tunnel"}`, `conn_limited:tunnel` and
the refusal log: an eviction is logged with the usual WARN line,
`client` being the evicted group and `limit` `TunnelPreAuthMax` (not a
per-client cap; the line's advice to exempt the prefix does not apply to
an exempt group, and the wording is kept for log parsers);
`preauth_global` is still not logged per client.

**Memory** (Go heap and stack on the edge, go1.27.5 linux/amd64, measured
with 512 connections held by a separate process): about 11 KiB idle,
about 18-24 KiB during an ordinary handshake (reviewers measured up to
about 35 KiB), about 13-17 KiB after it while the hello is awaited.
crypto/tls buffers a partial handshake message before it parses it, so
a stalling client sets the worst case. A client can make a pre-auth
connection cost about 570 KiB: it completes the ServerHello, then sends
all but the last byte of a 256 KiB handshake message and stalls until
`PreAuthTimeout`. The message is a Certificate message, which crypto/tls
accepts up to 256 KiB (`maxHandshakeCertificateMsg`) once the version is
negotiated, even when the server did not request a client certificate;
the tunnel listener accepts TLS 1.2 unless `-tunnel-kex require`, so the
client can send it in plaintext, with no cryptographic work. A 64 KiB
ClientHello (the largest crypto/tls accepts before the version is
negotiated) stalled one byte short costs about 175 KiB, and about 110 KiB
when 4 or more bytes short (the buffer then stays at 64 KiB). Measured
with a standalone crypto/tls server (go1.27.5 linux/amd64, 200
connections held by a separate process, heap and stack in use after GC):
566 KiB, 174 KiB and 110.6 KiB per connection; the registry adds its own
per-connection state on top. So the slots take at most about 570 MiB at
the default 1024 (about 140 MiB at 256), plus kernel socket buffers.

Measured: a real connector attached in about 2-11 ms (the tests assert
under 2s) while 64 IPv4 sources held and redialled all 256 slots
(`PreAuthMax` 256), while 16 IPv6 /48s × 4 /64s × 4 did, and while one
exempt address (127.9.0.1, in exempt 127.9.0.0/16) did with 276 holders;
against the previous registry (or, for the exempt case, the previous
eviction code) none attached within 2s. What is left is in §11, known
limitations.

**Tunnel HTTP/2** (`internal/edge/tunnel`, `internal/connector`; D43).
After the hello both sides run net/http's own HTTP/2 with prior knowledge
(`http.Protocols` with only `UnencryptedHTTP2`) over the authenticated
TLS connection. That change left ALPN at `platform-tunnel/1`; since then
a connector with a key negotiates `platform-tunnel/2`, which differs only
in the hello (§6k). No product code uses
the deprecated `x/net/http2` Server, ConfigureServer, ServeConn,
Transport or ClientConn any more (the connector's and registry's tests
still drive fake peers with `http2.Transport`/`ClientConn`). D43 changed
no flag, metric, endpoint or alarm. The
settings carried over, x/net name first:

| Side | Before (x/net) | Now (net/http) |
|---|---|---|
| edge client, one `http.Transport.NewClientConn` per connection | DisableCompression | `Transport.DisableCompression` |
| | StrictMaxConcurrentStreams | `HTTP2Config.StrictMaxConcurrentRequests` |
| | MaxHeaderListSize 1 MiB | `Transport.MaxResponseHeaderBytes` 1 MiB - 320 (net/http adds 320; SETTINGS_MAX_HEADER_LIST_SIZE stays 1048576) |
| | WriteByteTimeout 30s | `HTTP2Config.WriteByteTimeout` 30s |
| | `ClientConn.Ping` every `PingInterval` | the same loop, the PING sent as a `RoundTrip` with Method `":ping"` and no URL |
| connector server, one `http.Server` per connection | MaxConcurrentStreams 250 | `HTTP2Config.MaxConcurrentStreams` 250 |
| | ReadIdleTimeout 45s | `HTTP2Config.SendPingTimeout` 45s |
| | PingTimeout 15s | `HTTP2Config.PingTimeout` 15s |
| | WriteByteTimeout 30s | `HTTP2Config.WriteByteTimeout` 30s |
| | fixed 10s client-preface timeout | `Server.ReadHeaderTimeout` 10s (bounds only the wait for the preface) |

The SETTINGS frames and connection window updates on the wire are the
same as before on both sides. The edge client is never idle-closed and
has no read-idle health check, as before. Liveness is unchanged: the
edge pings every tunnel connection every `PingInterval` (15s) whatever
it carries, and a ping not answered within min(max(PingInterval, 1s),
15s) detaches the connection (INFO `tunnel connector detached`, reason
`ping failed: <error>`, typically `ping failed: context deadline
exceeded`): at most 30s to notice a dead or deaf connector. net/http
keeps the `":ping"` request for x/net's `ClientConn.Ping`, which makes the
same call, so the mechanism is the one used before;
`TestClientConnPing` fails if a Go release drops it. Changes:
- A connection at the connector's 250-stream limit is no longer
  unusable. Further requests queue on it when no connection of the
  tunnel has a free slot, and it is not retired at the ping tick;
  queued requests count against the 100s response-header timeout. Before,
  the 251st concurrent request failed with 502 (`tunnel: no connector
  connection available`) and the full connection was drained and
  redialled.
- The connector checks HTTP/2's TLS requirements (RFC 9113 §9.2,
  `h2TLSError`) before it sends the hello, so the tunnel secret is never
  sent on TLS that HTTP/2 prohibits: `edge negotiated <version>; HTTP/2
  requires TLS 1.2 or later` or `edge negotiated cipher suite <name>,
  which HTTP/2 prohibits` (WARN `tunnel connection failed`, retried with
  backoff). On TLS 1.2 only the six ECDHE ECDSA or RSA suites with
  AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 pass; TLS 1.3 always
  does. The version check is a backstop: the connector's TLS config sets
  `MinVersion` TLS 1.2 (`runner.tlsConfig`), so a TLS 1.0/1.1 edge
  already fails the handshake unless an `Options.ConfigureTLS` lowers it
  (`platform connector` only raises it, `tlskex.Require`). The edge's
  tunnel listener also forces TLS 1.2 or later and, Go to Go, negotiates
  TLS 1.3, so the cipher-suite check fires only against a TLS 1.2 peer
  that is not this platform's edge. Before, the hello went out, then the
  connector's HTTP/2 server refused the connection, and because the
  connection had counted as
  established the backoff reset.
- In the connector's handler `Request.TLS` is nil (net/http sees a plain
  connection); the reverse proxy never read it.
- A drained edge connection (revoked, rotated, retired) sends no GOAWAY:
  new requests are refused, in-flight ones get up to 5s, then it closes.
  The old code behaved the same on Go 1.27 (x/net v0.64.0 sends none
  either). A request with a body refused on a retired connection fails
  (`http2: client conn not usable`); a bodyless one is retried on another
  connection, as before.
- The connector's graceful shutdown is unchanged in effect: every 100ms
  until drained or its 5s grace ends, each served connection gets a
  GOAWAY; in-flight requests finish.

net/http exports none of its connection-level refusal errors, so the
edge recognises them by text (`http2: client conn not usable`, `http2:
client conn could not be established`, `http2: Transport received
Server's graceful shutdown GOAWAY`); tests pin those texts, the SETTINGS
values and the `":ping"` request, so a Go upgrade that changes them fails
on purpose. Benchmarks (`internal/edge/tunnel`, `BenchmarkTunnel`,
interleaved old and new, medians, a loaded shared 4-CPU machine, so
differences under about 20% are noise): sequential round trip 247.7µs
to 236.1µs, parallel 83.0µs to 95.3µs (best runs 66.9µs and 68.0µs),
4 MiB download 413 to 435 MB/s, upload 830 to 822 MB/s, 2 fewer
allocations per request.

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

**Admin address while the edge enrolls** (`internal/assemble`,
`controlkex_enroll.go`; D45). The edge's admin server (`edge.AdminHandler`)
needs an `*edge.Edge`, which needs the identity that enrollment
produces, so an edge that has to enroll (a join token, no saved
identity) answered nothing on `-admin` until it had enrolled. Now
`assemble.NewEdge` serves a small enrollment status server on the admin
listener for the duration of enrollment, in prefer and require mode
alike, and then hands the same listener to the edge's admin server
(`adminHandoff`: one accept goroutine, two views; the listener is never
closed in between, so a port-0 address stays the same). Started with
INFO `serving the enrollment status on the admin listener until
enrolled` (`admin`); a serve failure logs WARN `enrollment status server
stopped`.
- TLS and token as the admin listener: `-admin-cert-file` and
  `-admin-key-file` (TLS 1.2 or later), `-admin-token-file` (compared
  as its SHA-256 in constant time, whitespace around it ignored, as the
  edge's admin server does, so one token works before and after the
  hand-over). Server limits: 64 KiB of headers, 10s to read them, 120s
  idle.
- `/livez` 200 `{"live": true}`; `/readyz` 503 with `reason`
  `enrolling with the control plane (N attempts)` or `enrolling with the
  control plane: N attempts failed, the last one: <class>` (the class,
  never the error text); `/metrics` (`edge_ready 0`, `edge_alarms`,
  `edge_enrolling 1`, `edge_enrollment_attempts_total`,
  `edge_enrollment_failures_total{class}`, `edge_tls_handshakes_total`
  for the enrollment requests' `control_client` handshakes); `/status`
  with the token (401, `WWW-Authenticate: Bearer realm="edge-admin"`,
  without it): `phase` `enrolling`, `ready`, `ready_reason`, `alarms`
  and `enrollment` (`attempts`, `failures` per class, `last_class`,
  `last_error` clipped to 512 bytes, `last_attempt`, `next_attempt`,
  `control_kex`). Every other path, `/debug/*` included, is 404; a
  request with the edge proxy's headers (`CDN-Loop`, `X-Edge-Request-ID`,
  `X-Edge-Client-IP`; `edge.ViaEdgeProxy`) is 403 `the admin API is not
  served through the edge proxy`. There is no `/healthz`, before or
  after the hand-over.
- Alarms: `enrollment_failed:<class>` (`edge.AlarmEnrollmentFailedPrefix`)
  for the last failed attempt, `control_kex_refused` when its class is
  `kex_refused`, `admin_plaintext` as on the edge's admin server. The
  classes (`enrollErrorClass`, a fixed set): `kex_refused` (only under
  `-control-kex require`: any TLS handshake failure with the control
  plane other than a certificate error, `kexRefusal`; a refused hybrid
  most often, but also a TLS handshake timeout or a non-TLS answer, so
  under `require` these never show as `tls` or `timeout`, and they
  raise `control_kex_refused` with the WARN line's hybrid `hint`),
  `certificate`, `tls`, `proxy` (proxy unreachable, a failed TLS
  handshake with an https:// proxy, CONNECT answered with anything but
  200, any SOCKS5 failure), `dns`, `connect`,
  `timeout`, `http_status` (429 or 5xx), `other`.
- Logs: WARN `enrollment failed; retrying` (`err`, `class`, `attempt`,
  `in`; for `kex_refused` also `alarm` and `hint`), at most one line per
  class every 30s (`enrollLogEvery`; a new class at once, the next line
  carries `unlogged_failures`). Attempts back off from 1s to 30s, each
  bounded by 30s.
- End: on success the status server gets 1s (`enrollStopTimeout`) for
  its requests, then the edge's admin server takes the listener; the
  `edge_enrolling` and `edge_enrollment_*` metrics end there. A final
  failure or a stop (SIGTERM) closes it at once with every listener; a
  stop during an attempt returns at once (`assemble: enrollment: context
  canceled`, no last WARN line) and `platform edge` logs `edge stopped
  before it enrolled` and exits 0.
- Unchanged: data-plane listeners are not served before the edge runs; a
  bad `-control` URL or an oversized join token fails at once; under
  `-control-kex require` a failing self-test is final and runs before
  the status server starts (§6i).

### 6i. Post-quantum key exchange (`tlskex`)

`tlskex` (a leaf, standard library only) measures the TLS key-exchange
group of the platform's TLS links (the 8 paths below; not the edge admin
listener or the connector's local origin) and, on request, enforces a
post-quantum hybrid on the links whose both ends are the platform's
(D30).

**Go's defaults.** Go 1.27.5 already offers the hybrids first:
`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, then the
classical P384, P521, X25519, P256 (`GODEBUG=tlsdemote256ecc=0` puts
X25519 first among the classical ones). A link left at the defaults
therefore negotiates a hybrid whenever both ends support one and the
server side picks it. The default client sends key shares for
`X25519MLKEM768` and P-384, and the server chooses: a Go server (every
platform listener) always picks a hybrid the client offers, while a
third-party server (an origin, a health-check target, an ACME CA) may
prefer a classical group; that is measured (`origin`, `probe`, `acme`),
never alarmed. Measured on go1.27.5 (`internal/tlskex/godebug_test.go`,
subprocesses):

| GODEBUG | Default configs | `require` configs |
|---|---|---|
| (none) | X25519MLKEM768 | X25519MLKEM768 |
| `tlsmlkem=0` | classical (P384): the self-test returns `ErrDefaultClassical` | still X25519MLKEM768 |
| `tlssecpmlkem=0` | X25519MLKEM768 (only the SecP hybrids go) | X25519MLKEM768 |
| `fips140=on` | X25519MLKEM768 (no downgrade on 1.27) | X25519MLKEM768 |
| `tlskex=pq` | X25519MLKEM768 | X25519MLKEM768 |
| `tlsauth=all` | X25519MLKEM768 (self-test certificate ECDSA P-256) | X25519MLKEM768 |
| `tlsauth=no256ecc`, `tlsauth=pq` | X25519MLKEM768: the self-test passes with its ML-DSA-65 certificate (these settings forbid ECDSA P-256) | X25519MLKEM768 |
| `tlsauth=pq,tlsmlkem=0` | classical (P384): `ErrDefaultClassical`, self-test certificate ML-DSA-65 | still X25519MLKEM768 |
| `tlsauth=pq,fips140=on`, `tlsauth=pq,tlskex=pq` | X25519MLKEM768 (ML-DSA-65 certificate) | X25519MLKEM768 |

Every row is a case of `TestSelfTestGODEBUG`, which also checks which
self-test certificate was chosen and whether ECDSA P-256 is allowed.
Before this revision the self-test always used ECDSA P-256, so under
`tlsauth=no256ecc` or `tlsauth=pq` it failed with `ErrPQUnavailable`
(`remote error: tls: handshake failure`), raised `pq_unavailable` and
stopped every `require` mode, although the key exchange itself was
hybrid. `tlsauth=no256ecc` allows RSA, ECDSA P-384/P-521 and ML-DSA
certificates, `tlsauth=pq` only ML-DSA, so a platform under either still
needs operator certificates of those types: the dev CA and ACME issue
ECDSA P-256, and only the self-test's ML-DSA-65 certificate is tested.

**Paths and labels.** Handshakes are counted per path (a fixed set of 8)
and group label (a fixed set of 11):

| Path | Link | Recorded |
|---|---|---|
| `visitor` | visitor → edge HTTPS listener, base or zone certificate | server side, completed handshakes |
| `tunnel` | connector → edge tunnel listener | server side, completed handshakes |
| `origin` | edge → origin (proxy transports); `http://` origins count as `plaintext` | client side |
| `probe` | edge → origin active health checks; `http` probes count as `plaintext` | client side |
| `control_client` | edge → control plane: poll, reports, enrollment and token rotation share one client; `http://` counts as `plaintext` | client side |
| `control_server` | control plane API listener (edges and admin tools alike) | server side, completed handshakes |
| `acme` | control plane → ACME CA; an `http://` directory counts as `plaintext` | client side |
| `connector` | connector → edge, seen by the connector | logs only, no counter |

Labels: the hybrids `X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`; the classical `X25519`, `P256`, `P384`, `P521`;
`tls12` (TLS 1.2 or older, classical by definition; a client-side TLS 1.2
record carries the negotiated ECDHE group in `Result.Group` since client
paths record completed handshakes, 0 before); `other` (any other TLS
1.3 group, such as the standalone post-quantum `MLKEM1024`, which Go
does not enable by default: not hybrid, so `Result.Classical` is true and
it raises the classical alarms); `plaintext` (no TLS);
`unknown`. A result is hybrid only for TLS 1.3 with one of the three
hybrid groups.

**When a handshake counts.** Measurement reads
`tls.ConnectionState.CurveID`; there is no ClientHello parser.
- Server paths count only completed handshakes (the client's Finished was
  read and verified). A client that rejects the certificate, aborts after
  the server's Finished or sends only a ClientHello is never counted, so
  nobody can add counts to the tunnel port or the API without completing
  a handshake, and only groups actually negotiated are recorded. A
  completed handshake needs no secret (neither listener asks for a client
  certificate), so anyone who can reach the port can still add counts,
  one full handshake each. `visitor` and `control_server` use
  `tlskex.ObserveServer` (chained `http.Server.ConnState`): once per
  connection, at its first
  HTTP/1 request bytes or HTTP/2 preface, or at close if it sent nothing.
  `tunnel` uses `tlskex.RecordConn` right after the handshake, before the
  hello; a connector that then fails authentication is counted but raises
  no alarm.
- Client paths (`origin`, `probe`, `control_client`, `acme`; D38) count only
  handshakes that completed: net/http's `TLSHandshakeDone` with a nil
  error and `HandshakeComplete` (`tlskex.TraceHandshakes`, through
  `tlskex.ObservedTransport` or, for `origin`, the proxy's per-request
  `handshakeTrace` in `forward.go`). A handshake that fails after the
  server's chain was accepted (a CertificateVerify that does not verify,
  as from an on-path party replaying the public chain without its key; a
  bad Finished) is not counted. Before, `tlskex.Observe` recorded in
  `VerifyConnection`, before those checks; `Observe` and
  `ObserveTransport` are gone. One record per new connection; requests on
  a reused HTTP/1.1 or HTTP/2 connection record nothing; the transports'
  `tls.Config`s are no longer modified to observe. A connection dialled
  for a request cancelled meanwhile is still recorded.
- Through an `https://` proxy (`control_client` and `acme` use
  `http.ProxyFromEnvironment`; `origin` and `probe` have no proxy), a
  connection has two handshakes, the proxy's and the target's inside the
  CONNECT tunnel. `ObservedTransport` asks the transport's `Proxy` for
  each request and, for an `https://` target through an `https://`
  proxy, records only the target's `*tls.Conn`, once, when a request
  first gets it (httptrace `GotConn`; a per-transport set of weak
  pointers, dropped when the connection is collected). So the proxy's
  handshake is never counted (before, it was counted too, and a classical
  proxy made half the records classical), a refused CONNECT records
  nothing (before, `Last(control_client)` became the proxy's handshake
  and could raise or clear `control_link_classical`), a target
  connection net/http closes before any request used it is not recorded,
  and an `http://` request through an `https://` proxy records nothing.
  `http://` and socks5 proxies were already counted correctly. Under
  `-control-kex require` the transport sees an `https://` proxy as an
  internal `http://` alias (below), so `ObservedTransport` records the
  target's handshake as for a direct connection and the proxy's never.
  `TraceHandshakes` used alone records every completed handshake,
  through an `https://` proxy the proxy's too.

**Where to look.** On an edge: `edge_tls_handshakes_total{path,group}` and
`edge_tunnel_kex_classical_untracked_total` on the admin `/metrics`, and
the alarms `pq_unavailable`, `control_link_classical`,
`control_link_plaintext`, `control_kex_refused` and
`tunnel_kex_classical:<tunnel_id>` (§6g). The counter replays what the
monitor recorded before the edge registered it; a monitor holds at most 8
subscribers, and an edge that finds it full logs at warn
`edge_tls_handshakes_total stays empty: Options.TLSKex is shared by too
many edges`. Tunnel alarms track at most 16 tunnels: when the set is
full, tunnels no longer connected make room first, the rest are counted
in `edge_tunnel_kex_classical_untracked_total`; an alarm clears when the
tunnel's next connection is hybrid or it disconnects, and is raised with
a warn `tunnel connector negotiated a classical key exchange (alarm
tunnel_kex_classical:<tunnel>)` (attrs `tunnel`, `group`). On the control
plane: `GET /api/v1/tls` (§7: `control_server` and `acme`). The
connector logs every tunnel handshake as `tunnel key exchange` (attrs
`edge`, `group`, `hybrid`): info when hybrid, warn when classical. The
edge's optional access log (`edge.Options.AccessLog`, off, no flag) has a
`tls_kex` field per request.

**Self-test** (`tlskex.SelfTest`): two in-memory handshakes over a
buffered 1 MiB in-process pipe (no sockets): a `require` pair must
negotiate a hybrid (else `ErrPQUnavailable`), and a default pair must too
(else `ErrDefaultClassical`, which also wraps `ErrPQUnavailable`). It
tests the key exchange only (D44): its server certificate is the first of
ECDSA P-256, ML-DSA-65 and ECDSA P-384 that the process's GODEBUG and
FIPS 140-3 settings allow (`tls.ClientHelloInfo.SupportsCertificate`
with TLS 1.3 and the certificate's own signature scheme; chosen once per
process). P-256 is chosen by default, under `tlsauth=all` and under
`fips140=on`; ML-DSA-65 under `tlsauth=no256ecc` and `tlsauth=pq`. If
none is allowed, or a handshake fails on the certificate, the result is
`ErrSelfTestCertificate` (`tlskex: the self-test certificate is not
allowed in this process (GODEBUG tlsauth, FIPS 140-3 mode): the key
exchange was not tested`, with the reasons per kind or `a handshake with
the <kind> certificate failed on the certificate: <err>`), which does not
wrap `ErrPQUnavailable`; with Go 1.27.5 no real GODEBUG value reaches it
(it is tested by restricting the candidates through the test-only
`TLSKEX_SELFTEST_KINDS`). Any self-test error still raises
`pq_unavailable` and fails `RequireWorks`. A handshake error now carries
the server side's when it differs: `<client error> (server: <server
error>)`. It is bounded by 5s. Cost: with P-256 the first call takes
3.2-3.4 ms and about 538 KiB, later calls 1.15-1.24 ms and about
252 KiB; with ML-DSA-65 the first call takes 5.4-11.4 ms and about
925-929 KiB (it generates the key; the certificate is 5562 bytes of DER,
against about 437), later calls 1.8-2.0 ms and about 380-390 KiB.
`ErrDefaultClassical` alone does not stop a `require` mode
(`tlskex.RequireWorks`): explicit preferences still negotiate the
hybrid. It runs once per role (an edge, the control plane, a
connector):
- edge: in `Edge.Run` before the listeners open. Any failure raises
  `pq_unavailable` and logs at error `post-quantum key exchange self-test
  failed: TLS links left at the defaults may be classical (alarm
  pq_unavailable)`; never fatal.
- control plane: in `assemble.NewControl`. With `-kex require` a failure
  other than `ErrDefaultClassical` stops the start (`assemble: KexRequire
  (platform control -kex require): ...`, exit 1); otherwise it is an error
  log line. The result is in `GET /api/v1/tls` `self_test` (`ran`, `ok`,
  `error` clipped to 512 bytes, `at`).
- connector: at start. With `-kex require` a failure other than
  `ErrDefaultClassical` stops the start (`-kex require: this process
  cannot negotiate a post-quantum key exchange: ...`); otherwise a warn.

**prefer and require.** Four flags, each `prefer` (default) or `require`:
`platform edge -control-kex`, `platform edge -tunnel-kex`, `platform
control -kex`, `platform connector -kex`. `prefer` is Go's defaults,
measured: a classical group is accepted and measured. On an edge it
raises the alarms above (`control_link_classical`,
`tunnel_kex_classical:<tunnel_id>`); on the control plane it shows only
in `GET /api/v1/tls`; the connector logs `tunnel key exchange` at warn.
`require` applies `tlskex.Require` to that config: TLS 1.3 minimum and
`CurvePreferences` = the three hybrids only (a `GetConfigForClient` result
is cloned per handshake and restricted the same way). A peer without a
hybrid fails the TLS handshake; a client whose first key share is classical
but that supports a hybrid gets a HelloRetryRequest.
- `edge -control-kex require` needs an `https://` `-control` (usage
  error, exit 2, otherwise). Every control-plane request goes through a
  gate: if the self-test does not pass `RequireWorks`, no request is sent
  (logged once at error `control plane not contacted: -control-kex
  require and this process cannot negotiate a post-quantum key exchange;
  the edge keeps serving its last-known-good config (alarm
  control_kex_refused)`), and the error is not retried, enrollment
  included. A request that fails in the handshake (other than on the
  control plane's certificate) raises `control_kex_refused`; a successful
  request, or one that fails for another reason (a certificate error, an
  unreachable control plane), clears it; one whose context ended leaves
  it as it was. With concurrent requests the most recent verdict wins.
  The edge keeps serving its last-known-good config (fail static); an
  edge that has a node identity (or a shared token) but no
  last-known-good config stays not ready (`no configuration loaded`). An
  edge that still has to enroll (a join token, no saved identity) enrolls
  in `assemble.NewEdge`, before any data-plane listener is served. The
  gate's self-test runs first (`kexGate.check`): if it fails, nothing is
  sent, the enrollment status server never starts (the admin listener
  answers nothing and is closed), the ERROR line above is logged once and
  the error is final: `platform edge` logs ERROR `edge: assemble:
  enrollment failed: assemble: control plane not contacted:
  ControlKexRequire (platform edge -control-kex require) and the
  post-quantum self-test failed: <self-test error>` and exits 1
  (before, the text carried a `configsync:
  enroll: Post "...":` segment). If the control plane refuses the hybrid
  handshake, that is a transport error (`*url.Error`), so enrollment
  retries with backoff, and the admin address shows why: `/readyz` 503
  `... the last one: kex_refused`, alarms `control_kex_refused` and
  `enrollment_failed:kex_refused` (§6h, D45). Before, the edge answered
  nothing until a handshake succeeded.
- Through a proxy, `require` applies to the control-plane handshake
  only (D46): for an `https://` proxy that is the handshake inside
  CONNECT. The proxy's own TLS hop keeps Go's defaults, verified against
  the transport's `RootCAs` (the `-control-ca-file` pool or the system
  pool), with the proxy host as `ServerName` unless the transport's
  `TLSClientConfig.ServerName` is set (it then applies to both hops, as
  in net/http), no ALPN, bounded by `TLSHandshakeTimeout`; it is never
  recorded on `control_client`. A failed proxy handshake returns
  `tlskex.ErrProxyHandshake` (`tlskex: TLS handshake with the https://
  proxy failed (<host:port>): <cause>`, the cause `TLS handshake
  timeout` when the bound expires): a transport failure, never
  `control_kex_refused`, enrollment class `proxy`. Mechanism
  (`tlskex.RequireTransport`): each `https://` proxy URL becomes an
  internal `http://` alias `p<N>.https-proxy.tlskex.invalid:443` and the
  transport's `DialContext` runs the proxy's TLS; `GetProxyConnectHeader`
  and `OnProxyConnectResponse` still see the original URL; at most 16
  distinct `https://` proxies per transport (`tlskex: RequireTransport:
  more than 16 https:// proxies`). HTTP/2 to the control plane through
  the proxy works (in tests 6 requests used 1 CONNECT and 1 handshake
  record). Before, `RequireTransport` restricted the `TLSClientConfig`
  that net/http clones for the proxy hop, so a classical `https://` proxy
  failed every request and raised `control_kex_refused` (product defect
  TP-4, fixed). `http://` and socks5 proxies have no TLS hop of their
  own.
- A proxy that answers CONNECT with anything but 200 now fails with
  `assemble: the proxy refused CONNECT: <status>` (status clipped to 128
  bytes; `proxyRefusedError`), in prefer and require mode, for
  enrollment, polls, reports and rotation alike: enrollment class
  `proxy`, never a refused key exchange, even when the status text
  contains `tls: `. Before it was net/http's bare status text, which
  raised `control_kex_refused` under require when it contained `tls: `.
  An `http://` `-control`
  through a proxy has no CONNECT and is unchanged.
- `edge -tunnel-kex require`: the tunnel listener's TLS config (the
  registry's own clone) is restricted; a classical connector fails the
  handshake, logged at info `tunnel tls handshake failed` with
  `kex_require=true`. Refused handshakes are not counted.
- `control -kex require` needs TLS on the API listener (usage error
  `-kex require needs TLS on the API listener: set -tls-cert-file and
  -tls-key-file`; `assemble.Control.Run` refuses with `assemble:
  ControlConfig.KexRequire needs a TLS listener`). Edges and admin tools
  without a hybrid are refused at the handshake.
- `connector -kex require`: TLS 1.3 with a hybrid only toward the edges.

**What `require` protects, and what it does not.** It keeps the session
keys of that link confidential against harvest-now-decrypt-later (the key
exchange is hybrid ML-KEM + ECDH), and since it acts at the handshake no
byte (a token, a config, a tunnel secret) crosses a classical link. It
does not make authentication post-quantum: the certificates the platform
issues (dev CA, ACME, the self-test) are ECDSA P-256, operator
certificates (`-tls-cert-file`, `-tunnel-cert-file`, uploaded zone
certificates) are whatever their files hold (`tls.X509KeyPair` accepts
ECDSA, RSA, Ed25519 and, in Go 1.27, ML-DSA keys; typically ECDSA, RSA
or Ed25519, and post-quantum certificates are untested here apart from
the self-test's own ML-DSA-65 one). Config signatures can carry
ML-DSA-65 next to Ed25519 (§6j), but they protect configs, not links. So
a future quantum attacker could impersonate a peer live, though not
decrypt recorded traffic. Visitors, origins, health probes and ACME are
never enforced (measured only): requiring ML-KEM there would refuse every
client or server without it. The self-test checks local crypto only, not
the peer.

**Composition.** `assemble` gives the control plane and each edge a
monitor of its own (a restarted edge gets a new one). The edge's
control client: a caller-supplied `*http.Transport` is still used
underneath. It is modified in place and must not be shared between edges. It
always gets the limits of `configsync.LimitTransport` (§6g) where it has none
of its own. It is changed further for an `http://` control plane
(`PlaintextTransport` replaces its `DialContext`, which records
`plaintext`), under `-control-kex require` (`RequireTransport`
restricts its TLS config and, for an `https://` proxy, its `Proxy` and
`DialContext`), and for an `https://` control plane whose transport has
a `Proxy`, in prefer mode too (`typeProxyRefusal` chains
`OnProxyConnectResponse`: the caller's hook runs first and its error
wins); otherwise it is only wrapped by `ObservedTransport`. A `Proxy` or
hook set on it after `NewEdge` is not covered. Without one the edge gets a
private clone of the default transport (`MaxIdleConnsPerHost` 4 when no
HTTP client is given); any other `RoundTripper` keeps its own limits and
cannot be observed (warn
`control-link key exchange cannot be observed: ...`, a start error with
`require`). The control plane's ACME client and transport are cloned,
never modified. The `control plane serving` and `connector starting` log
lines carry `kex`.

### 6j. Config signatures and the trust set

The control plane signs every config it publishes with each
`-signing-key-file` key, Ed25519 or ML-DSA-65 (D42); an edge with
`-trusted-key-file` keys verifies a config before it loads it
(`edgeconfig.TrustPolicy.Verify`), and before it decodes one that its control
URL answers (`TrustPolicy.VerifyReceived`). Without trusted keys verification
is off.

**Checked before decoding** (D61; `edgeconfig/received.go`,
`HTTPSource.decodeResponse`). JSON such as `"zones":[{},{},...]` takes about
70 times its size once it is decoded, and gzip makes it 1,000 times smaller:
12 KB that nobody signed can take 3 GB. So `HTTPSource` handles an answer in
two passes:

1. While the body arrives, it keeps the bytes as they were sent, in blocks of
   64 KiB, and gives them, decompressed, to `VerifyReceived`. That reads the
   head, hashes the content as a stream, takes the signatures from the end,
   compares the digest and then decides on the signatures with the code of
   `Verify`, with the same errors. It needs a few MiB, whatever the answer
   would take when decoded.
2. Only if it returns no error is the config decoded, from the kept bytes,
   which are released as they are read.

A pass means that `Decode` returns nothing but the epoch, revision and
content that a trusted key signed. Only `generated`, which only informs, and
signatures by keys that the edge does not trust can differ. One place for the
signatures is tried, the last one: trying others would let a small answer
cost a minute of CPU time.

The bytes kept are at most 256 MiB, compressed if they were sent so
(`maxAnswerSize`; `edgeconfig: decode: the answer is larger than the limit
of 268435456 bytes`). The control plane publishes at most 256 MiB before
compression by default. With a higher `-max-config-bytes` a config can be too
large for these edges, because certificates compress badly: the share left
for zones with one leaf certificate and little else is 0.28 with P-256, 0.58
with RSA-2048 and 0.69 with ML-DSA-65 keys. 55,000 zones with an ML-DSA-65
certificate each are 424 MiB, 292 MiB compressed. The control plane does not
warn. A higher limit would let every hostile answer take twice the memory.

`edge.New` gives its policy to the source (`configsync.TrustSetter`). A
source that wraps another one and changes its configs must not pass
`SetTrust` on: the policy would judge a config that is not finished.
`Edge.Load` verifies every config again after decoding, so a source without
`TrustSetter` lets nothing untrusted run; it only costs memory. Not checked
before decoding are config files (`-config-file`, `check-config`, the
last-known-good file, the rollout state file) and the in-process Hub: who
writes them is local, and a file that a JSON tool wrote again is accepted
there. An edge without trusted keys has nothing to check with.

Measured with real programs. Of 28 forms of hostile answers, sent for 12s
each, the worst six took the edge to 3.1 to 4.1 GB when it decoded first, and
now take it to at most 31 MB (idle: 20 to 25 MB). Large answers cost one and
a half to four times their size: 163 to 185 MiB for 45 MiB, 410 to 617 MiB
for 250 MiB, so up to about 650 MiB at the limit (estimate). That is more
than before for an answer that decompresses to little or nothing, because the
edge keeps its bytes until it has checked them. The second pass makes a good
config slower by 10 to 50 ms for 5 MB, and by at most 0.4s for 50 MB (with
certificates 2.2s until it is applied, before 1.8s; without them no clear
difference). Peak memory for good configs is the same (§10).

**Trusting and requiring** (D35, which supersedes D31's AND rule). An
edge's trust policy (`edgeconfig.NewTrustPolicy(keys, required)`) has two
parts decided separately: the keys it trusts (`-trusted-key-file`,
`edge.Options.TrustedKeys`) and the algorithms it requires
(`-require-sig-alg`, repeatable; `edge.Options.RequiredSigAlgs`). With
keys and no named algorithm, `edgeconfig.DefaultRequired()` (`ed25519`)
is required. Named algorithms are added to it: `ed25519` stays required
for as long as an ed25519 key is trusted, whatever is named, so
`-require-sig-alg <new>` with an ed25519 key gives `[ed25519, <new>]`; to
stop requiring `ed25519`, stop trusting it. Any other algorithm is
required only while it is named. Each required algorithm must be
registered and have a trusted key. Trust files are PKIX PEM public keys,
one per file, with no room for policy, and requiring an algorithm is a
later decision than trusting its key, so it is a flag and not a field of
the key files.

**Policy:**
- The digest must match and a config carries at most 8 signatures
  (`MaxSignatures`), as before.
- AND across required algorithms, OR within one: for every required
  algorithm the config needs a valid signature by a trusted key of that
  algorithm, and any trusted key of it will do (make-before-break
  rotation).
- A signature by a trusted key of a required algorithm must use that
  key's algorithm (`edgeconfig: signature by <id> has alg "<a>", but that
  key is trusted for "<b>" (alg mismatch)`), an algorithm the build
  supports (`... uses unsupported alg "<a>"`) and verify (`edgeconfig:
  invalid signature by trusted key <id>`); otherwise the config is
  rejected, even when another trusted key signed it validly.
- Signatures of a trusted algorithm that is not required are checked and
  reported (`AlgCheck`; the alarms and metrics below), never enforced. An
  invalid one is ignored and counted (`reason="invalid"`, once per
  installed config, the LKG reloaded at start included; a reinstated good
  generation is not counted again); a WARN is logged when the algorithm's
  verdict changes, not for every config (log lines below). Before, every
  trusted algorithm was required and an invalid signature rejected the
  config. A key of a required algorithm (ed25519 today) is enforced as
  soon as it is trusted (previous item), and trusting an ed25519 key
  again after retiring ed25519 makes ed25519 required again.
- Once an algorithm is required, a config without its valid signature is
  rejected even when it carries every other valid signature (no
  downgrade). A config signed only by keys the edge does not trust is
  rejected; a signature by an unknown key ID is skipped, so an older edge
  ignores signatures by keys of a new algorithm (no flag day).
- A missing required algorithm wraps `edgeconfig.ErrUnsigned`:
  `edgeconfig: no signature from a trusted key (ed25519)` with one
  required algorithm (unchanged), `edgeconfig: no signature from a trusted
  key for <missing> (a config must carry a valid signature for every
  required algorithm: <all>)` with several (it said "every trusted
  algorithm"; the control plane's strict self-check, `edgeconfig.Verify`,
  still does). `ErrDigestMismatch` is wrapped by `Decode`, `Verify` and
  `TrustPolicy.Verify`; the texts are unchanged.
- Strings from the config echoed in errors and reports (algorithm, digest,
  key ID) are clipped to their first 64 bytes, followed by `...`.

An ed25519-only edge decides and words its errors exactly as before
(`TestTrustPolicyTrustingNeverRejects`); the protection against an
untrusted signer and against replayed older configs is unchanged. Trust
settings are read at start only. Two algorithms are registered:
`ed25519` and `mldsa65` (ML-DSA-65); `test-hmac-sha256` exists for tests
only (`RegisterTestAlgorithm`, guarded by
`TestRegisterTestAlgorithmOnlyInTests`), so in production
`-require-sig-alg` accepts `ed25519` and `mldsa65`.

**Start errors.** `NewTrustPolicy` refuses:
- `edgeconfig: required algorithm "<x>": unsupported signature
  algorithm`;
- `edgeconfig: algorithm <x> is required, but no <x> key is trusted
  (trusted: ...)`, also when a named algorithm's last key file is
  removed;
- `edgeconfig: algorithm <x> is required, but no key is trusted`, an
  algorithm named without any trusted key;
- `edgeconfig: algorithm ed25519 is required by default, but no ed25519
  key is trusted (trusted: ...); name the required algorithms`, when only
  keys of other algorithms are trusted and none is named (an ML-DSA-65
  key alone without `-require-sig-alg mldsa65`).

`platform edge` (exit 1) and `platform check-config` (prefixed
`check-config: `) print them as `-require-sig-alg: <error> (every
required algorithm needs a -trusted-key-file of it; without
-require-sig-alg, ed25519 is required when keys are trusted, and it stays
required while a key of it is trusted)`; `edge.New` returns them prefixed
`edge: `.

**Key IDs.** Ed25519 IDs are unchanged, hex(SHA-256(public key)[:8]), so
existing IDs, signatures and trust files stay valid. Any other algorithm
uses hex(SHA-256(alg ‖ 0x00 ‖ raw public key)[:8]), so the same bytes
under two algorithms never collide: an ML-DSA-65 key's ID is the first 16
hex digits of SHA-256(`mldsa65` ‖ 0x00 ‖ its 1952-byte public key).

**ML-DSA-65** (`internal/edgeconfig/mldsa.go`; D42). FIPS 204 ML-DSA-65
in pure mode (not pre-hash), from Go 1.27.5's `crypto/mldsa`: no new
dependency. It signs the same message as Ed25519
(`edgeconfig.SigningMessage`: `platform-edgeconfig-v1`, epoch, revision
and digest, one per line), with the fixed FIPS 204 context string
`platform-edgeconfig-sig-v1` (`MLDSA65Context`, 26 bytes). Signing is
hedged (randomized, the FIPS 204 default), so two publishes of one
revision (after a control-plane restart, say) carry different ML-DSA
signature bytes; the digest and every verdict are the same. Sizes: a
signature is 3309 bytes, 4412 base64 characters in the config's JSON
(an Ed25519 one: 64 bytes, 88 characters); a public key 1952 bytes. A
config carries one signature per signing key, Ed25519 keys first, then
ML-DSA-65, at most 8 in all (`MaxSignatures`; more signing keys are a
start error: `platform control` logs `-signing-key-file: at most 8
keys`; in Go, `control.Options` gives `control: <N> signing keys
(SigningKeys and Signers), at most 8 (edges examine no more
signatures)`). Growth per config: +4467
bytes (a sample config: 757 bytes unsigned, 915 Ed25519-signed, 5382
dual-signed; replay R8d's LKG file: 2190 to 6699 bytes).
`-max-config-bytes` (256 MiB) counts the signatures. Cost (`go test
-bench`, `internal/edgeconfig`, a shared 4-vCPU 2.3 GHz Xeon under load):

| Benchmark | Time | Memory | Allocs |
|---|---|---|---|
| SignEd25519 | 22.4 µs | 1633 B | 13 |
| SignMLDSA65 | 565 µs | 16.6 KB | 14 |
| VerifyEd25519 | 46.3 µs | 1376 B | 9 |
| VerifyEd25519MLDSA65 (both required) | 206 µs | 6.9 KB | 12 |
| VerifyMLDSA65Only | 161 µs | 6.8 KB | 10 |

An ML-DSA-65 private key holds about 96 KiB of heap on the control plane,
a parsed public key about 3 KiB. In Go (internal API),
`edgeconfig.NewMLDSA65Signer` refuses a nil key (`edgeconfig: nil ML-DSA
private key`), a zero or malformed one (`edgeconfig: invalid ML-DSA
private key (zero or malformed)`) and ML-DSA-44 or
ML-DSA-87 keys (`edgeconfig: an ML-DSA-44 key cannot sign configs: config
signatures use ML-DSA-65 keys (mldsa65)`). The control plane takes its
ML-DSA signers in `control.Options.Signers`, next to the Ed25519
`SigningKeys`. Tested against a subset of NIST ACVP vectors (keyGen
tcId 26 and 27; sigVer ML-DSA-65 external/pure tgId 3, tcIds 32 and 44
valid, 33 and 40 invalid).

**Key files.** Only keys of a registered algorithm are accepted: Ed25519
and ML-DSA-65. `platform keygen -alg ed25519` (the default) writes an
Ed25519 pair as before; `-alg mldsa65` writes `FILE`, a PKCS#8 PEM
`PRIVATE KEY` in the seed-only form (the 32-byte seed; OID
2.16.840.1.101.3.4.3.18), mode 0600, and `FILE.pub`, a PKIX PEM `PUBLIC
KEY`, mode 0644; neither is ever overwritten (`keygen: <file> exists;
refusing to overwrite a key`). Each of these fails at start, never at
the first config:
- trust files: `unsupported trusted key algorithm RSA` (or `ECDSA
  P-256`), `unsupported trusted key algorithm ML-DSA-44 (ML-DSA trust
  files must hold an ML-DSA-65 key: platform keygen -alg mldsa65)` (or
  ML-DSA-87), `unsupported or malformed trusted key (algorithm OID
  <oid>): ...` for a key Go cannot parse, `malformed trusted key: ...`,
  `no PEM block found`, and `this is a private key; give edges the public
  key (the .pub file keygen wrote)`. The same key given twice is one
  entry.
- signing keys: `unsupported signing key algorithm <X> (configs are
  signed with ed25519 or ML-DSA-65 keys; use platform keygen)`,
  `unsupported signing key algorithm ML-DSA-44 (ML-DSA signing keys must
  be ML-DSA-65: platform keygen -alg mldsa65)` (or ML-DSA-87), and the
  same key twice: `-signing-key-file <F>: the same key as <G> (<alg> key
  <id>)`. Go reads only the seed-only ML-DSA form: the "both" form
  (seed and expanded key, OpenSSL's default) fails with x509's error,
  which names `openssl pkey -provparam ml-dsa.output_formats=seed-only`
  to convert it; the expanded-only form has no seed and cannot be
  converted, and its error adds `the key holds only the expanded form,
  without the seed, so it cannot be converted to the seed-only form: make
  a new key with platform keygen -alg mldsa65` (a new key means new trust
  files on the edges). Both are prefixed `unsupported or malformed
  signing key (algorithm OID 2.16.840.1.101.3.4.3.18)`.
- `platform control` logs its keys at start as `signing_keys=<id>(ed25519),<id>(mldsa65)`
  in the `control plane serving` line (bare IDs before);
  `GET /api/v1/config/rollout` `signing_keys` lists bare IDs in signing
  order, and `signing_key_algs` the algorithm of each, in the same order
  (`ed25519`, `mldsa65`; both are `[]` without signing keys). The same two
  members are in the answers of approve and abort and in
  `GET /config/status` under `rollout`.

**Control-plane check.** `signer.sign` ends by verifying the signed
config with the signing keys' public halves, under the same AND policy,
as an edge trusting exactly those keys would. A config that fails (a
faulty signer) is not published: `ConfigStatus.last_error` reads
`control: revision <N> as signed does not verify with the signing keys:
...` and the Hub keeps the last published config. The saved rollout state
file is verified the same way before it is re-signed at restart; adding a
signing key of a new algorithm makes an old state file unusable once (the
error names the algorithm; the state is relearned from the edges). So
the restart that adds an ML-DSA-65 key ignores the Ed25519-only file (ERROR
`rollout: saved state unusable; learning the stable revision from the
edges`; `GET /api/v1/config/rollout` `restored` `edges`, `persist_error`
naming `mldsa65` until the first dual-signed write): add the key while
the rollout is complete, or the edges' reports decide the stable
revision. A later restart that drops the ML-DSA key restores from the
dual-signed file (`restored` `file`).

**Alarms.**
- `unsigned_config`: `platform edge -control <url>` runs without
  `-trusted-key-file` (the start warn `no -trusted-key-file: config
  signatures are not checked` stays). Not raised for `-config-file`,
  `platform dev` or tests.
- `lkg_untrusted`: the last-known-good config read at start fails the
  trust policy: unsigned, a required algorithm without a valid signature,
  an invalid signature or an algorithm mismatch of a required algorithm,
  more than 8 signatures, or an empty digest. Trusting a key of an
  algorithm that is not required never raises it. It is not
  served and not reported as a rejection; the edge stays not ready until a
  verified config arrives, which clears the alarm. Logged once at warn
  `the last-known-good config fails verification with the trusted keys
  and is not served (alarm lkg_untrusted); waiting for a verified config
  from the source` with `alarm`, `path` and `err`, plus, when the error is
  a missing signature (`ErrUnsigned`), a `hint`: `if -trusted-key-file or
  -require-sig-alg changed, restart with the previous ones, or have the
  control plane sign with every required algorithm's key first; trusting
  a new key or algorithm never needs this: require an algorithm only once
  the edges report sig_alg_requirable:<alg>, and before restarting an edge
  with new trust settings, check that `platform check-config -config-file
  <path> -trusted-key-file <each file> -require-sig-alg <each algorithm>`
  reports signature_policy accepted`. Right after it, the same start logs
  at error `ignoring a last-known-good config that does not load` with
  `path`, `epoch`, `rev` and `err`, as for any LKG that does not load.
- `lkg_corrupt` (D36): the LKG file exists but cannot be read back
  intact (`configsync.ReadFile` fails with anything but not-exist). Not
  served, so until the source delivers a config the edge serves nothing.
  Logged at error `ignoring an unreadable last-known-good config; it is
  not served, and until the source delivers a config the edge serves
  nothing (alarm lkg_corrupt)` with `alarm`, `path`, `err` and `cause`,
  one of `its content does not match its digest: tampered with, corrupted
  on disk, or written again by another program (a config with settings this
  edge does not know must be copied unchanged)`, `it holds a schema this
  build does not support
  (written by a newer build)`, `it cannot be read (permissions)` and `the
  file cannot be read, or is not a valid config encoding (truncated or
  corrupted)`. The first cause is also what a build older than this version
  says of a good file that holds a setting it does not know, after a
  downgrade (§4). A build of this version or later runs such a file and
  writes it back unchanged, ignored settings included. It replaces the
  error line `ignoring an unreadable last-known-good config` (`path`,
  `err`), which raised no alarm. Cleared when a new LKG file is written (a
  config passed its watchdog window); serving is unchanged.
- `sig_alg_unsigned:<alg>` (for example `sig_alg_unsigned:mldsa65`): `<alg>` is trusted but not required, and
  the live config, or the config the LKG file holds, has no valid
  signature of it. Requiring it now would reject them (and a restart
  would refuse the LKG: `lkg_untrusted`). Expected between trusting the
  algorithm and dual-signing.
- `sig_alg_requirable:<alg>`: `<alg>` is trusted but not required,
  the live config carries a valid signature of it, and so does, with a
  `StateDir`, the config the LKG file holds: the one read from it at
  start or the one last written to it successfully. While the file holds
  no config in this run (no file at start, or it failed to load as
  `lkg_corrupt` or `lkg_untrusted`, and none written since), and without a
  `StateDir`, the live config alone decides. A dual-signed config whose
  LKG write failed (`lkg_write_failed`) does not count: the file still
  holds the older config, so the alarm stays `sig_alg_unsigned:<alg>`
  (before a review fix it said requirable, and an edge restarted
  requiring the algorithm then refused its LKG). It is raised before the
  edge reaches its source when the LKG is dual-signed. A verdict that
  fell out of the 8 kept (`maxSigVerdicts`) counts as unsigned.
- While an ed25519 key is trusted, `ed25519` is always required, so no
  `sig_alg_*:ed25519` alarm can appear. There is no per-algorithm field
  in `configsync.Status`: per-algorithm state is these alarms (in
  `GET /api/v1/config/status` `edges[].alarms`), the two gauges, the
  counter and the log lines.
- On the control plane, `ConfigStatus.warnings` holds `configs are
  published unsigned: edges cannot verify them (unsigned_config)`
  whenever it has no signing keys, before any edge is known too (before,
  only once an edge was known); the start-up warn of `platform control`
  stays.

**Log lines.** At start, with keys trusted: INFO `config signature
policy` with `required`, `trusted` and `trusted_not_required`; then, once
per trusted algorithm that is not required, INFO `signature algorithm
trusted but not yet required: configs without its signature are
accepted; require it (-require-sig-alg <alg>, keeping the algorithms
already required; ed25519 stays required while an ed25519 key is trusted)
once every edge reports sig_alg_requirable:<alg>` with `alg`. When an
optional algorithm's verdict changes (each with `alg`, `epoch`, `rev`; the
WARN lines also with `alarm=sig_alg_unsigned:<alg>`): WARN `trusted but
not yet required; configs are not signed with it (the config was
accepted without its signature; do not require it before the control
plane signs with it)`, WARN `trusted but not yet required; the config's
signature with it does not verify and was ignored (the config was
accepted on its required signatures; check the control plane's keys and
this edge's trust files)`, and INFO `trusted but not yet required;
configs are signed with it: it can be required once the last-known-good
config is signed with it too (alarm sig_alg_requirable:<alg>)`.

**Rotating a key within one algorithm** stays make-before-break
(`control.Options.SigningKeys`): sign with the old and the new key,
trust the new key on the edges (trusting it early is harmless while the
config carries no bad signature under its key ID: any trusted key of a
required algorithm will do, but an invalid signature by one rejects the
config), wait until `keys_since` is set and the
stable revision and every edge are at or past it, then remove the old
public key from the edges (a config or LKG signed only by it would be
refused), then sign with the new key only.

**Adding ML-DSA-65** is dual-sign, trust, require (README, "Moving a
fleet from Ed25519 to Ed25519 + ML-DSA-65"; rehearsed by replay R8d and
the e2e tests):
1. `platform keygen -alg mldsa65`, then restart the control plane with a
   second `-signing-key-file` (keep the Ed25519 one) while the rollout is
   complete (the restart caveat above). That restart cannot use the state
   file, so it takes a new, dual-signed revision and rolls it out in stages
   (§6e); every later config is dual-signed too. Edges keep their
   Ed25519-only copy until their stage (`keys_since`).
   Edges that trust Ed25519 alone, of this build or of earlier ones,
   ignore the ML-DSA signature (an unknown key ID is skipped) and accept
   the configs; builds before ML-DSA-65 refuse an ML-DSA trust file at start
   (`-trusted-key-file <F>: unsupported trusted key algorithm ML-DSA-65`,
   exit 1).
2. Add `-trusted-key-file <F>.pub` on the edges and restart them one at
   a time. They keep serving their LKG and accepting configs, and show
   `sig_alg_unsigned:mldsa65` until dual-signed configs reach them and
   their LKG file (steps 1 and 2 may come in either order; trusting
   first never rejects).
3. Wait until every edge reports `sig_alg_requirable:mldsa65` (its live
   and LKG configs are dual-signed), not while `lkg_write_failed` is
   raised; preflight on each edge with `platform check-config
   -config-file <state-dir>/lkg.json -trusted-key-file <ed>.pub
   -trusted-key-file <ml>.pub -require-sig-alg mldsa65`.
4. Restart the edges with `-require-sig-alg mldsa65` (`ed25519` stays
   required on its own; the start logs `config signature policy` with
   `required="[ed25519 mldsa65]"`). From then on a config without a
   valid ML-DSA-65 signature is rejected (`edgeconfig: no signature from
   a trusted key for mldsa65 (a config must carry a valid signature for
   every required algorithm: ed25519, mldsa65)`), and one with a forged
   or damaged one too (`edgeconfig: invalid signature by trusted key
   <id>`).
5. Retiring `ed25519` would follow the same shape (the edges stop
   trusting it, keeping `-require-sig-alg mldsa65`, before the control
   plane stops signing with it); no test rehearses it. Adding a third
   algorithm repeats steps 1 to 4, keeping the `-require-sig-alg` flags
   already given.

`platform dev -mldsa` (default false) creates
`<state-dir>/signing-key-mldsa65` (0600) and `.pub` (0644) at first
start, dual-signs, and has its edge trust and require both algorithms.
The test-only algorithm (`TestTrustNewAlgorithmBeforeRequiringIt`, replay
R8c) still rehearses a generic second algorithm.

Requiring too early (or removing the key the control plane signs with):
`check-config` exits 1 naming the missing algorithm; the restarted edge
refuses its LKG (`lkg_untrusted`, not ready), rejects
every config of its source naming the missing algorithm
(`Status.Rejected`, `Status.Error`), and serves nothing (`/readyz` 503,
DNS REFUSED) until the control plane signs with it or the edge is
restarted with its previous settings (the LKG is then served at once). If
a candidate is rolling at that moment, its rejection halts the rollout
(the R8a protection) and the next revision is held for approval; a
rejection of the completed stable revision does not affect the rollout
(R8c checks this). The rejection is also the `config rejected; keeping
the current config` log line.

**Preflight** (`platform check-config`). Before restarting an edge with
new trust settings, run on that edge, as its user (`lkg.json` is mode
0600): `platform check-config -config-file <state-dir>/lkg.json
-trusted-key-file <each file> -require-sig-alg <each algorithm>` and
restart only on `"signature_policy": "accepted"` (exit 0). It evaluates
the file as an edge with those settings would. It reports `signatures`
(`key_id`, `alg`, `trusted`, `valid`, for the first 8),
`trusted_algorithms`, `required_algorithms` (new; `ed25519` included
whenever an ed25519 key file is given), `signature_policy` (`accepted`,
`rejected`, or `not_checked` without `-trusted-key-file`; it follows the
required set, and `rejected` is exit 1), `missing_algorithms` (trusted
algorithms without a valid signature, required or not) and `algorithms`
(new: per trusted algorithm `alg`, `required`, `signed`, `verified`, and,
for one that is not required, `accepted_if_required`: whether an edge
that also required it would accept the file). The signature fields are
absent when the file cannot be read (a digest mismatch included); schema
errors take precedence over the policy's wording in `error`. A file
signed with ed25519 only, checked with key files of two algorithms, now
reads `accepted` unless `-require-sig-alg` names the second one.

It also says what an edge of its own version would leave out of the file
(§4): `ignored_settings` (covered by the digest: a newer control plane
wrote them), `dropped_settings` (in the file, but no digest covers them: a
typing mistake, or added later) and `unmet_requirements` (both kinds of
name, and only for a file that passed the schema, digest and signature
checks). Each is absent when empty, and the first two hold at most 32
entries. They are warnings, not errors (`warnings.config`,
`warnings.proxy`, `warnings.dns`), and leave `ok` and the exit code as they
are. So before a downgrade, run the check-config of the
*old* build on the saved config: a build older than this version answers
`digest mismatch` (exit 1) when it could not start from the file.

**What the trust model does not stop.** Until an algorithm is required,
its signature protects nothing: a config stripped of it, or carrying an
invalid one, is accepted (counted and alarmed only). Whoever holds a
trusted private key of every required algorithm (the control plane) can
sign any config; one required algorithm's key is not enough once two are
required (the AND rule). With `ed25519` and `mldsa65` both required,
forging a config needs, for each required algorithm, its trusted
private key or a break of that algorithm. A quantum attacker able to
forge Ed25519 signatures therefore also needs the ML-DSA-65 private
key, or a break of ML-DSA-65. Until an edge requires `mldsa65`, config
authenticity on it is classical. ML-DSA-65 protects config authenticity only: not the TLS
links that carry the configs (§6i), not the secrets inside a config
(certificate private keys, challenge-cookie keys), which anyone who can
read the transport or the LKG file reads, and not a stolen signing key.
An edge without trusted keys accepts unsigned configs, and decodes whatever
its control URL answers (`unsigned_config` only warns). Trust settings change
only with a restart. What a host that answers in place of the control plane
can still do to an edge with trusted keys is in §11, known limitations.

**FIPS 140-3 module v1.0.0.** Under `GOFIPS140=v1.0.0` `crypto/mldsa` is
unavailable (`mldsa.NewPublicKey` returns an error): an ML-DSA trusted
key would fail to parse at start (`x509.ParsePKIXPublicKey` in
`loadTrustedKeys`), so the edge would not start at all; an ML-DSA
signing key presumably stops the control plane at start the same way.
Neither is tested.

### 6k. Tunnel authentication and connector keys

A connector proves to every edge it dials that it belongs to a tunnel,
with the tunnel's secret (protocol v1) or with a key pair whose public
half is registered on the tunnel (protocol v2; D53). Code: `model/tunnel.go`,
`control/tunnel_auth.go` and `tunnel_edges.go`, `edgeconfig/tunnelauth.go`,
`edge/tunnel/auth.go` and `internal/connector`, which keeps its own copy of
the protocol (it imports no platform package).

**Protocol.** ALPN chooses the hello. The edge offers `platform-tunnel/2`
and `platform-tunnel/1` and prefers v2; a connector offers v2 only when it
has a key, and v1 only when it has the secret or, with a key alone, to
learn that it met an older edge. TLS authenticates the choice, so the
connector knows which kind of edge it met before it sends anything.

| | v1 | v2 |
|---|---|---|
| hello, one JSON line | at most 4 KiB: `v` 1, `tunnel_id`, `secret`, `connector_id`, `version` | at most 8 KiB: `v` 2, `tunnel_id`, `connector_id`, `version`, `alg`, `key_id`, `sig` |
| credential on the wire | the secret, reusable by whoever reads it at an edge | a signature valid for this TLS connection only |
| reply | `{"ok":true}` or `{"ok":false,"error":"..."}` | the same |

A v2 hello that has a `secret` member is refused as malformed, so a
connector that leaks its secret there is noticed. What follows the hello
(HTTP/2, §6h) is the same.

Keys protect the credential, not the traffic. The edge ends the tunnel's
TLS, so whoever controls an edge reads, and can change, the requests and
responses that pass through it. Whoever copies a connector's private key
file can attach a connector until the key is deleted and that change has
reached every edge.

**What the signature covers.** `"platform-tunnel-auth-v2\x00"` followed by
32 bytes of keying material that both ends export from the TLS connection
(RFC 5705; RFC 8446 §7.5) under the label
`EXPERIMENTAL-platform-tunnel-auth`. The exporter context is the byte 2,
then tunnel ID, connector ID, algorithm and key ID, each preceded by its
length as 16 bits, big-endian. Keying material differs on every
connection, so a hello that was captured or relayed, by another edge too,
opens nothing. Algorithms: `ed25519` and `mldsa65` (FIPS 204, context
string `platform-tunnel-auth-v2`). The prefix and the context string keep
these signatures apart from config signatures (§6j), even if one key were
used for both. That is refused twice, at registration (422) and by the
edge, which ignores a tunnel key it also trusts for configs (ERROR
`ignoring a tunnel key that is also trusted to sign this edge's configs:
...`); a key that became a signing key later shows in the tunnel's warning
`key_signs_configs`, in the `tunnel_key_signs_configs` line of `GET
/config/status` and in the crypto report. Keys for which anyone can make
signatures (small-order Ed25519 points, an ML-DSA key with t1 zero) are
refused too.

**Modes.** `auth` of the tunnel, as each edge's current config has it:

| `auth` | v1 secret | v2 key | stored and published secret digest |
|---|---|---|---|
| `secret` (default) | yes | no (`key_not_allowed`) | the secret's |
| `secret_or_key` | yes | yes | the secret's |
| `key` | no (`secret_not_allowed`) | yes | 64 zeros (`NoTunnelSecret`): no secret hashes to it, and an older control plane, which refuses to publish an empty digest, still accepts the record |

The mode, the keys and a previous secret travel in the `tunnel-auth/1`
extension line of `Tunnel.Name` (§4). An entry in mode `secret` without a
grace has no extension. An extension an edge cannot read (malformed, an
unknown major or mode, given twice) makes it leave the tunnel out and
refuse its connectors: the extension only ever restricts, so falling back
to the secret could admit what the operator has shut out. An entry costs
about 125 bytes of config plus its name; an Ed25519 key adds 179 bytes, an
ML-DSA-65 key 2,751, eight of those 21,623. (First ML-DSA-65 keys for all
of a platform's tunnels in one rollout pass the guard's growth rule, §6e,
on platforms of up to about 360 tunnels, and for about 330 of 1,000 or 250
of 5,000; the figures shift a little with the length of the names.)

**Who is refused, and what they learn.** An edge checks a credential by
one rule at the hello, again at registration, at every config change and
every ping (15s). The reasons are the labels of
`edge_tunnel_auth_failures_total` (§6g); the edge's log line gives each in
words (`bad secret`, `unknown tunnel`). The connector is told only
`authentication failed` for every reason that concerns the tunnel or the
credential, and otherwise `malformed hello`, `unsupported protocol
version`, `tls alpn platform-tunnel/1 required`, `too many connections for
this tunnel` (16 per edge) or `edge shutting down`. Both digests are
always compared, in constant time, and a hello for
an unknown tunnel or key is verified against a key nobody holds, so the
time of a refusal does not tell either whether it exists. A live
connection whose credential is no longer good is detached, with the reason
`tunnel removed from config`, `tunnel secret rotated`, `previous tunnel
secret expired`, `tunnel key removed` or `tunnel authentication changed`.

**Secret rotation** (D54). `rotate_secret` makes a new secret and keeps
the digest of the replaced one until an absolute time, `grace` after the
request (default 24h, `0s`, or 1s to 168h). Only one previous secret
exists: another rotation with a grace is 409 `grace_active`, and one with
`0s` revokes both.

- The *edges* enforce the end, each by its own clock plus one minute, and
  detach what still uses the previous secret at the next ping. A
  connection on the old secret becomes `secret_previous` without being
  touched.
- The *compiler* leaves an expired previous secret out of whatever it
  publishes next. That revokes it even on an edge with a slow clock. The
  control plane does not publish only for that.
- `end_secret_grace` is that at once.

**Connections, as the control plane knows them.** Edges report for each
tunnel how many connections use which credential class (`Status.tunnel_auth`:
`id`, `secret`, `secret_previous`, `key`; at most 128 KiB, tunnels beyond
that left out; older control planes ignore the field). `GET
/tunnels/{id}` sums the last reports of the live edges (one every 15s; an
edge counts as live for 90s after it was last heard from): `connections`
`{edges, secret, secret_previous, key, pending_edges, unreported_edges}`,
absent when there is no connection and nothing pending. `pending_edges`
counts the live edges
that run a revision older than the tunnel's last change;
`unreported_edges` those that have connections but do not sort them
(older builds). For one live window (90s) after a control-plane start
edges may be missing, which the warning `connections_incomplete` says.

**Warnings** (`{kind, field, message}` on `GET` of the tunnel and on
every change; `connections_cut` and `secret_still_valid` only in the
answer to the change that causes them; they never refuse anything):
`previous_secret_valid`,
`grace_old_edges`, `key_auth_old_edges`, `no_keys`, `keys_unused`,
`key_not_published`, `connections_cut`, `secret_still_valid`,
`edges_pending`, `grace_too_short`, `connections_incomplete`,
`key_signs_configs`. The state machine of a migration is therefore

```
secret --(keys registered, PATCH secret_or_key)--> secret_or_key, edges pending
       --(pending_edges gone)--> connectors restarted with -key-file, one by one
       --(secret, secret_previous, pending_edges, unreported_edges gone)--> PATCH key
key    --(PATCH secret_or_key or secret: a new secret, shown once)--> back
```

and each arrow waits on what `GET` shows. Restarting a connector with a
key before `pending_edges` is gone cuts it off from the edges that do not
have the change yet. Measured with real processes, 3 edges, the default
lane, one connector and one request a second through each edge: from
registering the key and `secret_or_key` until the connector ran on its key
on every edge took 364s, with no failed request (its replacement was
started before the old process was stopped). The last step (`PATCH key`)
was not part of that run; it is another rollout of about 6 minutes.

**The connector.** With a key it signs on v2 and never sends the secret to
an edge that speaks v2, nor after a refusal: a refused key would otherwise
be a way to ask for the secret (ERROR `edge refused the connector's key:
...`). On an edge that speaks only v1 it sends the secret if it has one,
with WARN `edge does not support key authentication: sending the tunnel
secret`, or ERROR `edge supported key authentication before and does not
now: was it downgraded? ...` if that edge spoke v2 to it earlier; without
a secret it sends nothing (`edge does not support key authentication (it
is older than this connector): ...`). A `-key-file` that cannot be read or
holds no usable private key stops it at start. A key the tunnel does not
have is refused by the edges and retried (pauses up to 30s), with the
ERROR above.

**Compatibility** (old means a build from before this section):

| Control plane | Edge | Connector | Result |
|---|---|---|---|
| new | old | any | the edge accepts the configs; it takes the current secret only, refuses the previous one at once, and refuses every connector of a `key` tunnel |
| new | new | old, or new with a secret | works in `secret` and `secret_or_key` |
| new | new | new with a key | works in `secret_or_key` and `key` |
| old | new | old, or new with a secret | works, without graces |
| old | new | new with a key | refused: an old control plane publishes no keys |

**Rollback and roll forward** (D56). An old control plane does not know
the extension. Its first write publishes every tunnel without it, which
ends graces and key authentication on upgraded edges, `secret_or_key`
included, and a tunnel record it rewrites loses mode and keys. README,
"Upgrade notes", has the steps to take first. When this build starts and
the rollout state file says that another build may have compiled what the
edges run (`compiler`, §6e), `restampTunnels` writes every tunnel whose
entry has an extension again, unchanged, in one revision, except those the
saved config already carries when it is the store's latest revision (WARN
`tunnels: another build may have compiled what the edges run, ...:
published them again`). It takes the configured lane and the guards like
any change, and
a pending `-zone-hsts` change, stored HSTS that was not sent so far
included, goes out with it. Without this step the
edges would keep the shorter entries, since an edge never fetches a
revision it already runs.

**Costs** (another machine than §6j's table, a shared 4-vCPU 2.1 GHz Xeon,
go1.27.5; config signing takes about as long there): Ed25519 signs in
about 0.04 ms and verifies in about 0.1 ms, ML-DSA-65 in about 1.1 ms and
0.3 ms, per attachment; `GET
/tunnels/{id}` reads the Hub in about 0.67 ms with 1,000 edges and 1,000
tunnels.

### 6l. Platform secret rotation

The platform secret derives every zone's challenge key (§7, Secrets), with
which edges sign clearances and challenges. A rotation (D51;
`control/secret_rotation.go`) replaces it make-before-break:

```
 (no rotation)
     | POST rotation
     v
 accept   edges sign with the old key, accept old and new
     |  \-- POST abort --> (no rotation), the old key stays
     | settled
     v
 sign     edges sign with the new key, accept new and old <--+
     | settled, and 37m since it was in place on every live  |
     | edge; if one runs an older config meanwhile ----------+
     v         (settled_at cleared, the 37m start over)
 (no rotation)   edges sign with and accept the new key only
```

- **On the wire** the signing key stays in `Policy.ChallengeKey`; the
  other key is the `challenge-keys/1` extension line of
  `Policy.Bot.Version` (§4). An edge checks a clearance, and the proof of
  work of a challenge, against the signing key and then the accept-only
  key; with two keys to try, a guessed challenge answer passes twice as
  often during a rotation.
- **A phase settles** when its revision is published, the rollout's stable
  revision is at least it, every live edge runs it or a later one, this
  process compiled a revision that is in place too, edges had one live
  window (90s) to report since the control plane started, and all that has
  held for 90s (`waiting_for` says which is missing). The hold covers an
  edge's watchdog, which can revert a revision after the rollout counted
  it stable.
- **The retire grace** is the life of what the old key signed: clearance
  30m + challenge 5m + 2m for clocks. It counts from the moment `sign` was
  in place on every live edge (`settled_at`, the start of its 90s hold).
- **Fall-backs.** In phase `sign`, a live edge that runs an older config
  signs with the previous key again. The Hub remembers the last 8 other
  configs of each edge (`configsync/past.go`), so an edge that caught up
  between two looks is noticed as well. Before the phase has settled,
  either only starts the 90s hold over. After that it clears `settled_at`
  in the store, sets `fell_back_at`, and the full 37 minutes start over
  once the revision is in place again (WARN `platform secret rotation:
  edges sign with the previous key again; ...`). Edges that are not live
  are not waited for:
  one lost edge would otherwise keep the old key forever.
- **Loop.** It checks every 5s and, while a settled `sign` waits to retire
  the old key, also when edges report (at most every 250ms). Its state is
  in the store (each change is a compare-and-swap on
  id, phase and revision), so it continues after a restart; only the 90s
  hold starts anew. A phase that has waited an hour raises
  `platform_secret_rotation_stalled`.
- **Duration** in the default lane: two rollouts of about 6 minutes, the
  90s of `accept` and 37m, so the old key is retired after about 51
  minutes. The retirement is a revision too: the last edge stops accepting
  the old key when it runs it, about 6 minutes later (about 57 in all;
  `previous_key_accepted_by` names the live edges that still do).

`GET /platform_secret/rotation` answers `rotation` (`null` or `id`,
`phase`, `started_at`, `phase_since`, `phase_rev`, `next_phase`,
`next_phase_due`, `settled_at`, `fell_back_at`, `waiting_for`, `stalled`,
`stalled_since`), `last_rotation` (`id`, `started_at`, `completed_at` or
`aborted_at`, `rev`), `last_completed_rotation`,
`previous_key_accepted_by` (edges that still run a config that accepts
the retired key), `secret_since`, `unreadable`, `retire_grace` and
`stall_after`. No secret, nor a digest or key ID of one, is in any answer
or log line.

**Older builds.** An edge built before this rotation ignores the extension
line and knows the signing key only: it accepts every config, accepts only
clearances made with the signing key of the config it runs (in phase
`accept` that is the old key, so a leaked one still works there), and
challenges visitors who
come with a clearance of the other key again, which ends with the
retirement. An older control plane keeps compiling
from the signing secret and leaves the rotation where it is; this build
continues it, and begins the phase's wait anew. A rotation written by a
newer build that this one cannot read is not touched
(`platform_secret_rotation_unreadable`, 409 `rotation_unreadable`).

### 6m. The crypto report

`Service.CryptoReport` (`GET /crypto`) and `control.OfflineCryptoReport`
(`platform control -crypto-report`) build the same inventory
(`control/cryptoreport*.go`; D58): which keys and algorithms the control
plane knows of, until when, and whether they are post-quantum. The offline
form reads the flags, key files and store as a start does and refuses what
a start refuses; it writes nothing and opens no connection, so it has no
edge reports (section `edges`) and no observed handshakes; nodes, their
tokens and join tokens come from the store.

- **Format 1**: `format`, `source` (`live` or `offline`), `generated_at`,
  `summary` (`status` and the counts `ok`, `warn`, `bad`, `post_quantum`,
  `hybrid`, `not_post_quantum`), `items` and `notes`.
- **Sections**, in this order: `signing`, `api_listener`, `dev_ca`,
  `acme`, `zone_certificates`, `edge_identity`, `admin_tokens`,
  `audit_log`, `tunnels`, `access`, `platform_secret`, `key_exchange`,
  `edges`, `toolchain`, `report_process`.
- **Status** follows what an operator must do, from a fixed set of rules
  (one `bad` item makes the offline form exit 1). The main rules:

  | Item | `warn` | `bad` |
  |---|---|---|
  | any key | a type, curve or algorithm the report cannot classify | RSA under 2048 bits |
  | dev CA | ends within 365 days | within 30 days; cannot be decoded |
  | API listener | the certificate ends within 30 days; its chain ends before the leaf | plain HTTP on a non-loopback address; the certificate is expired or not valid yet |
  | zone certificates | end within max(7 days, min(25% of the validity, 30 days)); issuance failed 3 times or more in a row; certificates the edges skip | a name without a certificate that is valid now |
  | edge identity | a shared edge token is set; an expired token of a node that is not disabled | |
  | admin tokens | legacy, expired or ending within 7 days | |
  | config signing | unsigned; a signing key that is also a connector key | |
  | platform secret rotation | stalled, unreadable, or a retired key still accepted over an hour after its retirement | |
  | ACME account key | a pending key (§6d) | |
  | key exchange | TLS defaults without a hybrid group (self-test, API listener on `prefer`); the self-test did not run; the ACME directory is plain `http://` | the self-test failed |
  | process | GODEBUG settings that weaken cryptography (`tlsmlkem=0`) or have no effect; `fips140=only` | |
  | edges | edges that stopped reporting; enrolled nodes that have sent no report for 90s since the control plane started or the node was enrolled (counted, not named: only admins may list nodes) | |
  | edges' alarms | `unsigned_config`, `pq_unavailable`, `control_link_classical`, `tunnel_kex_classical`, `cert_expiring`, `sig_alg_unsigned` | `lkg_untrusted`, `lkg_corrupt`, `control_link_plaintext`, `admin_plaintext`, `control_kex_refused`, `cert_expired` |

- **Quantum class** (`post_quantum`, `hybrid`, `not_post_quantum`,
  `symmetric`, or absent). A classical **signature or certificate** never
  raises a status: it is the known state of the platform, not a fault, and
  a report that is always red is not read. A classical **key exchange** of
  the platform's own does (`warn`): it offers a hybrid group everywhere,
  so losing it is a fault (self-test, listener, `tlsmlkem=0`,
  `control_link_classical`, `tunnel_kex_classical`, `pq_unavailable`).
  Peers that connect with a classical group are only counted.
- **What it leaves out.** Private material is never decoded; tokens and
  secrets appear as counts. Node, join, admin and shared edge tokens and
  file paths are only for roles with the fleet permission (admin). `notes`
  (absent when there is nothing to say) names what the caller's role, the
  offline mode or `platform dev` left out. For one live window (90s) after
  a control-plane start, edges that have not reported yet are missing from
  section `edges`, and so are their alarms: a note and the reason of the
  item `edges` say so. That alone does not raise the item's status. After
  that window an enrolled node that has sent no report does (`warn`). An
  edge with the shared edge token has no stored record: it stays missing
  until it reports.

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
GET|PUT|PATCH|DELETE /pools/{pool_id}     PATCH {"zones":[...]}: sharing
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
GET                  /tls                  the control plane's key-exchange report (§6i)
GET                  /crypto               the crypto report (§6m)
GET|POST             /platform_secret/rotation        status; POST starts one -> 202 (§6l)
POST                 /platform_secret/rotation/abort  phase accept only
GET                  /acme_account         the ACME account and its key's thumbprint (§6d)
POST                 /acme_account/rollover           {"expect_key_thumbprint"?}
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
  | 409 | `already_exists` (or overlaps), `in_use`, `rollout_conflict`; `grace_active` (§6k); `rotation_in_progress`, `rotation_unreadable`, `no_rotation`, `rotation_not_abortable` (§6l); `rollover_unavailable`, `acme_rollover_in_progress`, `acme_key_changed` (§6d) |
  | 412 | `If-Match` failed |
  | 413 | `too_large`: request body over its bound (1 MiB for most writes) |
  | 422 | validation failed |
  | 429 | `rate_limited` (enrollment, rotation) |
  | 502 | `config_rejected`: `wait_rev` saw an edge refuse the revision, or a later one, that it was served (§6e); `acme_ca_error`: the CA refused the account key change, or could not be asked about the account before it; nothing changed |
  | 503 | `canceled`: the request was canceled (e.g. at shutdown); `unavailable`: no control service configured; `audit_unavailable`: the audit log cannot be written, so the change was refused and nothing changed; `acme_rollover_unresolved`: the outcome of an account key change is not known yet (§6d) |
  | 504 | `timeout`: `wait_rev` timed out, or an account key rollover waited 2 minutes for a running account registration or key check (nothing was sent to the CA) |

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
they change only when a revision is published. Then `configs are
published unsigned: edges cannot verify them (unsigned_config)` when the
control plane has no signing keys, whether or not an edge is known (§6j),
and the admin token file lines (`admin_tokens_stale`,
`admin_tokens_conflict`, `admin_tokens_empty`; see "Reload." below), the
lines about what the connected edges make of their configs and the `zone
hsts: ...` lines (both below), `platform parameters: ...` while a changed
flag waits for the next write (§2), the platform secret's and the ACME
account key's: `platform_secret_rotation_stalled`,
`platform_secret_previous_key_accepted`,
`platform_secret_rotation_unreadable` (§6l) and
`acme_account_key_rollover_unresolved` (§6d), and
`tunnel_key_signs_configs` for a config signing key that is also a
connector key (§6k). It carries no per-edge telemetry summary.

**Lines about the edges' configs** (`control/edge_configs.go`; §4). They
name connected edges only. A fleet that is up to date, runs what it should
and has refused nothing else has none:

- `edge_refuses_config: edge E refused revision X and ...`: the edge
  refused a config, or ran it and went back from it. The refused revision
  has a higher number than the one the edge runs, or it is the edge's target
  now; whether the two have equal content does not matter. An edge that has
  run a later revision since has no line. The line
  - says what the edge runs meanwhile: an old revision, which it serves for
    all zones; a config of another store; or nothing. It gets no change
    until it accepts one, and a rollout stops when this edge refuses its
    revision;
  - repeats the edge's own reason (at most 300 bytes);
  - says what to do: upgrade the edge if it is too old for the config, take
    HSTS out if it may be too old for that, fix what the reason names, or
    stop an edge that nobody needs and wait until the line is gone (the
    live window, 90s). Then, if the rollout stopped, make any write and
    approve its revision if it is held. An edge that went back because of
    faults does not take that revision again, but tries the next one, so
    after the fix it always needs a write.

  If this process has not served the edge that revision (§6e, step 6), the
  line has another form: `edge_refuses_config: edge E refused a config that
  claimed to be revision X and ... This control plane has not sent it that
  revision since it started.` It says that something else may answer the
  edge, so that the way between the two needs a check, and that this refusal
  alone does not stop a rollout. It ends with the advice above, for a
  revision that an earlier process sent. It gives way to the usual line once
  the edge has been served the revision and still refuses it.

  At most 20 lines, then one that counts the rest. Which case it is, is
  decided from fields of the report and from what the Hub has served, never
  from the text of the reason.
- `earlier_edges: N connected edge(s) run an earlier build: ...`: their
  reports have no `max_schema`, so they refuse a whole config that holds a
  setting they do not know. Upgrade them before the control plane is
  upgraded again.
- `zone hsts: N connected edge(s) are too old for HSTS: ...`: the edge runs
  a config but reports neither `max_schema` nor `applied_digest`, and HSTS
  is published, or will be with the next write.
- `ignored_settings: N connected edge(s) ignore settings of their config
  that they do not know: ...`: they serve without them.
- `unmet_requirements: N connected edge(s) do not have what some zones
  need: ...`: for a name that starts with `dns:` they answer the DNS queries
  of the zones that need it with REFUSED, for every other name the requests
  with 503 `edge_too_old`. They serve all other zones. Both lines come from
  the report's fields of the same names.

The last four name at most 5 edges and count the rest.

The other `zone hsts:` lines (§6c) are about `-zone-hsts`. With the flag
off: the published config still carries HSTS (make a write), or the
rollout's stable revision still does, which the edges are served until a
later revision without HSTS reaches them. With the flag on: zones enable
HSTS but the published config carries none (the next write, which can be the
control plane's own, publishes it), or the first revision that carries it is
held (its approval sends it). Each of the last two says that browsers keep a
policy for its `max_age`, and that a restart with `-zone-hsts=false`
prevents it now.

`?wait_rev=N` waits until every live edge has applied N (`timeout` default
30s, at most 60s; 504 `timeout`, 502 `config_rejected`; §6e, step 9).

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
strict, with the pool's `origin_ca_pem` for a private CA). The HSTS
warnings (`hsts_not_published`, `hsts_without_always_use_https`,
`hsts_subdomains_not_https`, `hsts_preload`, `hsts_withdrawn`; "Zone
settings" below) are in the same list, and also on zone create. The key is
absent without warnings, and on zone list.

**Analytics** (`GET /analytics`, `GET /zones/{zone_id}/analytics`, the
read permission): platform totals, per-minute series, and top zones,
hosts, paths and client IPs (per zone: its top hosts and paths), from the
collector's
window (§6g). `since` (default 15m, at most the window) and `until`
(default 0m) are whole minutes before now; `step` is 1m (default), 5m or
15m and must divide `since - until`. A bad parameter is 400; an unknown
zone 404. With the collector disabled (negative `-analytics-interval`),
both answer 404 `not_configured`, message `not configured: analytics is
not collected (the collector is disabled: negative -analytics-interval);
there are no traffic figures and no gap counts`, after the parameter
checks (and, per zone, the zone lookup); before, they answered zeros.
Results carry `window`, `partial` (a summary was truncated, a
minute is still open, or ingestion dropped data), `edges_reporting` and,
for the platform, the `ingestion` counters (`passes`, `summaries`,
`duplicates`, `late`, `future`, `schema_rejected`, `malformed`,
`oversize`, `sketch_errors`, `gaps`, `missing_summaries`,
`unplaced_gaps`, `hub_evicted`, `send_times_ignored`, ...). For edges of older builds `gaps`
counts summaries that start later than their edge's last End, and, for
an edge the collector has no End for yet, summaries handed out after the
Hub dropped some of the edge's summaries; for numbered edges it counts
skipped `seq` numbers, first sights above `seq` 1 and boots that stopped
without their final summary (§6g). `missing_summaries` counts the
summaries the numbering shows never arrived, `unplaced_gaps` the gaps
that could not be placed in time (also in `gaps`). `hub_evicted` counts
every summary the Hub dropped unread, those replaced while no reader was
declared included. `send_times_ignored` counts summaries whose edge send
time was more than 24h from their arrival and was ignored (§6g).
Minutes are on the control plane's clock for edges that stamp their send
time and are more than 1s off (§6g).

**Key exchange** (`GET /tls`, read permission, global): the control
plane's `tlskex` report, `Cache-Control: no-store`, for example:

```json
{"self_test":{"ran":true,"ok":true,"at":"2026-12-15T10:00:00Z"},
 "paths":{"control_server":{"counts":{"X25519MLKEM768":12,"P384":1},"total":13,"hybrid":12,
   "last":{"version":772,"group":4588,"label":"X25519MLKEM768"},"last_at":"2026-12-15T10:04:31Z"}}}
```

`self_test.error` (at most 512 bytes) appears when it failed. `paths`
holds only paths with at least one recorded connection: `control_server`
(completed handshakes, once per connection) and `acme` (client side).
`version` is the TLS version number (772 = TLS 1.3) and `group` the IANA
codepoint (4588 X25519MLKEM768, 4587 SecP256r1MLKEM768, 4589
SecP384r1MLKEM1024). 404 `not_configured` without a monitor (the
`platform` commands always set one).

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
  `#` makes the file read as comments only, a file with no token. An
  empty or blank file holds no token too, so removing the legacy token
  revokes it.
- **v2** (that line starts with `{`): one JSON object per line, unknown
  fields rejected, `{"name","sha256","role","zones","expires"}`. `name`:
  1-64 characters of `[a-z0-9._-]`, unique across the files. `sha256`: the
  64 lowercase hex digits of SHA-256(token), unique across the files.
  `role`: viewer, editor, operator, approver or admin. `zones`: viewer and
  editor only, at most 100 zone IDs without duplicates, required for an
  editor; a present but empty list is an error for every role (an empty
  selector never means all). `expires`: optional, RFC 3339. Errors name
  the file and the line, never its content. A file that is empty, blank
  (whitespace or a byte order mark only) or only comments holds no token,
  which revokes the tokens it held.
- Zero tokens is a state, at start as after a reload (D32): files that are
  present and parse but hold no token start, with WARN `the admin token
  files hold no token: every API call with a token from them gets 401
  until a file holds one (admin_tokens_empty)` (`files`), and the status
  line `the admin token files hold no token in use: every API call with a
  token from them gets 401 (admin_tokens_empty)`; a token added later works
  within one poll. Reading that status line itself needs a token, so the
  WARN is the practical signal. Start still fails (exit 1, `assemble: api:
  admin token file <path>: <err>`) on a missing, unreadable, malformed or
  non-regular file (`not a regular file`), on a name or sha256 in two
  files, and on more than 1000 tokens; without `-admin-token-file` it is a
  usage error (exit 2). A file is at most 1 MiB, and the files hold at most
  1000 tokens together.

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
91 entries keyed `METHOD PATTERN` exactly as registered, each naming the
permission and the path parameter of its zone; HEAD follows GET. The
route registration looks each route up and wraps it with the check, so no
route is served without one; a route missing from the table needs admin
and is logged at WARN `route missing from the permission table: only
admin tokens may call it` (D24). `TestRoutePermissionTableComplete` fails
on an unmapped route and on an entry that is not registered.

- **read:** the zone reads (the zone, records, routes, certificates,
  rulesets, access, service tokens, zone analytics) and `POST
  .../rulesets/{phase}` (it serves only `rulesets/test`, which changes
  nothing); the global reads (pools and their health, lists, tunnels and
  their keys, managed rulesets, `dev_ca`, analytics, `tls`, `crypto` (some
  items for admins only, §6m), the platform secret rotation's status, the
  ACME account, config status and rollout) and
  `POST /config/preview` (it compiles and publishes nothing); `GET /zones`.
- **zone_write:** zone settings, `activation_check` and `activate`,
  records, routes, certificates (create, delete, renew), ruleset PUT and
  DELETE, access, service tokens (create, delete, rotate), cache purges.
- **global_write:** creating and deleting zones, pools, lists and their
  items, sharing pools and lists with zones (`PATCH`), tunnels: create,
  delete, `PATCH` (auth), `rotate_secret`, `end_secret_grace` and keys.
- **rollout:** `POST /config/rollout/approve` and `/abort`.
- **fleet:** join tokens, nodes (with drain, undrain and `rotate_token`),
  `GET /fleet/feed` and `GET /fleet/plan`.
- **admin only:** starting and aborting a platform secret rotation, and
  `POST /acme_account/rollover`. No other role may touch what every zone
  or certificate depends on.

**Zone scope.** A token limited to zones (a viewer with zones, every
editor) may call only the routes whose `{zone_id}` is one of its zones,
plus `GET /zones`, which then lists its zones only. Every other route
answers 403, global reads included, because they reveal other tenants.

**Sharing of global lists and pools** (D40; `internal/model/sharing.go`,
`internal/control/sharing.go`). Lists and pools have a `zones` field: zone
IDs (`zn_` then `a-z`, `0-9`, `_`, at most 64 characters; at most 100,
`model.MaxShareZones`), `["*"]` for every zone (zones created later
included; `"*"` stands alone), or `[]` for none, the default of a new
object. Values are trimmed, sorted and de-duplicated on write; answers
show the sorted form. The API marks calls of zone-scoped tokens
(`control.WithZoneScope`); for them a list or pool not shared with the
zone is answered exactly as one that does not exist, with the same store
lookups:
- ruleset `PUT` and dry-run: a rule the write adds or changes that names
  an unshared list is 422 `validation_failed` on `rules[i].expression`,
  `rule <id>: unknown list $<name> (line L, column C)`, byte for byte the
  answer for a missing list, other errors of the same write included. A
  rule the write keeps unchanged (the same ID and expression as a stored
  rule of that phase, enabled or not, in any position) keeps the lists it
  names, so an operator's rule stays editable around: it may stay, move,
  be disabled or enabled, or change its action. Stored rules of other
  phases never make a list usable (`validateRulesWrite`: a non-kept rule
  that compiles differently with the shared lists than with the shared
  plus stored ones is checked with its expression masked, so it counts for
  nothing, and gets the shared-lists error);
- `POST .../rulesets/test`: a rule naming an unshared list, a kept
  operator rule included, evaluates as with an unknown list (`unknown`,
  error `unknown list $name`, no terminating rule), whatever `client_ip`
  is sent;
- routes `POST` and `PUT`: an unshared pool is 422 `unknown pool "<id>"`;
  a `PUT` keeps the pools the route already uses;
- a refused reference pins nothing, so `DELETE` of the list or pool is
  not blocked (no 409) by a zone token's attempts.

Global viewers, operators, admins, legacy tokens and the platform itself
are not limited. `PATCH /lists/{list_id}` and `PATCH /pools/{pool_id}`
(global_write; a zone token gets 403, audited as `auth_failure`) take
`{"zones": [...]}` and nothing else (an unknown field is 400; a missing or
null `zones` is 422 on `zones`, `required: zone IDs, ["*"] for every
zone, or [] for none`), honour an optional `If-Match` (412), are audited
(intent and outcome), write nothing when nothing changes, and answer the
list plus `used_by` or the pool plus `warnings`, with `ETag` and
`X-Config-Revision`. `POST` accepts `zones`; `PUT` keeps the sharing when
`zones` is absent or null and checks a given one as `PATCH` does. `GET`
of lists (summaries too) and pools shows `zones`. Validation (422
`validation_failed`; `i` is the element's position in the request as
sent, its first occurrence if repeated): `zones[i]: unknown zone
"zn_..."` (only zones newly added are checked), `zones[i]: "*" shares
with every zone: list no zone ID with it`, `zones[i]: "x" is not a zone
ID (want zn_..., or ["*"] for every zone)`, `zones: lists N zones; the
limit is 100 (share with every zone with ["*"])`. Unsharing a zone whose
stored rules or routes use the object is 409 `in_use`: `in use: list
$<name> is referenced by the rules of zone zn_x (a.test), which the new
sharing leaves out; remove those references first, or keep sharing with
the zone` (plural `zones ... keep sharing with the zones`; pools: `in use:
pool <id> (<name>) is used by the routes of zone ...`; at most 10 zones
named, then `and N more`). A zone that uses the object without being in
its sharing (a reference written by an unlimited token) does not block
unsharing. Sharing never reaches the edges: the compiled config is
unchanged, but a sharing write bumps the store revision.

**Upgrade migration.** At every start, before anything is served,
`control.New` shares each list or pool stored by an earlier version (no
`zones` key) with the existing zones that use it, in one store
transaction: a list with the zones whose stored rules reference it (a
stored rule that does not compile counts as using every list whose
`$name` it contains), a pool with the zones whose routes use it. Zones
that no longer exist are left out; objects no zone uses get `[]`. Stored
rules and routes are never changed. It reads every ruleset and every
route once and compiles each stored rule once (1000 legacy lists, 1000
legacy pools and 5000 zones with 20-rule rulesets and one route each:
about 0.2 s, against about 2.5 min for the first version). It is
idempotent (a second start writes nothing) and logs one INFO line per
object (component `control`): `list stored by an earlier version shared
with the zones whose rules reference it` (`list`, `name`, `zones`) or
`pool stored by an earlier version shared with the zones whose routes use
it` (`pool`, `name`, `zones`). Migrated objects get a new version and
`updated_at`, so an `ETag` fetched before the upgrade gets 412. A failure
stops the start: `control: share the lists and pools of an earlier
version with their zones: <err>`.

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

**Reload** (D32). Every `-admin-token-reload` (5s; 0: never) each file's
modification time and size are checked. A file is read again when they
changed or while it is failing; the token set is swapped atomically. Each
file is applied on its own, so one damaged file never holds back another
file's changes, revocations included:
- A file that reads and parses replaces its tokens; its removals take
  effect at that poll. A file that loads but holds no token while it had
  tokens in use logs WARN `admin token file holds no token: its tokens are
  revoked` (`file`, `revoked`).
- A deleted file revokes its tokens (WARN `admin token file is gone: its
  tokens are revoked`); at start a missing file is still an error.
- A file that cannot be read or parsed (a syntax error, a duplicate inside
  it, over 1 MiB, or not a regular file: a FIFO, device or directory is
  refused before it is opened, and, on unix, a file swapped for one
  between that check and the open is opened with `O_NONBLOCK` and refused
  by an `fstat` of the open file, so it never blocks the start or the
  poll) keeps exactly the tokens it had in use
  (fail static) and is read again at every poll. When it starts failing,
  or fails differently: ERROR `admin token file cannot be loaded: it
  keeps the tokens it had in use and is read again at every poll
  (admin_tokens_stale)` (`file`, `err`, never the content, `tokens_kept`),
  an audit `token_reload_failed` entry (`api: admin token file <path>:
  <err>`), and while it fails the status line `admin token file <path>
  cannot be loaded since <time>: <err>; <n> of its tokens stay in use
  until it loads (admin_tokens_stale)`. When it loads again: INFO `admin
  token file loads again (admin_tokens_stale cleared)` (`file`, `tokens`,
  `failed_for`).
- A reload that changes the set logs INFO `admin tokens reloaded`
  (`tokens`, `per_role`, `stale_files`, `refused`) with an audit
  `token_reload` entry, and, when no token is left, WARN `admin tokens
  reloaded: the token files hold no token in use; every API call with a
  token from them gets 401 until a file holds one (admin_tokens_empty)`.
  ERROR `admin token reload failed; the previous tokens stay in use` now
  appears only if a reload panics.
- Clashes. At a reload a token is refused (401) when another file holds
  its name or sha256, unless that token already held that name or sha256
  in the set in use: a token in use keeps working, a newcomer that clashes
  with it is refused, and when no token in use holds it every token of
  the clash is refused. A failing file, or one the limit holds back, still
  claims every name and sha256 it listed when it last loaded, so its
  damage never ends a clash. When the refused set changes: ERROR `admin
  tokens refused: another token file holds their name or sha256; they get
  401 until only one file does (admin_tokens_conflict)` (`refused`), an
  audit `token_reload_failed` entry, and status lines `admin token "<name>"
  of <file> is refused: its name|sha256 is also held by <file>
  (admin_tokens_conflict)` (at most 10, then `... and N more admin tokens
  refused (admin_tokens_conflict)`); when it clears, INFO `admin token
  conflict resolved: no token is refused (admin_tokens_conflict
  cleared)`. Nothing is ever granted on a name or sha256 two files claim.
- Limit. A reload that would take the files past 1000 tokens applies, for
  each file that loaded, only the tokens it had in use and still lists
  (its removals are revoked, its additions wait); that file is reported
  stale with `the admin token files would hold more than 1000 tokens: the
  tokens this file adds wait until the total allows them (those it
  removed are revoked)` and retried every poll.

The status lines are in `GET /config/status` `warnings`, readable by
global readers; they carry file paths and token names, never digests or
file content. The stale and conflict state is in memory only: a restart
while a file is broken fails (start has no tokens in use to keep).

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
  cause them, their strings have tight caps measured as written
  (JSON-encoded, without quotes, the `...(truncated)` marker included):
  principal 80 bytes, role 16, path 256 (the escaped path without its
  query), remote 64, request ID 32, node 80, reason 32; they carry no
  `counts`. The method of every entry is a standard one (`GET`, `HEAD`,
  `POST`, `PUT`, `PATCH`, `DELETE`, `CONNECT`, `OPTIONS`, `TRACE`) or
  `OTHER` (D33). A whole refusal line, newline included, stays within
  1 KiB for any request (the worst case, every field at its cap, measures
  883 bytes). At 10 a second that is at most about 8.8 KB/s: a 256 MiB
  file fills in about 8.4 hours of sustained refusals, and the fill after
  that refuses changes unless `.1` was archived (rotation, below). Before
  this revision the method was kept up to 2048 raw bytes and JSON escaping
  (`&` as `\u0026`) grew a line to about 14 KB, which filled a file in
  about half an hour.
- **Edges:** `enroll` (principal `join:<join token id>`, `node` the new
  node ID) and `rotate` (principal `node:<edge id>`). A failed audit write
  is logged; the edge is not refused.
- **Token reloads:** `token_reload` (tokens per role) and
  `token_reload_failed` (a file that cannot be loaded, or tokens refused
  for a clash).
- Every string of every entry is capped at 2048 bytes as written
  (JSON-encoded, the `...(truncated)` marker inside the bound; heavily
  escaped queries are cut earlier than raw bytes would be), cut at a rune
  boundary and made valid UTF-8 (a run of invalid bytes becomes `?`);
  lines read back are capped at 1 MiB. The canonical form is unchanged:
  `platform audit verify` accepts a log written before this revision and
  one that continues its chain.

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
GET|PUT|PATCH|DELETE /lists/{list_id}                           PUT [?dry_run=true]; PATCH {"zones":[...]}: sharing
POST                 /lists/{list_id}/items                     {"add":[...],"remove":[...]}
GET|PUT|DELETE       /zones/{zone_id}/access                    PUT creates (201) or replaces (200)
GET|POST             /zones/{zone_id}/service_tokens            POST -> {client_id, client_secret, service_token}
GET|DELETE           /zones/{zone_id}/service_tokens/{token_id}
POST                 /zones/{zone_id}/service_tokens/{token_id}/rotate   -> new client_secret
GET|POST             /tunnels                                   POST {name, description?, auth?} -> {tunnel_id, tunnel_secret?, tunnel}
GET|PATCH|DELETE     /tunnels/{tunnel_id}                       PATCH {"auth"}
POST                 /tunnels/{tunnel_id}/rotate_secret         {"grace"?} -> new tunnel_secret
POST                 /tunnels/{tunnel_id}/end_secret_grace
GET|POST             /tunnels/{tunnel_id}/keys                  POST {"public_key_pem"} -> {key, tunnel, warnings}
GET|DELETE           /tunnels/{tunnel_id}/keys/{key_id}         DELETE -> 204, or 200 {warnings}
POST                 /zones/{zone_id}/purge_cache               exactly one selector
GET                  /managed_rulesets                          managed WAF rules (IDs, paranoia, tags)
```

**Zone settings** (`PATCH /zones/{zone_id}/settings`; nested objects merge):

- `hsts` `{enabled (false), max_age (31536000), include_subdomains (false),
  preload (false)}` (§6c). `max_age` 0 to 63072000 seconds; `preload`
  needs `include_subdomains` and a `max_age` of at least 31536000;
  `enabled` is refused on `ssl_mode` off. An `hsts` object that is all
  zero normalises to the defaults, so "disabled with max_age 0" cannot be
  stored: a policy is withdrawn with `enabled` true and `max_age` 0.
  Warnings: `hsts_not_published` (`-zone-hsts=false`),
  `hsts_without_always_use_https`, `hsts_subdomains_not_https` (at most 5
  names, each with the reason: not proxied, delegated, no certificate, an
  expired one), `hsts_preload`, and on the PATCH that ends or narrows a
  published policy `hsts_withdrawn` (never with `-zone-hsts=false`).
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
(32 random bytes, base64url) is shown only on create, on `rotate_secret`
and by a `PATCH` that leaves auth `key`; only its SHA-256 is stored and
published, and no answer carries that. Public keys, modes, the grace and
the warnings are in §6k. Every change honours `If-Match` with the tunnel's
ETag, key changes included. Pool origins `tunnel:<id>` must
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
`GET /config/status` reports the error in `last_error`. It does not say when
a config is larger than an edge with trusted keys takes (256 MiB as sent,
§6j), which only a higher `MaxConfigBytes` allows.

**Secrets**: the platform secret (32 random bytes, a system item created on
first start) derives each zone's challenge key
(`base64(HMAC-SHA256(secret, "challenge|" + zone_id))`); it is never
returned or logged, and it is replaced by a rotation (§6l). Service token and tunnel secrets appear only in their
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
  `TestVocabulary` there compares every value that an edge interprets with
  `testdata/vocabulary.txt` (§4).
- **The config contract (§4):** `TestContract` in `internal/edgeconfig`
  compares every member of a config with `testdata/contract.txt` and fails
  for a new one without a decision and for any change of one that every
  edge of this version knows.
  `TestFrozenEncodings` reads configs that two earlier builds wrote, with
  their digests and signatures. `TestNewerConfigs` and the fuzz target
  `FuzzNewerConfig` add settings nobody knows to configs, under a correct
  digest and signature and under wrong ones. `testenv.LaterBuild` makes a
  control plane look like one of a later build to its edges:
  `TestConfigOfLaterBuild` in `internal/e2e` runs such configs on real
  edges, restarts them from their saved config, and gives a zone something
  the edges do not have.
- **Answers of a control URL (§6g, §6j):** `TestEncodingForm` pins the form
  of the encoding. The fuzz target `FuzzVerifyReceived` checks that whatever
  passes the check decodes to what was signed. `TestRefusedConfigMemory` and
  the tests next to it (`internal/edge/refused_config_test.go`) run an edge
  against a host that answers in place of its control plane: memory, pauses,
  reports, claims of other revisions. `internal/assemble/controlkex_limits_test.go`
  does so for response headers and HTTP/2 frames. Which refusals the control
  plane counts is in `internal/configsync/rejected_early_test.go` and
  `internal/control/rollout_early_refusal_test.go`.
- **Key exchange (§6i):** `testenv.Options.ControlTLS` serves the
  control plane over TLS with a dev-CA certificate for `localhost` (it
  needs `HTTPSync`), `ControlTLSConfig` adjusts its TLS config (for
  example `tlskex.Require`, or classical-only preferences), and
  `env.ControlKex()` / `env.EdgeKex(i)` return the monitors.
  `internal/e2e/pq_kex_test.go` checks the `visitor`, `origin`, `probe`,
  `tunnel`, `control_client`, `control_server` and `connector` paths end
  to end (`TestPQKex`: hybrid, plus a classical X25519-only origin; the
  `acme` path has unit tests only, in `tlskex` and `assemble`), a
  classical control plane (`TestPQKexClassicalControlLink`:
  `control_link_classical`, and with `require` `control_kex_refused` with
  the edge failing static) and `TestPQKexTunnelRequire`. Unit tests in
  `tlskex`, `edge`, `edge/tunnel` and `assemble` pin that server paths
  count completed handshakes only; `TestObservedTransport`,
  `TestKexOriginCompletedHandshakesOnly`,
  `TestProbeKexCompletedHandshakesOnly` and
  `TestKexClientCompletedHandshakesOnly` pin it for the client paths (a
  server with a trusted chain but another key records nothing), and
  `TestObservedTransportTLSProxy` the `https://` proxy cases. `internal/tlskex/godebug_test.go`
  measures the GODEBUG settings in subprocesses.
- **Analytics ingestion:** the e2e helper `flushAnalytics` fails a test
  when any of `gaps`, `missing_summaries`, `unplaced_gaps`,
  `hub_evicted`, `late`, `future`, `schema_rejected`, `malformed`,
  `oversize`, `edges_overflow` or `panics` is not 0, so an analytics
  assertion failure names where the data went. Tests that stop edges
  gracefully stay at 0: their final reports are delivered, and stopped
  edges still count as live for the live window.
- **ACME against a real CA:** `internal/e2e/acme_pebble_test.go` runs the
  control plane, edges and Pebble together (§6d). It needs a Pebble binary
  in `PLATFORM_PEBBLE` and is skipped otherwise. The same holds for the
  account key rollover (`TestACMEPebbleAccountKeyRollover`, and the CA's
  view of both keys in `internal/certs`).
- **Skewed edge clocks:** `TestAnalyticsSkewedEdgeWholeClock` runs edges
  whose whole clock is off, send times included, against a real control
  plane.
- **Credentials and rotations (§6k, §6l):** `internal/e2e` migrates a
  tunnel from its secret to keys under traffic (`TestTunnelKeyMigration`),
  rotates its secret with a grace (`TestTunnelSecretGrace`), and runs a
  platform secret rotation with short timers, a fall-back included
  (`TestFeatureSecretRotation`, `TestFeatureSecretRotationFallBack`).
  `TestWireCarriesNoReusableCredential` relays a key hello and opens
  nothing with it.
- **Older edges:** unit tests check that the extension lines leave the
  digest that an 80e418e edge computes unchanged: tunnel entries through a
  frozen copy of its `Tunnel` struct (`TestTunnelEntriesSurviveOldEdges`),
  challenge keys against configs and digests that build wrote
  (`TestChallengeAcceptFrozenFixture`, `internal/edgeconfig/testdata`).
  The build itself was run by hand, not in CI: it accepts both and rejects
  the HSTS field, as §6c says. These tests are about edges that refuse a
  setting they do not know, which edges of this version no longer do (§4).
- **Incident replays:** `internal/replay` (`make replay`) replays the fault
  classes behind past large-scale outages against an in-process fleet with
  real listeners, the real long-poll sync, API and rollout gates: a panic
  in a rare path (R1, R1b), a generated artifact that grows or doubles (R2,
  R2b, R2c), mass deletes (R3a-c), unparseable and expiring data (R4,
  R4b), a topology feed that withdraws capacity (R5), loss of the control
  plane (R6), a reconnect herd (R7), signing key rotations (R8a, R8b),
  adding a signature algorithm, trusted before it is required (R8c, and
  R8d with ML-DSA-65), a fleet of two versions that gets settings only the
  newer one knows (R8e), and a CPU-explosive rule (R9). Each scenario
  passes only if the protection held.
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
| Encoded config | 512 MiB; published at most 256 MiB (`-max-config-bytes`) |
| Answer to a config poll, edge with trusted keys (§6j) | 256 MiB as sent; head 4 KiB; signatures 8 and 1 MiB; form as in §4 |
| Pause after a refused config, one cut short, or one the edge has (§6g) | up to 1s, doubling to at most 30s (at least a tenth of it); starts again only after a config that the edge takes for loading |
| Control link (edge, §6g) | 64 KiB of response headers, HTTP/2 frames of 16 KiB, quoted texts 512 bytes, error texts 2 KiB; the request after a new feed at least 1s after the one before it |
| Response headers of an origin (§6c) | 128 KiB; behind a tunnel 1 MiB; 512 bytes of the error in the log |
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
| Tunnel pre-auth (edge) | 1,024 connections in their TLS handshake or hello (then fair eviction by IPv4 address or IPv6 /48), 4 per IPv4 address or IPv6 /64, 16 per IPv6 /48; 5s for the TLS handshake and hello; about 570 KiB per connection worst case, a stalled 256 KiB handshake message (about 570 MiB at 1,024) |
| Connection refusals | `edge_conn_refused_total` at most 16 series; `edge_http2_errors_total` at most 41; the refusal log names each client at most once a minute, 16 clients a minute |
| DNS rate limiting (edge, §6b) | 20 UDP responses a second per client prefix (/24, /56) and class, 200 per prefix in all (rate at most 10,000); slip 2; 65,536 buckets; at most 1,000 exempt prefixes (the DNS server itself takes 1,024) |
| DNS UDP in flight (edge) | 4,096 queries |
| DNS cookies | 8 bytes (client cookie only) or 16 to 40 bytes; valid up to 1h old (and up to 5m in the future); refreshed after 30 min; secret rotated hourly |
| Admin token files | 1 MiB per file, 1,000 tokens in all, 100 zones per token, names of 1-64 characters, legacy tokens at most 4,096 bytes (a warning under 32); checked every 5s (a failing file re-read every poll); at most 10 refused-token status lines |
| Audit log | 256 MiB per file (at least 1 MiB), then `.1`; about 2 x that on disk; refusals recorded at 10 a second, burst 20; entry strings 2,048 bytes as written; refusal lines at most 1 KiB (883 bytes measured worst case); lines read back 1 MiB |
| Pool origin CA | 1 to 20 certificates, 64 KiB |
| List and pool sharing | at most 100 zone IDs per list or pool (else `["*"]`), zone IDs at most 64 characters; an in-use refusal names at most 10 zones |
| DNS steering (edge) | at most 50% of a family withheld; at least 2 answers; at most 8 addresses per answer; feed stale after 5m |
| Rollout guard | shrink > 20% (sections or artifacts of 10+ items); grow ≥ 2x (sections ≥ 1 MiB; artifacts ≥ 50 rows or 64 KiB); change budget over 1h |
| Rollout stages | normal: canary, 10%, 50%, 100%, 2m bakes after the first three stages; emergency: the same with 30s bakes; challenge: canary then 100%, no bakes |
| Rollout gate | 5xx delta 0.02 over the control group, from 200 requests per group; apply timeout 2m |
| Node tokens | 720h lifetime, rotation at half-life, previous token valid up to 24h after a rotation |
| ACME issuance | 16 in flight, 30 min each, retries from 1m to 24h; 64 challenges per batch |
| ACME account key rollover (§6d) | 2 minutes per request, plus up to 2 more to check with the CA after an unknown answer; a pending key checked with the CA every minute and given up at the earliest 5 minutes after the attempt; pending file at most 64 KiB |
| HSTS (§6c) | `max_age` 0 to 63,072,000 s (default 31,536,000; preload needs at least that); warnings name 5 subdomains |
| Settings an edge does not know (§4) | 32 paths kept per config, a name in a path cut at 64 bytes; 8 entries of 256 bytes in `ignored_settings` and in `unmet_requirements` of a report; 32 entries in `ignored_settings` and in `dropped_settings` of `check-config` |
| Config status lines about edges (§7) | 20 `edge_refuses_config` lines, then a count; 5 edges named in the others; 300 bytes of an edge's own text |
| Reading a config at the edge (measured for decoding alone: time, and growth of the process at the peak) | 50 MB: 1.0 to 1.2 s and 380 to 410 MB; with settings the edge does not know 1.8 to 2.1 s and 460 MB, and about 50 MB (the size of the config) more for as long as it runs. 5 MB: about 0.1 s and 40 MB; with settings it does not know 0.2 s and 40 to 44 MB |
| Tunnel authentication (§6k) | 8 keys per tunnel, PEM at most 8 KiB, extension body 64 KiB; hello 4 KiB (v1) or 8 KiB (v2); secret grace 0s or 1s to 168h (default 24h), one at a time, accepted 1 minute longer by the edge's clock; `Status.tunnel_auth` 128 KiB |
| Platform secret rotation (§6l) | checked every 5s, and on edge reports (at most every 250ms) while the old key waits to retire; settle hold 90s; retire grace 37m; stalled after 1h; 5 edges named in a message; 8 earlier configs remembered per edge |
| Crypto report (§6m) | format 1; computed per request; exit 1 with a `bad` item |
| Edge summaries queued at the Hub | 4 per edge besides the newest, 32 MiB in all; none without a reader |
| Analytics window | 60m (at most 3h), collected every 5s (at most 15s); 2 boots kept per edge, and the boots of at most 10,000 forgotten edges; a first sight above `seq` 1 judged within 45s; boot IDs clipped to 64 bytes; edge send times more than 24h from arrival ignored; placement moved to the control plane's clock when an edge is more than 1s off |
| Edge stop | a report in flight 2s more, the drain 10s, the final report 3s (retried from 50ms to 500ms): about 15.5s at worst |
| Telemetry interval rotation (edge) | waits at most 250ms for observations in progress, then marks the summary truncated |
| Key exchange (§6i) | `edge_tls_handshakes_total` 8 paths × 11 groups (88 series); 8 subscribers per monitor; 16 tunnels tracked for `tunnel_kex_classical`; self-test at most 5s (P-256: 3.2-3.4 ms first, 1.15-1.24 ms later; ML-DSA-65: 5.4-11.4 ms first, 1.8-2.0 ms later), 1 MiB in-memory pipe, its error kept up to 512 bytes; alarm IDs 128 bytes; at most 16 `https://` proxies per `RequireTransport` |
| Enrollment (edge, §6h) | attempts every 1s to 30s (backoff), 30s each; one WARN line per failure class every 30s; `last_error` 512 bytes; status server drained for 1s at hand-over; 64 KiB of headers, 10s to read them |
| Tunnel HTTP/2 (§6h) | connector: 250 concurrent streams per connection (more queue at the edge), PING after 45s silent, answered within 15s, 30s write-byte timeout, 10s for the client preface; edge: PING every 15s answered within 15s, 1 MiB response header list, 30s write-byte timeout, 5s drain, 100s response-header timeout |
| Taking a config at an edge with trusted keys, decoding included (measured: time from the answer to `config applied` and peak memory of the process, first config / next revision, median of 5; the peaks were the same before D61) | 5 MB: 361 / 321 ms, 80 / 164 MiB; 5 MB with certificates: 213 / 231 ms, 62 / 85 MiB; 50 MB: 3.4 / 3.5 s, 616 / 1,378 MiB; 50 MB with certificates: 2.2 / 2.0 s, 443 / 663 MiB |
| Config signatures (§6j) | 8 signatures per config and 8 signing keys; reported strings 64 bytes; 8 config verdicts kept per edge for the `sig_alg_*` alarms; an ML-DSA-65 signature 3309 bytes (4412 base64 characters), public key 1952 bytes, +4467 bytes per dual-signed config |

---

## 11. Roadmap and extension points

The full capability analysis and the evidence behind it are in
`docs/research/` (`capability-map.md` for what is built against each
contract). Status at this revision:

| Capability | Status |
|---|---|
| Authoritative DNS, proxied names, steering | Built (§6b). No anycast: the platform hands out edge addresses by DNS; the operator provides the edges' networking |
| HTTP(S) proxy, routing, load balancing, health | Built (§6c) |
| Certificates | Dev CA built. ACME built and run end to end against Pebble (§6d), not yet against Let's Encrypt itself. The ACME account key can be replaced in place (§6d, D52); the dev CA cannot |
| Caching / CDN | Built: a `cache` stage between the router and the forwarder; purges travel in the snapshot as data (rollout latency; a fast purge channel is future work) |
| WAF, rate limiting, bot, access | Built: a small, typed, cost-bounded policy language (`internal/policy`) shared by the CP (validation, cost) and the edge (evaluation, budgets). Modules contribute **signals** (bot score, identity) and **actions**; rules make the **decisions**. The managed WAF is small (51 rules) |
| Secure tunnels | Built: outbound-only connectors (`platform connector`); `tunnel:<id>` origins dispatched over multiplexed HTTP/2, net/http's own on both sides (§6h, D43). Connectors authenticate with the tunnel's secret, which rotates with a grace, or with registered keys (Ed25519 or ML-DSA-65) bound to the TLS connection (§6k, D53-D55) |
| HSTS | Built: per-zone policy, off by default for a zone; sent to the edges unless the operator sets `-zone-hsts=false` (§6c, D50) |
| Mixed versions of control plane and edges | Built: an edge ignores a setting it does not know and reports it, or answers 503 for the zones that need it; every new setting has a recorded decision which (§4, D60). Edges older than this version refuse the whole config |
| Key rotation and inventory | Built: the platform secret behind the zones' challenge keys rotates in phases (§6l, D51), and a report lists the keys and algorithms the control plane knows of, with their expiry; of the edges it shows only what their alarms say, not their own listener certificates or toolchains (§6m, D58) |
| Traffic analytics | Built: mergeable per-edge summaries in `Status`, numbered per edge boot, folded into a rolling window on the CP; losses are prevented where possible and counted otherwise, also an edge's first summaries and a boot that stops without its final summary (§6g, §7). Edges stamp their send time, so a skewed edge clock is corrected (D47). Older edges are judged by time only. A disabled collector answers 404 `not_configured` (D48) |
| Post-quantum key exchange | Built: hybrid ML-KEM offered first on every TLS link (Go's defaults), measured per path; `require` per platform-owned link, the control-plane hop only through an `https://` proxy (§6i, D46); the self-test works under every GODEBUG `tlsauth` setting (D44); an enrolling edge shows on its admin address why it cannot enroll (D45). TLS authentication stays classical |
| Config signatures | Built: Ed25519 and, optionally next to it, post-quantum ML-DSA-65 (D42); trusting a key is separate from requiring its algorithm (AND across required algorithms, `-require-sig-alg`), with alarms that say when an algorithm can be required, and a `check-config` preflight (§6j). An edge checks what its control URL answers before it decodes it (D61). Config authenticity is post-quantum only on edges that require `mldsa65`; unsigned configs are still accepted with `unsigned_config` |
| Distributed fleet | Built: node registry, enrollment and identity with safe rotation, staged config rollout with guard and change budget, health feed with steering floors, drain (§6e, §6f). Scaling plans are a dry run only |
| Control plane | One process with a JSON file store. No high availability yet: a store lease and a database backend (`store.Store`) are the extension points |
| DDoS absorption | Not built beyond per-rule rate limiting, per-zone CPU shares, per-client connection caps (§6h) and DNS response rate limiting (§6b). These bound what one client or prefix holds or reflects; nothing absorbs a flood that fills the link |
| Edge compute, storage, queues | Research only (see the research notes); nothing in the edge runs tenant code |
| Security review | Not audited by a third party |

### Known limitations

The connection, DNS, admin and origin defenses (§6b, §6c, §6h, §7) leave
these gaps open. Each is a design decision still to make, not an
oversight.

- **Tunnel pre-auth exhaustion is mitigated, not closed (D37).** Fair
  eviction (§6h) ended the case where 64 IPv4 addresses or 16 IPv6 /48s
  held every slot. What is left: `TunnelPreAuthMax` (1024) distinct
  groups (IPv4 addresses or IPv6 /48s), each holding one idle connection
  redialled within the 5s pre-auth timeout (about 205 connections a
  second), still keep new connectors out, because a group holding one
  slot is never evicted (by design, so reconnect storms complete).
  Raising `TunnelPreAuthMax` raises that number at up to about 570 KiB a
  slot (§6h, Memory). There are no reserved slots for connectors that
  authenticated recently. A connector in its handshake whose group,
  exempt or not, holds the most slots (2 more than the newcomer's) can be
  evicted; it is reset and retries. An eviction is logged with the
  per-client refusal wording (`client over its connection cap`), kept
  for log parsers. No replay scenario covers the flood; unit and
  integration tests in `internal/edge/tunnel` and `internal/edge` do.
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
- **List and pool sharing (§7, D40).** A zone token can no longer
  probe or pin a list or pool that is not shared with its zone: the rule
  test, rule writes and route writes answer as for a missing object, and
  a refused reference pins nothing. What is left:
  - That both answers take the same time rests on the code doing the
    same store lookups; there is no timing test.
  - A rule the write keeps unchanged (an operator's, typically) keeps its
    lists, and an editor may change its action (log to block, for
    example), so the edge acts on list membership for that rule's
    operator-written expression.
  - An unlimited token (operator or admin) can still write a rule or
    route in a zone that names an object not shared with it; the zone's
    tokens can then keep using it there, and such a reference does not
    block unsharing (the zone's rule test still treats the list as
    unknown).
  - Deleting a zone leaves its ID in the sharing of lists and pools
    until the sharing is changed.
- **Configs and edges of different versions (§4, D60).**
  - An edge older than this version refuses every config that holds a
    setting it does not know (`edgeconfig: digest mismatch`), keeps its
    last good config for all zones and halts the rollout. So far such
    settings are `origin_ca_pem` and `ZoneSettings.HSTS`. `earlier_edges`
    names these edges, but nothing stops an operator from upgrading the
    control plane before them.
  - A downgraded edge has nothing to serve if it cannot read its saved
    config: always so for a build older than this version when the file
    holds a setting that build does not know. Only a check beforehand
    helps (README, "Downgrading an edge").
  - An upgraded edge uses settings that its saved config already holds as
    soon as it starts: without a revision, a rollout stage or the
    watchdog.
  - Edges report what they leave out, not what they support. The control
    plane cannot say before a write which edges will lack something; the
    line appears once an edge runs the config.
  - DNS goes on sending visitors of a zone to an edge that answers them 503
    `edge_too_old`.
  - REFUSED answers for a zone share the DNS rate limit's error budget per
    client prefix, so a large resolver network can lose queries for it at
    that edge (§6b).
  - The tests cannot see whether a decision is carried out in the compiler,
    and a new string member with fixed values has to be added to the test
    by hand.
  - Reading a config takes more memory than its size suggests (§10): about
    8 times the size at the peak, 9 with settings the edge does not know.
  - An edge of an earlier build decodes an answer before it checks the
    signatures: 12 KB that nobody signed can cost it 3 GB or more. Later ones
    check first, if they have trusted keys (§6j).
  - A config file written by hand without a digest: an edge drops the
    settings it does not know and saves its copy without them. After an
    upgrade it runs that copy until the file has a higher `rev`, also for a
    zone that needs those settings.
- **Changed platform parameters wait for a write (§2).** After a restart
  with another `-edge-addr`, `-nameserver` or other platform parameter, the
  edges keep the old value until the next write, unless the latest revision
  was not stable yet. `GET /config/status` and a
  WARN at start say so, but not which parameter it is.
- **Tunnel authentication (§6k).**
  - Keys protect the credential, not the traffic: the edge ends the
    tunnel, so whoever controls an edge sees and can change what passes
    through it. A copied private key file attaches a connector until the
    key is deleted.
  - A revocation (a deleted key, a rotation with `0s`,
    `end_secret_grace`) has no fast lane: it reaches the last edges with
    the ordinary rollout, about 6 minutes in the default lane.
  - An edge with a slow clock accepts the previous secret that much
    longer, until the next publish, which leaves the expired secret out.
    No alarm shows an edge's clock skew.
  - Connections of a revoked credential are detached without a GOAWAY to
    the connector first; it sees the connection close and dials again.
  - Edges report connections by credential class, not by key: deleting
    one of several keys cannot say how many connections used that one.
    The counts are up to 15s old, or up to 90s for an edge that has fallen
    silent, and only on a tunnel's own GET, not in the list.
    `key_not_published` names a tunnel, not the key.
  - An ML-DSA-65 key makes the connector's identity post-quantum, not the
    edge's: the tunnel listener's certificate is still classical (§6i).
  - A connector given both a key and the secret, for a mixed fleet, sends
    the secret to any holder of an edge certificate that answers like an
    older edge.
- **Platform secret rotation (§6l).**
  - No emergency variant: an attacker who has the old secret can forge
    clearances until every edge runs the retirement, about 57 minutes in
    the default lane. Phase `sign` cannot be aborted.
  - Edges built before this rotation know one key: during a rotation they
    challenge again visitors whose clearance was signed with the other key.
  - An edge that is cut off past the retirement goes on issuing
    clearances with the old key, which the others refuse.
  - The settle hold is 90s whatever watchdog window an edge runs with; a
    fall back in a longer one is still noticed in phase `sign` (it
    restarts the grace), but not one shorter than about 250ms under
    constant writes.
  - No metric, on the control plane or the edges; nothing shows how many
    clearances still use the accepted key.
- **HSTS (§6c).** It does not protect a visitor's first visit, or a visit
  after `max_age` has passed: the browser learns the policy from an HTTPS
  response. Only the browsers' preload list covers that; `preload` sets
  the directive, and submitting the name is up to the operator. A policy
  that reached a browser can be withdrawn only when that browser visits
  again over HTTPS and gets `max_age` 0. The warnings judge the names the
  platform knows (records, routes, certificates); hosts elsewhere under
  the zone are the operator's to check. Turning a zone that has just
  disabled HSTS to `ssl_mode` off in a later request warns about nothing.
  Stored settings that were not sent so far go out together, with the first
  write after a start without `-zone-hsts=false`; the control plane warns
  at that start, which can be seconds before. A zone owner who disables HSTS
  while the control plane runs with `-zone-hsts=false` gets no warning that
  browsers keep a policy that was sent before.
- **ACME account key (§6d).** Rollover is an API call only: no schedule,
  no command. The operator has to copy the new key file to wherever the
  old one is kept.
- **The dev CA has no rotation without a break.** Edges, and clients that
  trust `devca.pem`, know one CA. The crypto report and a WARN at start
  announce its end a year ahead; `GET /config/status` does not.
- **Crypto report (§6m).** Edges report neither their build nor which
  signature algorithms they require, so the report cannot tell that an
  algorithm is required everywhere. Of the edges it knows only what their
  alarms say: it lists neither their own listener certificates and keys
  nor their toolchains, nor private origin CAs (`origin_ca_pem`). For 90s
  after a control-plane start it can show no edges and no edge alarms with
  status `ok`; only a note and that item's reason say why.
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
    limit on changes and no metric or alarm for `audit_unavailable` or
    rotation (logs and audit entries only). Token files that fail or clash
    show in `GET /config/status` `warnings` (`admin_tokens_stale`,
    `admin_tokens_conflict`); with zero tokens that status needs a token,
    so the WARN log line is the signal.
  - Refusals can still fill the log, now slowly: at the worst case (883
    bytes a line) about 8.4 h per 256 MiB.
  - The API's `http request` access log and its error logs write the
    client's method and path raw and without a rate limit (bounded only by
    the HTTP header limit); a 405 body echoes the method. Only the audit
    log is bounded.
  - A token file replaced by a FIFO between a poll's `stat` and `open`
    no longer blocks the poll on unix (it is opened with `O_NONBLOCK` and
    refused as `not a regular file`). On other systems the open does not
    use `O_NONBLOCK` (there are no FIFOs there); the check of the open
    file still refuses anything that is not a regular file.
  - An editor that rewrites a token file in place can expose a momentarily
    empty file to a poll: its tokens get 401 until the next poll.
  - The stale and conflict state is in memory: a restart while a file is
    broken fails.
  - Failed authentications are recorded through one global bucket (10 a
    second, burst 20), not one per source; under a flood most are only
    counted in the next entry's `dropped`.
  - A token file edit that keeps both modification time and size is
    missed until the next change. With `-admin-token-reload 0` an unused
    token never warns about its expiry after start.
  - Unknown `/api` paths (404) and wrong methods (405) are answered to any
    valid token: they show that a route exists, never an object.
  - `platform dev` runs without token files or an audit log.
- **Post-quantum key exchange (§6i).**
  - TLS authentication stays classical (ECDSA P-256 certificates from the
    dev CA and ACME, operator certificates of whatever type their files
    hold; ML-DSA certificates are untested apart from the self-test's
    own); `require` protects session-key confidentiality only. Config
    signatures can be post-quantum (ML-DSA-65, §6j), but they protect
    configs, not links.
  - Visitors, origins, health probes and ACME are measured, never
    enforced. The edge admin listener, DNS and the connector's link to its
    local origin are not measured; the connector logs its tunnel key
    exchange but exposes no counter.
  - `control_kex_refused` reflects the most recent of concurrent requests.
  - Through an `https://` proxy, `-control-kex require` applies to the
    control-plane handshake inside CONNECT only (D46); the proxy hop
    keeps Go's defaults and is verified against the control client's
    roots (the `-control-ca-file` pool when set). The proxy hop's
    handshake is recorded on no path (it was not counted before either),
    so a classical proxy hop is invisible in the metrics. Under
    `require`, a `Proxy`, `GetProxyConnectHeader` or
    `OnProxyConnectResponse` set on the transport after `NewEdge` is not
    wrapped, an HTTP/2 configuration that dials outside the transport's
    `DialContext` is not covered, and more than 16 distinct `https://`
    proxies per transport fail. A caller-supplied edge `*http.Transport`
    is always modified in place (its limits, §6g), so it must not be shared
    between edges.
  - The self-test checks local crypto only, not the peer. A failure on
    its certificate (`ErrSelfTestCertificate`, not reachable with real
    GODEBUG values on Go 1.27.5) raises `pq_unavailable` like any other
    self-test failure; there is no distinct alarm. A standalone ML-KEM
    group (`MLKEM1024`, not enabled by Go's defaults) counts as `other`:
    not hybrid, and classical for the alarms.
  - The enrollment metrics (`edge_enrolling`, `edge_enrollment_*`) exist
    only until the hand-over (§6h); the edge's own `/metrics` does not
    keep them. No `cmd/platform` test covers the admin address during
    enrollment (the `assemble` and e2e tests do).
- **A host that answers in place of the control plane (§6g, §6j, D61).**
  To an edge with trusted keys it can still do this:
  - Keep new configs from the edge, or hand it an older one that the control
    plane signed: edges take an older revision, because an aborted rollout
    needs that. Empty answers count as contact, so with them the alarm
    `stale` is not raised. Two genuine revisions in turn keep the edge
    loading.
  - Halt a rollout that has reached the edge. If the host keeps the candidate
    from the edge, the apply timeout halts it. Two kinds of answers halt it
    at once, because nothing tells them from a genuine refusal (§6e, step 6):
    an unsigned one that claims to be the candidate, once the Hub has served
    the edge the candidate (also if that answer did not arrive), and one that
    names no revision (11 bytes are enough, `{"hello":1}`). The next revision
    then waits for an approval.
  - Make the store skip numbers with a claim beyond the latest revision, once
    for each edge and process. The approval of a revision that is held at
    that moment then gets 409, and a later one follows (§6e, "A store
    restored from a backup").
  - Use CPU time. Checking one answer can keep a CPU busy until the poll's
    deadline (45s): 16 MiB of empty dynamic deflate blocks cost 12.4s. The
    size of an answer says little about it, so only the pause bounds it: about
    90 % of one CPU in the first two minutes and about 70 % over time
    (estimate). With one CPU for the whole edge the median DNS answer went
    from 0.3 to 20 ms, as on earlier builds, with 4 CPUs it stayed at 0.2 to
    0.3 ms; no query failed. A flood of HTTP/2 frames costs about one CPU as
    well.
  - Use about 650 MiB of memory for a moment, with an answer of 256 MiB.
  - Send any health feed. Feeds are not signed; the floors of §6b bound what
    a wrong one withholds.

  An edge of an earlier build can also miss a revision for good, if it was
  sent a false claim of exactly that number and the Hub has no config to
  serve it in between (§6e, step 7): the edge runs none, or one that the Hub
  no longer holds. A rollout of that revision halts by the apply timeout. The
  edge takes the next revision.
- **A config that is cut on its way (§6g)** is a refusal if HTTP does not
  show the cut, and halts the rollout (`rejected by E: configsync: poll:
  edgeconfig: decode: unexpected EOF`).
- **What is decoded unchecked (§6j).** An edge without trusted keys decodes
  whatever its control URL answers. `-config-file` and `check-config` decode
  a file before they check it, so a small file from an untrusted place can
  take gigabytes.
- **Config signatures (§6j).**
  - Unsigned configs are still accepted by default; `unsigned_config` only
    warns (on the control plane whenever it has no signing keys).
  - Until an algorithm is required its signature protects nothing: a
    config without it, or with an invalid one, is accepted (counted and
    alarmed only).
  - Trust files and `-require-sig-alg` are read only at start; requiring
    an algorithm before the control plane signs with it takes every
    restarted edge offline (preflight with `check-config`, §6j), and an
    edge restarted that way while a candidate rolls halts the rollout.
  - ML-DSA-65 protects config authenticity only on edges that require
    `mldsa65`, and only from then on (§6j): not the TLS links, not the
    secrets inside a config, not a stolen key.
  - The restart that adds an ML-DSA-65 signing key cannot use the
    Ed25519-only rollout state file: the stable revision is relearned
    from the edges (`restored` `edges`), so add the key while the
    rollout is complete.
  - ML-DSA keys come only from PKCS#8 files in the seed-only form; there
    is no KMS or HSM signer, and the expanded-only form cannot be
    converted (a new key and new trust files are needed). Edges built
    before ML-DSA-65 cannot trust an ML-DSA key (they refuse the trust file
    at start); they ignore its signature and keep working on Ed25519.
    That compatibility was checked once with real binaries of two
    earlier builds (a manual script, not CI); CI covers it with frozen
    verifier copies and a dual-signed fixture.
  - ML-DSA signing is hedged: a revision re-signed after a restart
    carries different ML-DSA signature bytes (same digest and verdicts).
    An ML-DSA-65 private key holds about 96 KiB of heap; signing takes
    about 0.57 ms per publish, verifying both algorithms about 0.2 ms per
    config on an edge.
  - No test rehearses
    retiring `ed25519`, and an edge under `GOFIPS140=v1.0.0` with an
    ML-DSA key is untested (§6j).
  - The per-algorithm state is in alarms, metrics and log lines only;
    `GET /config/status` has no per-algorithm field beyond each edge's
    `alarms`.
- **Analytics losses (§6g, D39).** Numbered summaries count the two
  losses that used to be silent (a first summary lost after a
  control-plane start, a final report not delivered at a stop). What is
  still silent or inexact:
  - Edges of older builds (no `boot`, `seq`): both losses stay silent;
    a final report not delivered shows only in the edge's log (`final
    status report not delivered`). In this build too,
    `edge_report_errors_total` is incremented for it only after the
    admin listener stopped, so it cannot be scraped from a stopping edge.
  - A boot's lost last interval (lost final report or crash) is counted
    in `gaps`, not in `missing_summaries` (its number is never seen);
    without a restart, only once the edge is no longer live (about
    `LiveWindow`, 90s by default, after its last contact; §6g).
  - Summaries that ended before the control plane started are neither
    counted nor marked partial; minutes before the start are never
    partial.
  - For an edge first seen with `seq` above 1, the count is an estimate
    from the revealing summary's interval and the edge's clock offset
    (D47). An edge of an older build sends no send time, so when the only
    status received waited for a poll and the edge then sends nothing for
    45s, the offset is underestimated by that wait: summaries that ended
    up to that wait before the control-plane start can be counted missing
    and a minute before it marked partial (W7's
    PD-analytics-carrier-send-time, now only for older edges). A stamped
    edge judged on a single carrier still underestimates by that
    request's transit, seconds at worst; and a clock that steps back
    between building a status and sending it, on the first carrier after
    a control-plane start, still counts summaries that ended up to the
    status's wait before the start.
  - Placement (§6g): a synced edge whose request took more than 1s (a
    TLS reconnect herd) has that summary placed up to that transit later
    than it ended, never after it arrived; older edges and send times
    more than 24h off are still placed on the edge's own clock. An edge
    can lie through `sent` (within 24h), `reported`, End or `seq`: that
    moves only its own placement and first-sight judgement (and so the
    global `gaps`, `missing_summaries` and partial markers; a send time
    24h behind gives 1 missing summary in the test), never another
    edge's figures or the traffic totals.
  - A late or reordered summary that fills a counted gap does not
    un-count it. An edge that delivers nothing for longer than the live
    window and then continues the same boot (a suspended host) is
    counted once as a gap.
  - Interleaved boots of one edge combined with Hub evictions can
    overcount, and a third concurrent boot pushes out the oldest boot's
    chain. A numbered summary arriving first after an undecodable or
    duplicate carrier with the Hub's `Dropped` set could count one loss
    twice.
  - Past 10000 forgotten edges (`configsync.MaxEdges`) an arbitrary
    one's boots are dropped, and that edge is judged as a first sight
    when it returns.
  - The counters are on `GET /analytics` only; there is no metric.
- **Rollout stage membership after a restart (§6e, D41).** An edge,
  the canary included, that reconnects after `RolloutSeedWait` counts
  only from its first report. A canary stage that starts before a
  canary-cohort edge is back goes to the first live edge by rollout
  order; when the canary-cohort edge reports, the stage moves to it and
  the stand-in is sent back to the stable revision, which it may already
  have left (defect rollout-membership-recompute; the exposure is
  bounded by `RolloutSeedWait`). The immediate lane skips the seed
  round: a canary stage given to it (not in the default plan) can start
  right after a restart from the edges reported so far. Stages started
  while a candidate rolls (a revert, a new epoch) use a view up to one
  tick old. Each unheld proposal and each approval reads the Hub's edges
  under the rollout lock, O(edges); not benchmarked at 10000 edges.
- **Origins.** A pool's bundle is not checked for expiry or CA flags at
  save: such a bundle fails at handshake as `origin_tls_invalid`. The
  `origin_unverified` zone warning appears on GET and PATCH settings, not
  on zone create or list.
- **Tunnel HTTP/2 (§6h, D43).** An edge tunnel connection that received
  GOAWAY with streams still in flight is not known to be unusable until
  a request is refused on it (net/http shows no GOAWAY state, and a full
  and a GOAWAY'd connection both have no free slot): it is picked only as
  a last resort, a bodyless request refused there is retried elsewhere,
  and one with a body fails with 502 (as before, when full connections
  were unusable). Tests pin net/http's HTTP/2 SETTINGS, its refusal
  error texts and the `":ping"` request, so a Go upgrade that changes
  them fails on purpose. The connector package's goroutine-leak check
  does not look for net/http's HTTP/2 goroutines (the tunnel package's
  does).
- **Answers before the end of an upload (§6c).** Over HTTP/1, the answer of
  an origin that does not wait for the whole request body can reach the
  visitor late and incomplete (measured: 25 of 64 KB, when the origin
  answered during an upload of 100 KB). net/http closes the request body once
  the answer starts, so the upload to the origin fails, and with it the
  connection that the answer comes from.
- **HTTP/2 write-idle residue.** For about 4% of small HTTP/2 responses
  without Content-Length that the handler never flushed, the stream's
  write timer fires after the stream closed and sends one redundant
  RST_STREAM(INTERNAL_ERROR) one write-idle timeout later, which clients
  ignore.
