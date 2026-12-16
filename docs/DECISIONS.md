# Decision log

Every significant technical decision is recorded here with the alternatives
considered, the trade-off accepted, and what would make us revisit it.
Evidence lives in `docs/research/`: the assessment, the opportunity analysis
(O0–O17), and the capability map with contracts C1–C12.

**Status values**
- **adopted**: built, or being built now.
- **experiment**: build a prototype and measure it against the kill criteria
  in `opportunities.md`.
- **research**: no commitment yet.
- **rejected**: not pursued, with the reason recorded.

---

## D1. Go, standard library first

**Status:** adopted

**Decision.** Write the platform in Go: `go.mod` requires go 1.27.5 (the
platform started on Go 1.24 and moved on 2026-12-14, when 1.24 was out of
support). Allow three dependencies:

- `miekg/dns` for the DNS wire format;
- `x/crypto/acme` for ACME;
- `x/net` for HTTP/2 framing in tunnels.

**GODEBUG defaults.** The `go 1.27.5` line takes every default Go 1.25-1.27
changed; no `//go:debug` or `godebug` line keeps an old one:

| Setting (Go) | What changed | Where it touches the platform |
|---|---|---|
| `containermaxprocs` (1.25) | GOMAXPROCS is the container's CPU limit, rounded up, at least 2, if below the CPU count | the per-zone policy CPU share (a quarter of GOMAXPROCS) |
| `updatemaxprocs` (1.25) | the runtime changes GOMAXPROCS while running | the share and slots are recomputed at every Build and once a second |
| `decoratemappings` (1.25) | anonymous mappings named in /proc/self/maps | none |
| `tlssha1` (1.25) | no SHA-1 handshake signatures in TLS 1.2 | a SHA-1-only TLS 1.2 origin gets 502 `origin_tls_invalid` (README upgrade notes) |
| `x509sha256skid` (1.25) | generated subject key IDs use SHA-256 | the dev CA and test CAs |
| `cryptocustomrand` (1.26) | crypto key generation ignores a caller's rand reader | none: the product passes `crypto/rand` |
| `httpservecontentmaxranges` (1.26) | `http.ServeContent` range limit | none: no `ServeContent` |
| `tlssecpmlkem` (1.26) | SecP256r1MLKEM768 and SecP384r1MLKEM1024 on by default | every TLS endpoint |
| `urlstrictcolons` (1.26) | `url.Parse` refuses an IPv6 host without brackets | `-control`, `-service`, `-acme-directory` fail at start; a misread HTTP(S)_PROXY is refused at start |
| `tracebacklabels` (1.27) | pprof labels in tracebacks | none: no labels set |
| `x509sslcertoverrideplatform` (1.27) | SSL_CERT_FILE/DIR override the macOS and Windows verifiers | developer runs on macOS only |

Toolchain-wide, whatever the `go` line: Go 1.27 orders classical groups
P-384 first (`tlsdemote256ecc`), which costs the edge's outbound
handshakes to classical origins CPU, not visitors (research note
`modern-defenses.md` §1); and net/http's HTTP/2 counts new error names
(`edge_http2_errors_total`).

**Alternatives considered.**
- Rust, in the style of Pingora or FL2: faster at steady state and memory-safe.
- Building on Envoy.

**Trade-off.**
- Go gives a much faster iteration speed and a strong standard library:
  `httputil.ReverseProxy`, `crypto/tls`, `regexp`, which is RE2 and runs in
  linear time.
- The cost is garbage-collector pauses and higher per-request CPU than Rust.
- The outage record in the assessment (`docs/research/`) shows that most
  failures came from config and data changes, not from the choice of
  language. A Rust panic took down the assessed provider's FL2 proxy on
  2025-11-18.

**Revisit when.** Profiling shows the proxy's CPU per request is the main cost
driver. If that happens, rewrite only the hot data-plane stage, behind the
`edgeconfig` contract.

---

## D2. Control plane and data plane split, with immutable compiled snapshots

**Status:** adopted

**Decision.**
- The control plane compiles desired state into immutable, versioned
  `edgeconfig` snapshots.
- Edges swap snapshots atomically.
- Edges keep a last-known-good (LKG) copy and fail static.

**Alternatives considered.**
- Edges query a shared database.
- Push-replicated KV, in the style of Quicksilver.
- Envoy xDS.
- Gossip or CRDTs. Rejected: see `opportunities.md` §H.

**Trade-off.**
- Full-state snapshots cost O(config) for every change.
- In return there is a single place to validate, and an edge cannot drift.

**Revisit when.** The snapshot exceeds roughly 50 MB, or the full-state
transfer bill dominates. The next step is content-addressed chunks (O4).

---

## D3. Progressive, cohort-targeted config delivery with local auto-revert

**Status:** adopted (O1, O3)

**Decision.**
- A new revision reaches edges in waves: canary, then 10%, 50% and 100%.
- Health gates compare each wave with a control cohort before it advances.
- Each edge runs a watchdog that reverts to LKG on its own.
- Revert-to-LKG is the only change allowed to reach the whole fleet
  immediately.
- An emergency lane shortens the stages but never skips them.
- LKG knows when its contents expire: certificate expiry and `max_stale`
  raise alarms.

**Why.** The 2019, Nov 2025 and Dec 2025 outages in the assessment
(`docs/research/`) share one shape: a single bad artifact reached every
server within seconds.

**Trade-off.**
- Changes take minutes to reach the whole fleet, not seconds.
- Revisions N and N-1 coexist during a rollout. Cache keys, rate-limit counter
  keys and session tokens must therefore stay compatible across versions.

**Revisit when.** False rollbacks exceed 1% of good changes over 30 days.

---

## D4. Gates on the size of each change (diff-magnitude guards)

**Status:** adopted (O2, O9)

**Decision.**
- Everything the edge consumes travels in the snapshot. There are no side
  channels.
- The control plane compares each new snapshot with the stable revision
  (the last one that completed a rollout), and the change budget with the
  stable revisions of the last hour, and *holds* it for approval when the
  change is too large (D13): a section shrinks or grows past a threshold,
  or a section goes from non-empty to empty.
- Destructive API operations reject empty or "all" selectors.
- Generated artifacts are judged one by one, and changes over time against
  a budget (D13).

**Trade-off.**
- Large legitimate changes need an explicit approval.
- Thresholds have to be tuned for each section.

---

## D5. One typed, cost-bounded policy language with a decision trace

**Status:** adopted (O6)

**Decision.**
- The WAF, rate limiting, bot rules, access rules and cache rules are all
  *phases* of a single pipeline.
- Rules use one small, typed expression language.
  - It is parsed and type-checked by the control plane.
  - It is compiled to Go closures at the edge.
  - Regular expressions are RE2 only.
  - Each rule and each phase has a static cost bound, plus a step budget at
    run time.
- Modules emit *signals* (bot score, identity), with an explicit "unknown"
  value. Rules make the *decisions*.
- Every terminating action records the rule ID and snapshot revision.

**Alternatives considered.**
- CEL, through cel-go. This is the fallback if maintaining our own language
  becomes costly.
- OPA/Rego. Rejected: its evaluation cost is hard to bound.
- Cedar. To be tested later as an experiment for access policies.

**Trade-off.** RE2 has no backreferences or lookarounds, so some community WAF
rules cannot be ported.

---

## D6. Per-module failure modes and fault containment

**Status:** adopted (O5, O7)

**Decision.**
- Every data-plane stage declares its failure mode: fail-open, fail-closed or
  fail-stale.
- Each stage recovers from panics at its own boundary.
- A fault in one module or in one tenant's config degrades only that module
  for that tenant.
- Dependency tiers are enforced by `internal/archtest`. The edge (T0) never
  calls the control plane (T2) or storage and queues (T3) on the request path.

**Defaults.**

| Module | Failure mode |
|---|---|
| Security phases | fail-open, alerted (a tenant can opt into fail-closed) |
| Access verification | fail-closed |
| Cache | bypass to origin |
| Telemetry | drop records, never traffic |

---

## D7. DNS-first, provider-agnostic traffic steering

**Status:** adopted as the foundation (O10). Measured-latency steering is an
experiment; anycast is research.

**Decision.**
- Proxied names resolve to healthy, non-draining edge nodes chosen by our own
  authoritative DNS.
- Answer sets have floors. Each edge withholds at most 50% of a family's
  addresses and keeps at least 2, ignores a feed that marks every address
  down, and ignores a stale feed. The control plane adds at most 34% of the
  steered nodes (at least one) to the down list per minute.
- BGP anycast is an optional tier, used only where a provider supports BYOIP.

**Trade-off.**
- Steering is only as precise as the client's resolver location; we do not
  yet use EDNS Client Subnet.
- DNS steering absorbs less DDoS load than global anycast. That gap must be
  measured before we accept it.

---

## D8. Storage engine behind a document-store interface

**Status:** adopted

**Decision.**
- Backends implement a tiny `(kind, id, scope, version, data)` document store
  with serializable transactions and one global revision.
- The current implementation is in-memory with an atomic JSON file.

**Revisit when.** We need multiple control-plane replicas. Candidates:
Postgres JSONB, SQLite (needs a dependency decision), etcd, FoundationDB.

---

## D9. Capabilities: what runs together, what stands alone, what needs research

**Status:** adopted. See `docs/research/capability-map.md`.

**Together** (in the edge process, the snapshot-configured, fail-static request
path):
- cache, load balancing, traffic management, local health and failover;
- WAF, local rate limiting, bot scoring, access verification;
- tunnel termination;
- telemetry collection;
- computing steering answers.

**Independent** (own service, own failure domain, reached only through a
versioned contract):
- node management, config sync, scaling;
- storage, queues;
- analytics aggregation;
- automation;
- the identity provider and login, the bot-model training pipeline, the tunnel
  connector.

**Needs research:**
- edge compute: WebAssembly/WASI rather than V8 isolates (O15);
- serverless;
- engines for storage and queues (O16);
- global rate limiting (O14);
- cache tier topology (O12);
- XDP-based L4 load balancing (O11);
- QUIC tunnels (O17).

---

## D10. Portable interfaces over proprietary primitives

**Status:** adopted as a principle

**Decision.**
- Use standard, portable interfaces:
  - compute: a WASI/WIT ABI;
  - storage: an S3-compatible subset;
  - authentication: standard JWT/JWKS and mTLS;
  - tunnels: HTTP/2, with QUIC later.
- Safety features (rate limiting, false-positive feedback, full TLS) are never
  restricted by plan.

---

## D11. Tenant and managed rules are costed apart; admission equals the runtime budget

**Status:** adopted (O6)

**Decision.**
- A zone's own rules are limited to 750,000 units per rule and per phase.
  That phase limit is also the edge's default evaluation budget, so any
  phase the API admits evaluates whole, for any input, within it.
- Managed rules (the platform's WAF) have their own ceilings (12M units per
  rule, 100M per phase) and their own budget at the edge, uncapped by
  default. They never count against the zone's limits.
- A zone's total policy CPU is bounded separately, by its CPU share (D12).
- Rules stored under earlier, higher limits keep running. They are reported
  as `over_budget` and an edge stops them only when the budget runs out on
  a long input.

**Alternatives considered.**
- One limit for both. Rejected: the managed WAF costs 56.5M-74.9M units,
  so either the tenant limit would admit phases that cost seconds of CPU,
  or enabling the WAF would fail because of the zone's own rules.
- An edge budget larger than the admission limit. Rejected: rules the API
  accepted could then be cut off at the edge for reasons the tenant cannot
  see.

**Trade-off.** Static costs price every regex at its worst case over its
field's full length, so the limits are far above what typical requests
use, and some useful phases (many case-insensitive body regexes) do not
fit.

**Revisit when.** The cost model's calibration (`BenchmarkCostModel`) drifts
by more than its band, or tenants routinely hit the phase limit with rule
sets that are cheap in practice.

---

## D12. A limit never switches a mitigating rule off

**Status:** adopted (O5, O6)

**Decision.**
- When a cost budget or the zone's CPU share stops a rule that blocks,
  challenges, rate-limits or executes managed rules in block mode, its
  phase fails closed: 503 with `X-Edge-Error: policy_limited`. Other rules
  stopped by a limit are skipped as if they had not matched.
- Each zone gets 25% of the edge's CPUs for policy evaluation on average,
  with a 250 ms burst and a bounded number of phases evaluating at once.
  The share is measured in wall time spent evaluating. A zone held back for
  a minute raises `zone_throttled:<zone>`.
- `policy_limited` is not an edge fault: the watchdog ignores it. The
  rollout's 5xx gate counts it, comparing the candidate with the stable
  revision.

**Alternatives considered.**
- Fail open on a limit, as for other phase failures. Rejected: an attacker
  could then pad a request until the WAF gives up.
- A global CPU limit for all zones. Rejected: one zone's attack would then
  slow every other zone.

**Trade-off.** Under an attack that costs more policy CPU than its share,
legitimate requests to that zone get 503s too. Other zones keep the rest
of the CPUs; replay R9 measures their latency under such a zone.

---

## D13. Guard the change over time, and each generated artifact alone

**Status:** adopted (O2, O9)

**Decision.**
- The diff guard (D4) also judges each list and each managed ruleset on its
  own (from 50 rows or 64 KiB), so one file that doubles next to larger
  ones is held. Growth is held at 2x or more (`>=`).
- A change budget holds a candidate when the stable revisions of the last
  hour together shrank a section by more than 20%, or removed more than
  20% of a keyed section's members (zones, lists, tunnels, edge
  addresses), however small each step was. A hold pins the window until an
  operator approves or the change is reverted.
- Synthesized records (apex SOA and NS, ACME TXT) are not counted.

**Alternatives considered.**
- Lower per-change thresholds. Rejected: they hold routine writes and still
  let a paced script through one small step at a time (replay R3c).
- Rate-limiting deletes at the API. Rejected: it slows down an emergency
  cleanup as much as a runaway one, and does not cover generated files.

**Trade-off.** A legitimate large cleanup within an hour needs an approval.

---

## D14. One candidate at a time; halts are sticky; a restart never bypasses staging

**Status:** adopted (O1)

**Decision.**
- **Release train:** while a candidate rolls, newer revisions wait, and the
  latest one is proposed when the candidate completes or halts. Configs are
  full state, so it carries every change made meanwhile.
- **Sticky halts:** after a halt, every later revision is held for
  approval unless it reverts the halted change.
- **Restart safety:** the stable revision, a halt and the change budget are
  saved. After a restart the stable revision is decided from what the live
  edges report; when nothing tells what the fleet runs (a first deployment,
  a restored store), every edge stays on what it runs until an operator
  approves (seed hold). Approvals are not saved.

**Alternatives considered.**
- Let each new revision supersede the one rolling. Rejected: a steady
  stream of writes restarts the rollout at the canary forever, and an
  approved change is held again by the next unrelated write.
- Clear a halt with the next revision. Rejected: that revision still
  carries the halted change.

**Trade-off.** Writes made during a rollout wait for it (minutes on the
normal lane), and a first deployment needs one manual approval.

---

## D15. A fast lane for the control plane's own ACME challenges

**Status:** adopted

**Decision.** A revision that differs from the stable revision only in the
control plane's own challenge material (http-01 tokens, the TXT records of
its dns-01 challenges and the SOA serials they bump) rolls out to the
canary and then every edge, without bakes, skipping the guard, the change
budget and sticky halts. A revision with any other change, or a TXT record
a tenant wrote under `_acme-challenge`, takes its normal lane. The release
train still applies.

**Alternatives considered.**
- Serve challenges outside the snapshot. Rejected: a side channel
  (D4) that edges would have to trust on its own.
- Keep challenges on the normal lane. Rejected: one issuance took 2-4
  staged rollouts (13-25 minutes at the default bakes; Pebble test).

**Trade-off.** Material that no visitor asks for reaches every edge within
seconds of the canary applying it. The canary still applies it first.

---

## D16. Node token rotation keeps the previous token for a bounded window, bound to a request ID

**Status:** adopted

**Decision.** An edge rotates its token at half-life. The previous token
keeps working until the new one is first used, for at most 24h. A retry of a
rotation whose answer was lost gets the same new token, but only with the
request ID the edge saved before sending; the control plane stores only
its digest. A wrong or missing ID gets the same 401 as any refusal and is
logged.

**Alternatives considered.**
- Revoke the previous token at once. Rejected: an edge whose answer was
  lost (a timeout, a crash) is locked out and must enroll again.
- An unbound grace window. Rejected: anyone holding the previous token
  could fetch the new one within the window.
- Certificates (CSRs) as node identity. Not now: bearer tokens over TLS were
  enough for the contract (C3), and certificates need a CA lifecycle.

**Trade-off.** A stolen previous token can poll for config until the window
ends (normally seconds). Edges too old to send a request ID still get the
unbound behaviour, with a warning.

---

## D17. Origin addresses are judged when the edge connects, and mirrored at save time

**Status:** adopted (O7)

**Decision.** The edge judges every origin connection and health probe at
connect time, after DNS resolution: metadata, link-local, unspecified,
multicast, broadcast and the edge's own addresses are refused unless an
operator `-origin-allow-cidr` covers them; loopback and private ranges
unless the operator allows them by flag. The control plane
uses the same address classes (`edgeconfig/originaddr`) to refuse or warn
about pool origins when they are saved.

**Alternatives considered.**
- Check only at save time. Rejected: hostnames and DNS rebinding get around
  it.
- Check only at the edge. Rejected: a tenant would learn about a refused
  origin only from 502s.

**Trade-off.** The operator must keep the control plane's flags in step with
the edges'; when they differ, a saved origin can still be refused at the
edge (`origin_forbidden`).

---

## D18. Regex prefilters cut CPU, never the price

**Status:** adopted (O6)

**Decision.** Each regex gets, where one is selective enough, a set of
literals one of which every match contains, found by analysing its syntax
tree. The edge scans for them first and runs the regex only on a hit. The
static cost still prices the regex at its worst case, plus the scan.

**Alternatives considered.**
- Price regexes by the prefilter (cheaper when filtered). Rejected: an
  attacker controls the input and can always include the literals.
- Hand-written guards in the managed rules. Rejected: easy to get wrong;
  the analysis is checked by differential tests and fuzzing against the
  regex itself.

**Trade-off.** The speed-up depends on the traffic: 10-18 times on
requests without the literals, 1.3-4.6 times on ordinary English text
(`BenchmarkPolicyCPU`, ARCHITECTURE §7). Two managed regexes have no
selective literal and always run.

---

## D19. Per-client connection caps: per address or /64, a share per /48, a reset over the cap

**Status:** adopted (conn-guard, `docs/research/modern-defenses.md` §4.1)

**Context.** One client could hold visitor connections until the edge ran
out of memory or file descriptors (slow reads, HTTP/2 zero-window stalls).
A cap derived from `RLIMIT_NOFILE` caps nothing: the Go runtime raises the
soft limit to the hard limit at start, often 524288 (the systemd default)
or more.

**Decision.** Fixed defaults, sized by flags: 512 connections per client
key (an IPv4 address or an IPv6 /64), 2048 (4 times that) per IPv6 /48,
32768 in all, one count for HTTP and HTTPS. A connection over a per-client
cap is closed at once with no response bytes, as a reset (`SO_LINGER` 0,
so a flood of refused connections leaves no `TIME_WAIT` sockets), and
Accept goes on with the next one. Tunnel pre-auth uses the same keys: 4
per key, 16 per /48. CGNAT ranges, load balancers and NAT'd connector
fleets go in `-conn-limit-exempt` (at most 1000 prefixes), which skips the
per-client caps, never the global one.

**Alternatives considered.**
- Derive the caps from `RLIMIT_NOFILE`. Rejected: see above.
- Key on the /64 alone. Rejected: a subscriber is usually given a /56 or a
  /48, and tunnel brokers hand out /48s for free. Measured: one /58 (64
  /64s x 512) filled all 32768 slots and held every other visitor at
  Accept; with the /48 share the outsider is accepted at once.

**Consequences.** A dense /48 (a carrier giving each device a /64) shares
2048 connections per edge, and users behind one IPv4 NAT share 512; the
remedy is `-conn-limit-exempt`, and refusals are logged with the client's
prefix. IPv4 has no aggregate, so 64 IPv4 addresses can still fill the
global cap (ARCHITECTURE §11, known limitations).

---

## D20. At the global connection cap, Accept holds

**Status:** adopted (conn-guard)

**Context.** The per-client caps (D19) do not bound what many clients
hold together.

**Decision.** At `MaxConns` (32768) the limiter holds the connection it
just accepted until a slot frees and accepts nothing more: new
connections wait in the kernel's listen backlog, and time out on the
client side if no slot frees. From 90% of the cap the visitor servers
stop keep-alives, and the guard closes, every second, connections with no
request in flight for 1s; both stop below 80%.

**Consequences.** The edge keeps serving the connections it has instead
of running out of memory or file descriptors, and new visitors wait,
which is the intended behaviour. The idle sweep closes a connection under
TLS without a GOAWAY, so a request that arrives at that instant fails.
Global waits are counted (`edge_conn_refused_total{reason="global"}`, the
`conn_limited:<listener>` alarm) but not logged per client.

---

## D21. Write-idle timeouts, not total-duration timeouts

**Status:** adopted (conn-guard)

**Context.** A client that stops reading, or never opens its HTTP/2
flow-control window, pinned the handler, the origin request and the
response buffer. A deadline on the whole response
(`http.Server.WriteTimeout`) would also cut long downloads, server-sent
events and long polls.

**Decision.** `connguard.WriteIdle` arms a write deadline of now+d before
each write (in pieces of 16 KiB), each flush and each 1xx header, and
clears it after, so no deadline is armed while a handler waits between
writes. One last deadline bounds the server's own final flush after the
handler returns. Default 60s (`-response-write-idle-timeout`, 0 off);
`http.Server.WriteTimeout` stays 0. HTTP/2 adds its own bounds (no byte
written for 30s, PING after 60s of silence).

**Consequences.** A slow but steady reader is never cut, and neither is a
stream idle between events. A client whose link stalls one 16 KiB piece
for d loses the response. Values under a few seconds can cut a steady
slow reader, because TCP window updates are bursty (measured on
loopback: up to about 2s for one piece at 64 KiB/s). The wrapper costs
about 0.85 µs and 2 allocations per response (`BenchmarkWriteIdle`). A
slow leader of a collapsed cache fill no longer holds its followers.

---

## D22. DNS response rate limiting per client prefix and class, with slip; TCP never limited

**Status:** adopted (dns-rrl, `docs/research/modern-defenses.md` §4.3)

**Context.** The authoritative server reflected and amplified spoofed
queries: the replay test (5000 small UDP queries for a TXT RRset of about
1174 bytes) sent back 26.2 times the bytes it received.

**Decision.** UDP responses are limited per client prefix (IPv4 /24, IPv6
/56) and response class (answers and NODATA by name and type, NXDOMAIN by
zone, referrals by delegation, errors by prefix): 20 a second by default,
and 10 times that for the whole prefix. A response over either budget is
dropped, except every `slip`-th (2), which gets a minimal truncated reply
so a real resolver retries over TCP. Slip is counted on the bucket that
refused, so a resolver over its prefix budget is never blackholed by its
cache misses. TCP is never limited: a spoofed source cannot complete a
handshake. Loopback is exempt by default: a response to it cannot reach a
third party, and local monitoring polls far above the rate.

**Consequences.** The replay ratio fell from 26.2 to 0.61. A large
resolver behind one /24 is pushed to TCP, never blackholed; known
resolvers can be exempted (`-dns-rrl-exempt`). The budgets are per
client prefix, as in BIND, not per victim network: a spoofer that spreads
its sources over a victim's /16 still gets 26.7x (ARCHITECTURE §11). A
coarser budget would make many honest resolvers in one /16 share one
budget; it is not built.

---

## D23. DNS cookies in a platform-local format, never BADCOOKIE, exempt from RRL

**Status:** adopted (dns-rrl)

**Context.** A client that returns a valid server cookie has proven its
source address: a spoofer never sees the reply that carries the cookie.
Edges share no secret.

**Decision.** The server cookie is the platform's own 16 bytes: version,
reserved bytes, a timestamp and 8 bytes of HMAC-SHA256 over the client
cookie, the client IP and those fields, with a 32-byte secret per process
rotated every hour (the previous one still accepted). It resembles RFC
9018 but is not interoperable with it. A valid server cookie exempts the
client's UDP responses from RRL. The server never answers BADCOOKIE: an
invalid server cookie is treated as no cookie and a fresh one is issued,
also for RFC 7873 §5.4 cookie-only queries (NOERROR, where the RFC says
BADCOOKIE). Only a malformed COOKIE option is FORMERR.

**Consequences.** A resolver that reaches another edge, or an edge that
restarts, gets a new cookie, and its next exchange is rate limited like a
cookieless one. No resolver is ever refused for a stale cookie.

---

## D24. Scoped admin tokens: five roles, one permission table, admin for anything unmapped

**Status:** adopted (admin-auth, `docs/research/modern-defenses.md` §4.4)

**Context.** Every admin token could do everything, so a leaked token
meant total control, and nothing recorded what a token did.

**Decision.** Five roles (viewer, editor, operator, approver, admin) over
five permissions (read, zone_write, global_write, rollout, fleet). One
table in `internal/api/auth.go` names the permission and zone parameter
of every route (76 entries then, 77 with `GET /tls`); route registration wraps each route with its
check, and a route missing from the table needs admin.
`TestRoutePermissionTableComplete` fails on a gap either way. Zone scope
is an allow-list of zone IDs, required for an editor; an empty selector
never means all. A refused call gets 403 before its handler runs, with
the same body whether the object exists or not.

**Consequences.** A new route that nobody mapped is admin-only, not open.
Zone-scoped tokens cannot read the global objects their zones reference
(pools, lists), and an editor cannot create zones, which may be too tight
for some automation. They can still name global lists and pools in their
zone's rules and routes, and so probe them (ARCHITECTURE §11). A stolen
admin token is not contained until two-person approval exists.

---

## D25. Admin token files fail closed

**Status:** adopted (admin-auth); the reload rule (all or nothing) and
the zero-token start rule are superseded by D32

**Context.** A legacy token file is one token: the whole file, trimmed.
Read as legacy, a damaged v2 file, or a file of only comments, would
become an admin token whose secret is the file's text.

**Decision.** The first line that is neither blank nor a comment decides
the format. A legacy token must be one line of printable ASCII without
spaces, quotes, braces or brackets, so a damaged v2 file is an error,
never a legacy token. A file of only comments holds no token and revokes
the tokens it held; a deleted file revokes its tokens at the next poll.
A file that does not parse at reload kept the previous set of all files
and logged an error: a reload was all or nothing (replaced by D32: each
file on its own).

**Consequences.** Revoking a token is removing its line, effective within
one poll (5s by default). Under the all-or-nothing rule one damaged file
held back every change, revocations in other files included, and a reload
to zero tokens made the next start fail; D32 removes both. A legacy token outside the
character set no longer starts (README, upgrade notes). A deleted file
makes the next start fail until its flag is removed, and a
delete-and-recreate edit can revoke briefly.

---

## D26. A hash-chained audit log: no intent, no change; history is never overwritten

**Status:** adopted (admin-auth)

**Context.** Scoped tokens limit what a token can do; they do not show
what it did.

**Decision.** Every change (a non-read permission on a non-GET method)
first writes an `intent` entry to a JSON Lines file, fsynced, each entry
carrying the SHA-256 of the previous one. If the intent cannot be written
the call gets 503 `audit_unavailable` and nothing changes. An `outcome`
entry follows. Reads, fleet reads included, are never blocked by the log.
Authentication failures are recorded at a bounded rate. At
`-audit-log-max-bytes` the file is renamed to `.1` and a new file
continues the chain, but an existing `.1` is never replaced: while it is
there, a full log refuses changes. `platform audit verify` checks the
chain.

**Alternatives considered.**
- Replace `.1` at each rotation (the first design). Rejected: an
  unauthenticated 401 flood, or an editor's refused changes (about 1500 a
  second measured), could force two rotations and erase other
  principals' history.

**Consequences.** A visible availability failure is preferred to a silent
loss of evidence: the operator must archive `.1` before the next
rotation, and disk use stays under about twice the limit. Each change
costs two fsynced writes (about 64 µs each measured). The chain is not
keyed: it proves tampering only against a last hash kept elsewhere
(`-prev`). There is no metric or alarm on `audit_unavailable` yet.

---

## D27. Client-IP headers are always overwritten; no passthrough setting

**Status:** adopted (origin-hygiene, `docs/research/modern-defenses.md`
§4.5)

**Context.** `X-Real-IP` and `True-Client-IP` passed from the visitor to
the origin unchanged, so any client could claim any address to origins
that trust these common headers.

**Decision.** The edge sets both to the socket client IP, the value of
`X-Edge-Client-IP`, and deletes all three when the client IP is invalid.
Inbound copies spelled with `_` (`X_Real_IP`) are stripped, as are those
of the `X-Forwarded-*` and `X-Edge-*` headers. `X-Forwarded-For` keeps the
inbound chain and appends the client IP, as before.

**Alternatives considered.**
- A setting to pass the visitor's values through (for an edge behind
  another proxy). Rejected: a passthrough lets any client spoof its
  address to origins that trust these headers.

**Consequences.** Origins that relied on a visitor-supplied `X-Real-IP`
now see the real client address, which is the intent. An edge behind a
load balancer or NAT reports that device's address; the PROXY protocol is
not read.

---

## D28. A pool's origin CA replaces the edge roots in strict; an unusable bundle fails only its pool

**Status:** adopted (origin-hygiene)

**Context.** An origin on a private CA could use only `ssl_mode full`,
which does not verify, or the edge's `-origin-ca-file`, which makes every
edge trust that CA for every tenant.

**Decision.** A pool may carry `origin_ca_pem` (1 to 20 certificates,
64 KiB, checked at save). In strict, the pool's origins are verified
against that bundle alone, in place of the edge roots; under full,
flexible and off it has no effect on proxying. The pool's verifying https
health checks use it in every mode. Transports and parsed CA pools are
keyed by the full SHA-256 of the bundle, never by its 64-bit ID. A bundle
the edge cannot use fails only its own pool, closed (its strict requests
get 502 `origin_tls_invalid`, with a `load_warnings` warning); the rest of
the config loads.

**Alternatives considered.**
- Add private CAs to the edge-wide roots. Rejected: every tenant's
  origins would be trusted to present certificates from them.
- Reject the whole config for an unusable bundle. Rejected: it would
  freeze every tenant on its last good config, for example after a store
  restore or on an edge whose certificate parser is stricter.

**Consequences.** A pool's bundle must cover all of its origins: in
strict, a certificate from any other CA, public ones included, no longer
verifies for them, and their verifying health checks fail in every
mode. Edges
built before the field reject every config that carries a bundle
(`edgeconfig: digest mismatch`), so every edge must be upgraded first;
capability gating is not built (ARCHITECTURE §11).

---

## D29. The edge admin listener speaks TLS; plain HTTP off loopback raises an alarm

**Status:** adopted (conn-guard)

**Context.** The edge's admin listener (`/status`, `/debug/*`, metrics)
served plain HTTP, so its bearer token crossed the network in clear when
bound off loopback.

**Decision.** `-admin-cert-file` and `-admin-key-file` serve it over TLS
1.2 or later. Without them on a non-loopback address the edge still
starts, logs a WARN and raises `admin_plaintext` while serving, unless
`-admin-insecure-plaintext` acknowledges a TLS proxy in front. Loopback
never alarms.

**Consequences.** Existing deployments keep starting and are told,
instead of failing at upgrade. The admin listener has no connection
limiter, write-idle timeout or idle sweep (ARCHITECTURE §6h).

---

## D30. Post-quantum key exchange is enforced only at the handshake, only on platform-owned links

**Status:** adopted (pq-kex, `docs/research/modern-defenses.md` §4.2)

**Context.** Traffic recorded today can be decrypted later by a quantum
computer unless its session keys came from a post-quantum key exchange.
Go 1.27.5 already offers the ML-KEM hybrids first on every link left at
its defaults, but nothing showed which links actually negotiated one, and
nothing stopped a platform link from falling back to a classical group.

**Decision.** Measure the platform's TLS links (`tlskex`: 8 paths,
`visitor`, `tunnel`, `origin`, `probe`, `control_client`,
`control_server`, `connector` and `acme`, not the edge admin listener or
the connector's local origin; 11 group labels, the edge metric `edge_tls_handshakes_total{path,group}`, `GET /api/v1/tls`
on the control plane, alarms on the edge) and let the operator require a
hybrid per link, but only on links whose both ends are the platform's:
edge → control plane (`-control-kex`), connector → edge (`-tunnel-kex`,
connector `-kex`) and the control API listener (control `-kex`).
`require` acts at the TLS handshake (`tlskex.Require`: TLS 1.3 and the
three hybrid groups only). Every process runs a start-up self-test so
that one that cannot negotiate a hybrid fails loudly (an alarm, an error
log, or with `require` a refused start), not silently. On server paths a
handshake counts only once the client's Finished is verified; client
paths count when the server's chain is accepted (Go's `VerifyConnection`).

**Alternatives considered.**
- Enforce after the handshake, for example an HTTP 403 from a handler
  that inspects the group. Rejected: it runs after the request, when its
  bearer token or tunnel secret has already crossed the classical link,
  so it protects nothing against harvest-now-decrypt-later. Only refusing
  the handshake keeps the bytes off a classical channel.
- Require a hybrid from visitors, origins and ACME CAs too. Rejected: it
  would refuse every client or server without ML-KEM. Those links are
  measured (metric, and the access log's `tls_kex` field) and left on the
  defaults, which already prefer the hybrids.
- Count a handshake at the server's `VerifyConnection` or from the
  ClientHello. Rejected for server paths: a handshake that never
  completes (a bare ClientHello) would add counts, for groups never
  negotiated, at almost no cost. Counting completed handshakes records
  only real outcomes. It does not stop anyone who can reach the tunnel
  port or the API from adding counts without a secret (neither listener
  asks for a client certificate), but each count costs a full handshake.

**Consequences.** `require` protects the confidentiality of a link's
session keys only; authentication stays classical (the certificates the
platform issues, from the dev CA or ACME, are ECDSA P-256; operator
certificates are whatever their files hold, typically ECDSA, RSA or
Ed25519, and post-quantum certificates are untested; config signatures
are Ed25519), so a future quantum attacker could still impersonate a
peer live. Admin tools on a control plane with `-kex require` need a TLS
stack with ML-KEM (curl on OpenSSL 3.0 is refused, `/healthz` included).
`GODEBUG=tlsmlkem=0` turns `prefer` links classical (alarmed) but leaves
`require` links working, so the self-test's `ErrDefaultClassical` alone
does not stop a `require` mode. Client-side records happen before the
server's signature is checked: an on-path party can add one record and
raise `control_link_classical` until the next real handshake.

---

## D31. Hybrid signatures: AND across algorithms; sign before trusting; no automatic fallback

**Status:** adopted (sig-trust, `docs/research/modern-defenses.md` §4.6)

**Context.** Configs are signed with Ed25519. A second, post-quantum
algorithm (ML-DSA-65) is planned, and the verifier had to decide what a
config signed by two algorithms proves, how a trust set changes without a
flag day, and what an edge does with a saved config the new trust set
does not accept.

**Decision.** An edge requires a valid signature for every algorithm of
its trust set (AND across algorithms) and accepts any trusted key within
one algorithm (OR), which keeps make-before-break rotation. Signatures by
unknown key IDs are skipped, so older edges accept dual-signed configs
(`legacyVerify` in `internal/edgeconfig/compat_test.go`). Key IDs of other
algorithms are namespaced by the algorithm name; Ed25519 IDs are
unchanged. There is no fallback to "any valid signature". The control
plane verifies every config it signs, under the same rule with its own
keys, before publishing it. A saved last-known-good config that fails the
trust set is not served (`lkg_untrusted`).

**Alternatives considered.**
- OR across algorithms (any valid signature from a trusted key).
  Rejected: an attacker who can forge one algorithm, for example Ed25519
  with a future quantum computer, strips the other signature.
- Show the control plane's `unsigned_config` warning whenever it has no
  signing keys. Not done: three existing exact-list tests assume no
  warning in setups without edges, so the warning appears once an edge is
  known, and the start-up warn line covers the time before.

**Consequences.** The order of a change matters: sign with the new key or
algorithm on the control plane first, then add it to the edges' trust
files. Trust files are read only at start, so a trust set tightened too
early takes every restarted edge offline (`lkg_untrusted`, not ready,
every config rejected) until the control plane signs or the edge gets its
previous trust files back; `platform check-config` against the edge's
`lkg.json` is the required preflight, and the warning carries a recovery
hint. Unsigned configs are still accepted by default (`unsigned_config`
warns); refusing them is left to the next release. `platform keygen` and
the control plane's signing keys stay Ed25519-only until ML-DSA lands.

---

## D32. Admin token files: each file applied on its own, fail static; zero tokens is a state

**Status:** adopted (admin-reload); supersedes D25's reload rule

**Context.** Under D25 a reload was all or nothing: one damaged file held
back every change in every other file, revocations included, until all
files parsed, and a reload to zero tokens made the next start fail. An
empty file was an error, so emptying a legacy file did not revoke its
token.

**Decision.** Each file is applied on its own at every poll. A file that
parses replaces its tokens; a deleted file revokes them; a file that
cannot be read or parsed, or is not a regular file, keeps exactly the
tokens it had in use (fail static), is read again at every poll, and is
reported (ERROR, an audit `token_reload_failed` entry, an
`admin_tokens_stale` line in `GET /config/status`). An empty, blank or
comments-only file holds no token. Zero tokens is accepted at start as
after a reload (`admin_tokens_empty`). Names and digests stay unique
across files: at a reload the token in use keeps a clashing name or
digest and the newcomer is refused; with no token in use, all are; a
failing file still claims what it listed, so its damage never grants
another file's token (`admin_tokens_conflict`). More than 1000 tokens at a
reload applies removals and holds additions back.

**Alternatives considered.**
- Refuse the token in use as well on a clash. Rejected: an edit in a
  healthy file could then silently revoke a token a broken file keeps,
  and keeping it grants nothing that was not already granted.
- Treat an empty file as a load failure (an editor writing in place can
  leave one for a moment). Rejected: emptying a file must revoke; the cost
  is a token that gets 401 for at most one poll.

**Consequences.** A revocation takes effect at the next poll whatever the
other files' state. A damaged file keeps old tokens working until it is
fixed or deleted, which is visible (ERROR once, a status line) but not an
alarm. At start a name or digest in two files is still an error, since
there is no token in use to prefer, and so is a damaged file: the stale
state is in memory only. With zero tokens the status endpoint itself
needs a token, so the WARN log line is the operator's signal.

---

## D33. Audit entries are bounded by their encoded size; a refusal line is at most 1 KiB

**Status:** adopted (admin-reload)

**Context.** Anyone can cause an `auth_failure` entry. Its strings were
capped in raw bytes, but JSON escaping writes `&` as `\u0026`, so a
refusal with a 3000-byte method and a 400-byte path of `&` reached about
14 KB per line and,
at the 10-a-second refusal rate, filled a 256 MiB log in about half an
hour.

**Decision.** Every string of every entry is capped by its size as
written (JSON-encoded, the truncation marker inside the bound) and made
valid UTF-8. The method of every entry is a standard one or `OTHER`.
`auth_failure` entries have per-field caps (principal 80, role 16, path
256, remote 64, request ID 32, node 80, reason 32 bytes) and no `counts`,
so a whole line stays within 1 KiB. The canonical form is unchanged, so
older logs still verify.

**Consequences.** The worst refusal line measures 883 bytes, about
8.8 KB/s at the refusal rate, or about 8.4 hours per 256 MiB: refusals
can still fill the log, slowly, and archiving `.1` is still the
operator's job. Authenticated entries with heavily escaped queries are
cut earlier than before. The API's stderr access log is not bounded the
same way (ARCHITECTURE §11).

---

## D34. Analytics losses are prevented where the control plane can, and counted where it cannot

**Status:** adopted (analytics-loss)

**Context.** The Hub queued edge summaries for analytics only after the
collector's first pass, one analytics interval after start. Until then it
kept each edge's newest summary only, so an edge that sent two summaries
in that time lost all but the last, with no gap, no eviction counted and
the minute reported complete. It surfaced as rare end-to-end test
failures (estimated at 1 to 2% of runs). Separately, `telemetry.Collector.Rotate` lost or tore
observations in flight at every interval rotation.

**Decision.** The collector declares itself the Hub's reader when it is
created, in `control.New`, before any edge can report. A summary the Hub
drops anyway (backlog full, or no reader declared) is counted and the
edge's next summary carries the count and a time bound
(`dropped`, `dropped_since`), so the collector marks a gap and partial
minutes even for an edge it has never seen. `Rotate` waits for
observations in progress, at most 250ms, after which the summary is
marked truncated.

**Alternatives considered.**
- Also count an edge's first summary lost in transport and an undelivered
  final report now. Deferred: it needs edge-side state (an interval
  sequence and a final flag in the summary, set by the edge), a decision
  still to make.

**Consequences.** Every summary the control plane receives after it
starts reaches analytics or is counted (`hub_evicted`, `edges_overflow`,
or a rejection counter such as `late` or `malformed`). A summary lost
before it arrives is counted only as a gap (`gaps`), once a later
summary of the same edge arrives and the collector already has an End
for that edge. Two losses stay silent (ARCHITECTURE §11): an edge's summary lost in transport before the collector has an End
for it, and a final report not delivered at a graceful stop. A gap for an
edge seen for the first time is an estimate. The Hub's memory bound is
unchanged (one summary per edge plus 32 MiB of backlog).
