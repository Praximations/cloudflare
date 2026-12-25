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
- `x/net` for HTTP/2 framing in tunnels (since D43 the tunnels run
  net/http's own HTTP/2; `x/net` stays for its stream-error type,
  `netutil` and the tests' framing).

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

**Status:** adopted (admin-auth, `docs/research/modern-defenses.md` §4.4);
zone tokens' use of global lists and pools is superseded by D40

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
(`edgeconfig: digest mismatch`), so every edge must be upgraded first.
Edges built since D60 no longer refuse a config because of a setting they do
not know.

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

**Status:** adopted (pq-kex, `docs/research/modern-defenses.md` §4.2);
its client-side counting rule is superseded by D38; its self-test is
completed by D44 and its `-control-kex require` through an `https://`
proxy by D46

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

**Status:** adopted (sig-trust, `docs/research/modern-defenses.md` §4.6);
the AND across every trusted algorithm, the order "sign before trusting"
and the `unsigned_config` alternative are superseded by D35 (AND across
the required algorithms only; trust, dual-sign, then require); the
second algorithm, ML-DSA-65, is built by D42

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

**Status:** adopted (analytics-loss); the deferred alternative is adopted
by D39, which supersedes the two silent losses below for numbered edges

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

---

## D35. Trusting a key of an algorithm that is not required never rejects a config; requiring its algorithm is a separate flag

**Status:** adopted (trust-split, `docs/research/modern-defenses.md`
§4.6); supersedes D31's rule that every algorithm of the trust set is
required, its order (sign before trusting), and its choice to show the
control plane's `unsigned_config` warning only once an edge is known;
D42 builds the second algorithm it was made for (ML-DSA-65)

**Context.** Under D31 an edge required a valid signature for every
algorithm of its trust set, so adding a key file of a new algorithm also
required that algorithm: trusting and requiring were one action. The
control plane had to sign with an algorithm before any edge trusted it,
an invalid signature by any trusted algorithm rejected the config, and a
half-deployed signer could take the fleet down. Trust files are standard
PKIX PEM public keys, one per file, with no room for a policy field.

**Decision.**
- Trusting (`-trusted-key-file`) and requiring (`-require-sig-alg`,
  repeatable, on `platform edge` and `platform check-config`) are
  separate. With keys trusted, `ed25519` is required by default. Named
  algorithms add to that default: `ed25519` stays required while a key
  of it is trusted; to stop requiring it, stop trusting it.
- A config is accepted when its digest matches and, for every required
  algorithm, it carries a valid signature by a trusted key of that
  algorithm (AND across required algorithms, OR within one). A signature
  by a trusted key of a required algorithm that does not verify, or
  names another algorithm, rejects the config even when another trusted
  key signed it validly.
- Signatures of a trusted algorithm that is not required are checked and
  reported, never enforced: a missing or invalid one is counted
  (`edge_config_sig_unverified_total{alg,reason}`, `reason` `unsigned` or
  `invalid`, once per installed config, the last-known-good config
  reloaded at start included), logged at WARN when the algorithm's
  verdict changes (not for every config) and shown as
  `sig_alg_unsigned:<alg>`. When
  both the live config and the last-known-good file carry a valid one
  (the live config alone without an LKG), the edge shows
  `sig_alg_requirable:<alg>`: the algorithm can be required.
- Once an algorithm is required, a config without its valid signature is
  rejected, whatever other valid signatures it carries (no downgrade).
- A required algorithm that is not registered, or has no trusted key, is
  a start error.
- The control plane shows `unsigned_config` in its status warnings
  whenever it has no signing keys, whether an edge is known or not.

**Alternatives considered.**
- Put the requirement in the trust files. Rejected: they are PKIX PEM
  keys with no policy fields, and "add a key" and "require its
  algorithm" would again be one action.
- Let named algorithms replace the default (the first implementation).
  Rejected in review: `-require-sig-alg <new>` alone would stop requiring
  `ed25519` while its key is still trusted, so a config signed with the
  new algorithm alone, or carrying an invalid `ed25519` signature, would
  be accepted.
- Keep rejecting an invalid signature of a trusted algorithm that is not
  required. Rejected: until it is required it protects nothing, so a bad
  signature is no worse than none, and rejecting would let a
  half-deployed signer take the fleet down.

**Consequences.** Adding an algorithm is trust, dual-sign, require
(trusting and dual-signing in either order; ARCHITECTURE §6j).
Requiring one before every edge shows `sig_alg_requirable:<alg>` still
takes a restarted edge offline (`lkg_untrusted`, every config rejected),
and halts a candidate rolling at the time; `check-config` is the
preflight, and its `signature_policy` and exit code now follow the
required set (`algorithms[].accepted_if_required` answers the old
question). Until an algorithm is required its signature protects
nothing. Ed25519-only deployments behave as before. A key of a required
algorithm (`ed25519` today) is enforced as soon as it is trusted: an
invalid or mismatched signature by it rejects a config, and trusting an
`ed25519` key again after retiring `ed25519` makes it required again.
The procedure cannot
yet run end to end: only `ed25519` is registered, and the control plane
signs with Ed25519 keys only (`control.Options.SigningKeys`); the e2e
test `TestTrustNewAlgorithmBeforeRequiringIt` and replay R8c rehearse it
with a test-only algorithm and a source wrapper that adds its signature.
Trust settings are still read at start only. The tests that kept the
`unsigned_config` warning out of setups without edges now expect it.

---

## D36. A last-known-good file that cannot be read back raises its own alarm

**Status:** adopted (trust-split)

**Context.** A last-known-good file whose content did not match its
digest (or was truncated, held a newer schema, or could not be read) was
ignored with one error log line and no alarm, though the edge then serves
nothing until its source delivers a config. `lkg_untrusted` covers a file
that fails the trust settings, which has another remedy.

**Decision.** Such a file raises `lkg_corrupt` and is logged at ERROR
`ignoring an unreadable last-known-good config; it is not served, and
until the source delivers a config the edge serves nothing (alarm
lkg_corrupt)` with `path`, `err` and a `cause` (digest mismatch, a schema
this build does not support, permissions, or an unreadable or invalid
encoding). It clears when a new last-known-good file is written. Serving
is unchanged: the file is still not served. `lkg_untrusted` now means a
file that fails the trust policy (a required algorithm); trusting a key
of an algorithm that is not required never raises it.

**Alternatives considered.**
- Reuse `lkg_untrusted`. Rejected: the remedy differs (the disk, or
  whoever wrote the file, not the trust settings).

**Consequences.** A tampered or damaged file is an alarm, not only a log
line; the edge's behaviour does not change.

---

## D37. Tunnel pre-auth slots: fair eviction by client group, 1024 by default

**Status:** adopted (tunnel-preauth, CG-F3)

**Context.** The 256 tunnel pre-auth slots were one pool. 64 IPv4
addresses holding 4 idle connections each, or 16 IPv6 /48s holding 16,
redialled within the 5s pre-auth timeout (about 51 connections a
second), kept every new connector out; the per-address and per-/48
bounds (D19) only raised the number of sources needed.

**Decision.** Every pre-auth connection belongs to a client group, its
IPv4 address or IPv6 /48, exempt or not. When every slot is taken, a
newcomer whose group holds n slots takes the oldest slot of the group
holding the most, if that group holds at least n+2; the evicted
connection is reset (`preauth_evicted`). Otherwise the newcomer is reset
(`preauth_global`). A group holding one slot is never evicted.
`TunnelPreAuthMax` (`-tunnel-preauth-max`) defaults to 1024 (was 256).
A slot is given back as soon as the hello is authenticated, and refusals
are counted before the reset. Exempt prefixes skip only the per-address
and per-/48 caps.

**Alternatives considered.**
- A deadline for the first bytes. Rejected: it does not stop an attacker
  that sends a canned ClientHello at no cost, forces more handshake work
  on the edge, and hurts lossy or high-RTT connectors.
- Reserved slots for recently authenticated clients. Rejected: they do
  not help after an edge restart, when no client is recent.
- Never evict exempt connections (the first implementation). Rejected in
  review: one exempt address held every slot, and a connector did not
  attach within 2s.

**Consequences.** A connector attached in about 2-11 ms (tests assert
under 2s) while 64 IPv4 sources, 16 IPv6 /48s or one exempt address held
and redialled all slots (`PreAuthMax` 256 in the tests). What is left:
`TunnelPreAuthMax` distinct groups, each holding one idle connection
redialled within 5s (about 205 connections a second at 1024), still keep
new connectors out; the remedy is a larger `-tunnel-preauth-max`, at up
to about 570 KiB a slot (a client stalling a 256 KiB handshake message,
a Certificate message crypto/tls buffers once the version is negotiated,
one byte short), so about 570 MiB at 1024. A connector in its handshake in the largest group
(behind one NAT, exempt or not) can be evicted and retries. An eviction
is logged with the per-client refusal wording, kept for log parsers. No
replay scenario covers the flood.

---

## D38. Client paths count a key exchange only once the handshake completed

**Status:** adopted (tunnel-preauth); supersedes D30's client-side
counting rule

**Context.** Under D30 client paths (`origin`, `probe`,
`control_client`, `acme`) recorded the group in `VerifyConnection`, when
the server's chain was accepted, before its CertificateVerify and
Finished were checked: a handshake that then failed (a server certificate
replayed without its key) was recorded, and could raise
`control_link_classical`. Through an `https://` proxy, the proxy's own
handshake was recorded too.

**Decision.** Client paths record from net/http's `TLSHandshakeDone` with
no error and a complete handshake (`tlskex.TraceHandshakes`,
`tlskex.ObservedTransport`, and the proxy's per-request trace for
`origin`); `tlskex.Observe` and `tlskex.ObserveTransport` are removed.
Through an `https://` proxy, `ObservedTransport` records only the
target's connection, once, when a request first gets it.

**Consequences.** Failed handshakes and proxy handshakes are no longer
counted, and a client-side TLS 1.2 record now carries its ECDHE group.
Callers of the removed functions must move to `ObservedTransport` or
`TraceHandshakes`. Not changed: under `-control-kex require` the
`https://` proxy's own handshake is restricted to the hybrids too, so a
classical `https://` proxy fails every control-plane request (TP-4); use
an `http://` proxy or one that negotiates a hybrid.

---

## D39. Edge summaries are numbered per boot; a final flag marks a clean stop

**Status:** adopted (analytics-final); adopts D34's deferred alternative
and supersedes its consequence that two losses stay silent; for edges
that stamp their send time, D47 supersedes the placement on the edge's
own clock and the PD-analytics-carrier-send-time consequence

**Context.** D34 counted what the control plane receives, but two losses
stayed silent: an edge's summary lost before the collector had an End for
it (typically its first after a control-plane start), and a final report
not delivered at a graceful stop. Counting them needed state set by the
edge.

**Decision.** The edge's summary JSON gains `boot` (16 random hex
characters, new for every start, an in-process restart included), `seq`
(1, 2, ... per interval) and `final` (only on the report sent at a
graceful stop). The numbering travels inside the summary bytes, so Hub
de-duplication and re-sends are unchanged. The Hub stamps each summary
with its receipt time (`received`). The control plane counts skipped
numbers in `missing_summaries`, places gaps on each boot's own clock
(`unplaced_gaps` when the clock went back within a boot), judges an edge
first seen with `seq` above 1 against its own start on a prompt carrier,
counts a boot that stops without its final summary as a gap (on restart,
when the edge is no longer live, or when a newer boot outlives it), and
keeps the boots of up to 10000 forgotten edges. A contiguous `seq` is
never a gap, even when the times jump. At a graceful stop the edge
retries its final report (backoff 50 ms to 500 ms) for up to 3s (was
2s), and on failure increments `edge_report_errors_total` and logs one
WARN with the interval's numbers. The counter is incremented after the
admin listener stopped, so a stopping edge's undelivered final report is
visible only in its WARN log line (and, for numbered edges, as a gap on
the control plane).

**Alternatives considered.**
- New `configsync.Status` fields for the numbering. Not done: inside the
  summary it travels with the bytes through the Hub, de-duplication and
  re-sends.
- No final flag, judging a restart by time alone. Not done: with the flag
  a clean restart is never a gap and a lost final report always is,
  whatever the 1s time tolerance.
- Count a boot that stopped across a restart with a clock set back as an
  unplaced gap. Not done: its gap is placed on its own clock, where its
  data were filed, and an overlap where the old process still reports
  gives no gap.
- Bound the final report by the time left after the drain. Rejected: it
  would lose the final report exactly when the drain was slow; a stop
  now takes at most about 15.5s.

**Consequences.** For numbered edges both losses are counted. Edges of
older builds keep the old behaviour. What is left (ARCHITECTURE §11): a
lost last interval is a gap but not a missing summary, and is seen only
after the live window when the edge does not restart; summaries that
ended before the control plane started are not counted; a first-sight
count is an estimate and can be too high when the only status received
waited for a poll (PD-analytics-carrier-send-time); a late summary does
not un-count a gap; interleaved boots with Hub evictions can overcount.
The counters are on the API only.

---

## D40. Global lists and pools are shared with zones explicitly; unshared reads as missing

**Status:** adopted (api-acl); supersedes D24's consequence that zone
tokens can name, and so probe, global lists and pools

**Context.** Under D24 zone-scoped tokens could not read global lists
and pools but could name them in their zones' rules and routes. A zone
token, a viewer included, could learn through the rule test whether an
address is in a list its zone's rules name; an editor could test list
names by saving a rule (`unknown list` or not), and its reference pinned
the list (deleting it was 409 `in_use`).

**Decision.** Lists and pools gain `zones`: zone IDs (at most 100),
`["*"]` for every zone, or `[]` for none, the default of a new object.
Operators and admins change it with `PATCH /lists/{list_id}` and `PATCH
/pools/{pool_id}` (`global_write`), or in `POST` and `PUT`. For a
zone-scoped token an object not shared with its zone answers exactly as
a missing one, with the same store lookups: rule writes, rule tests and
route writes. A refused reference pins nothing; unsharing a zone whose
stored rules or routes use the object is 409 `in_use`. A rule the write
keeps unchanged (the ID and expression of a stored rule of that phase)
keeps its lists, and a route update keeps the pools the route uses, so an
operator's rule or route stays editable. At start the control plane
shares each object stored by an earlier version with the zones that use
it, in one transaction, once.

**Alternatives considered.**
- Let a scoped rule write use every list the phase's stored rules
  reference (the first implementation). Rejected in review: a new or
  changed rule could then use an unshared list that an operator's rule
  names.

**Consequences.** Each new list or pool must be shared before zone
tokens can use it; after the upgrade, objects no zone used are shared
with none, and every migrated object gets a new version (an older `ETag`
gets 412). Sharing does not reach the edges. What is left (ARCHITECTURE
§11): equal timing rests on equal lookups, not a measurement; an editor
may change the action of a kept rule; an unlimited token can still write
a reference to an unshared object, which does not block unsharing; a
deleted zone's ID stays in the sharing.

---

## D41. A rollout stage starts from a fresh view of the live edges

**Status:** adopted (rollout-n1, replay finding N1)

**Context.** The rollout controller derives stage membership, the canary
included, from its last view of the fleet. The control plane refreshed
that view only in the rollout loop, but started stages on a publish, at
the end of the report round after a restart, for a deferred proposal and
on approval. After a restart, a canary still in its reconnect backoff
could be missing from the view, and the first other edge by rollout
order was served the candidate first (with R8a's new canary checks, the
pre-fix code failed 3 of 20 race-detector runs; the checks R8a had then
passed every time, N1 in the replay results). The loop also read the Hub's edges before taking the
rollout lock, so a stage could be rebuilt from a view older than the one
it started from.

**Decision.** Before proposing or approving, and in every run of the
loop, the control plane reads the edges the Hub counts as live while
holding the rollout lock, so the controller never gets a view older than
one it already has. The canary stage targets the live edges of the
canary cohort or, while none has reported, the first live edge by
rollout order, which stands in until one does. After a restart no stage
starts before the report round is over (`RolloutSeedWait`, 30s by
default, at most 10m, not used by the immediate lane). No flag, metric,
alarm or state-file change.

**Alternatives considered.**
- End the report round early once every known edge has reported. Not
  done: after a restart the Hub knows only the edges that reported, and
  with a shared token nothing records which edges existed; a known-edge
  list would shorten a documented round and is not needed for the fix.

**Consequences.** R8a now halts on the canary's own rejection and only
the canary is served the bad revision (20 of 20 race-detector runs).
`RolloutSeedWait` should be at least the edges' report interval (15s by
default) plus their reconnect backoff. A canary that reconnects after
the round counts from its first report: a stand-in may get the stage,
and is sent back to the stable revision when the canary reports
(product defect rollout-membership-recompute). A canary stage given to
the immediate lane has no bounded wait. Each proposal, approval and loop
run reads the edges under the rollout lock, O(edges), not benchmarked at
10000 edges.

---

## D42. Post-quantum config signatures: ML-DSA-65 next to Ed25519, from the standard library

**Status:** adopted (mldsa-sign, `docs/research/modern-defenses.md`
§4.7); completes D31 and D35, which built the trust model for a second
algorithm but left the control plane unable to sign with one

**Context.** Config authenticity rested on one Ed25519 key, which a
future quantum computer could forge. D35 separated trusting a key from
requiring its algorithm and added the alarms that say when an algorithm
can be required, but only `ed25519` was registered, `platform keygen`
wrote Ed25519 only and `control.Options.SigningKeys` was
`[]ed25519.PrivateKey`, so the migration was rehearsed only with a
test-only algorithm. Go 1.27.5 ships `crypto/mldsa` (FIPS 204), and
`x509` reads ML-DSA PKIX public keys and seed-only PKCS#8 private keys.

**Decision.**
- Register `mldsa65`: ML-DSA-65, pure mode, from `crypto/mldsa`; no new
  dependency. It signs the same message as Ed25519
  (`edgeconfig.SigningMessage`) with the fixed context string
  `platform-edgeconfig-sig-v1`; signing is hedged (the FIPS 204
  default). Key IDs follow D31's namespacing: SHA-256(`mldsa65` ‖ 0x00 ‖
  public key), first 16 hex digits.
- Keys: `platform keygen -alg mldsa65` writes a seed-only PKCS#8 private
  key (0600) and a PKIX `.pub` (0644). `-signing-key-file` is repeatable
  and takes either algorithm; ML-DSA signers reach the control plane
  through `control.Options.Signers`, so `SigningKeys` keeps its type.
  Every config carries one signature per key, Ed25519 first, at most 8.
  ML-DSA-44 and ML-DSA-87 keys, and the expanded-only and "both" private
  key forms, are refused at start with an error that says what to do.
- Edges trust ML-DSA-65 `.pub` files and `-require-sig-alg` accepts
  `mldsa65`. The rollout order is D35's: dual-sign, trust, require once
  every edge reports `sig_alg_requirable:mldsa65` and `check-config`
  passes. `ed25519` stays required while it is trusted (D35), so a
  dual-required edge needs both signatures (D31's AND).
- The control plane's rollout state file must carry a valid signature of
  every current signing algorithm; the restart that adds the ML-DSA key
  relearns the stable revision from the edges.
- `platform dev -mldsa` creates the key and has the dev edge trust and
  require both algorithms.

**Alternatives considered.**
- ML-DSA-44 or ML-DSA-87. Not chosen: ML-DSA-65 is the parameter set the
  research note proposed (`modern-defenses.md` §4.7); the others are
  refused with a clear error rather than accepted silently.
- A third-party ML-DSA library. Not needed: the standard library has
  one (open decision 11 in `modern-defenses.md`).
- Change `SigningKeys` to a slice of any signer. Not done: about 23 tests
  build it as `[]ed25519.PrivateKey`; a second field is additive.
- Accept the "both" key form (OpenSSL's default output). Not possible:
  Go's `x509` refuses it; the error carries the `openssl` command that
  converts it to seed-only.
- Deterministic ML-DSA signing, so a re-signed revision has the same
  bytes. Not chosen: hedged signing is the FIPS 204 default; the digest
  and every verdict are the same either way.

**Consequences.** A fleet can move to post-quantum config authenticity
without a flag day: edges of earlier builds skip the unknown key ID and
accept dual-signed configs (checked once with real binaries of two
earlier builds, and in CI with frozen verifier copies), but refuse an
ML-DSA trust file at start. Each config grows by about 4.5 KB (a
3309-byte signature, 4412 base64 characters); signing takes about
0.57 ms, verifying both algorithms about 0.2 ms, and an ML-DSA private
key holds about 96 KiB of heap. The protection starts only when an edge
requires `mldsa65`; it covers config authenticity, not TLS
authentication, not the secrets inside a config and not a stolen key.
Add the key while the rollout is complete. Replay R8d rehearses the
whole migration, including the wrong orders.

---

## D43. Tunnels run net/http's own HTTP/2

**Status:** adopted (http2-migrate); changes D1's use of `x/net` (no
longer HTTP/2 framing for tunnels)

**Context.** The edge's tunnel client and the connector's server used
`golang.org/x/net/http2`'s Transport, ClientConn, Server and ServeConn;
x/net now marks `ConfigureServer`, `ConfigureTransport(s)` and
`ClientConn` deprecated in favour of net/http's own HTTP/2
(`http.Server.Protocols`, `http.Transport.Protocols`, `http.ClientConn`). On Go 1.27 x/net v0.64.0's `ClientConn` reported a connection at
its peer's stream limit as unusable, so the 251st concurrent request to
one connector connection failed with 502 and the full connection was
drained and redialled, against the design's "queue on a full
connection".

**Decision.** Both sides run net/http's HTTP/2 with prior knowledge
(`http.Protocols` with only `UnencryptedHTTP2`) over the already
authenticated TLS connection: per tunnel connection, an
`http.Transport.NewClientConn` on the edge and an `http.Server` on the
connector. Every setting is carried over, so the SETTINGS frames are
the same; the connector's 10s preface timeout becomes
`ReadHeaderTimeout`. The edge keeps its own liveness loop (a PING every
`PingInterval` whatever the connection carries), sent as net/http's
`":ping"` request, the call x/net's `ClientConn.Ping` makes. A full
connection queues requests. The connector checks HTTP/2's TLS
requirements before it sends the hello. ALPN, the hello and the pre-auth
bounding are unchanged; no flag, metric or alarm changes.

**Alternatives considered.**
- net/http's read-idle health check on the edge (ping only after
  silence). Tried and withdrawn in review: a connection that still sends
  but no longer answers was never pinged and took about 60s (the
  connector's own check) to go, with requests hanging meanwhile.
- One shared Transport and Server. Not chosen: per-connection objects let
  graceful shutdown reach exactly the connections being served.

**Consequences.** `x/net` stays a dependency for `http2.StreamError`
(how a refused stream is recognised and retried), `netutil` and the
tests' HTTP/2 Framer, hpack, the deprecated http2.Transport/ClientConn
as fake peers, and x/net/http/httpproxy. net/http exports no
connection-level refusal
errors, so the edge matches three error texts; tests pin them, the
SETTINGS values and the `":ping"` request, so a Go upgrade that changes
them fails on purpose. An edge connection that received GOAWAY with
streams in flight is known to be unusable only after a request is
refused on it. `Request.TLS` is nil in the connector's handler.
Throughput is within noise; 2 fewer allocations per request.

---

## D44. The key-exchange self-test tests the key exchange only

**Status:** adopted (kex-fixes); completes D30's start-up self-test

**Context.** D30's self-test always used an ECDSA P-256 certificate.
`GODEBUG=tlsauth=no256ecc` and `tlsauth=pq` (Go 1.27) forbid that
certificate, so the self-test failed with `ErrPQUnavailable`, raised
`pq_unavailable` and stopped every `require` mode (control plane,
connector, edge `-control-kex require`) although the key exchange itself
was hybrid.

**Decision.** The self-test uses the first of ECDSA P-256, ML-DSA-65 and
ECDSA P-384 that the process's GODEBUG and FIPS settings allow, checked
with `tls.ClientHelloInfo.SupportsCertificate` once per process. P-256
stays the default. If no certificate is allowed, or a handshake fails on
the certificate, the result is the new `ErrSelfTestCertificate` ("the key
exchange was not tested"), which does not wrap `ErrPQUnavailable` but
still fails `RequireWorks` and still raises `pq_unavailable`.

**Alternatives considered.**
- A distinct alarm for `ErrSelfTestCertificate`. Not done: it is not
  reachable with real GODEBUG values on Go 1.27.5 and would need wiring in
  the edge, control plane and connector.

**Consequences.** Every `tlsauth` setting now passes; `TestSelfTestGODEBUG`
covers each. With ML-DSA-65 the first self-test costs 5.4-11.4 ms and
about 0.9 MiB (it generates the key), later ones about 2 ms; with P-256,
unchanged, 3.2-3.4 ms first. Operator certificates under those settings must still be
of an allowed type: the dev CA and ACME issue ECDSA P-256.

---

## D45. An enrolling edge answers on its admin address

**Status:** adopted (kex-fixes)

**Context.** An edge that has to enroll (a join token, no saved
identity) served nothing until enrollment succeeded: its admin server
needs an `*edge.Edge`, which needs the identity enrollment produces.
Under `-control-kex require`, a control plane that refused the hybrid
handshake left such an edge retrying silently, with no `/readyz`,
metric or alarm to say why.

**Decision.** `assemble.NewEdge` serves a small enrollment status server
on the admin listener while it enrolls, in prefer and require mode: the
admin listener's TLS and token, `/livez`, `/readyz` (503 with the class
of the last failure), `/metrics` (with `edge_enrolling`,
`edge_enrollment_attempts_total`, `edge_enrollment_failures_total{class}`),
`/status` (token) and the alarms `enrollment_failed:<class>` and
`control_kex_refused`. The listener is handed to the edge's admin server
without being closed in between. Failures are classified into a fixed
set of nine classes and logged once per class every 30s. Under
`-control-kex require` the self-test runs before the status server, so a
failing self-test is still final and nothing answers.

**Alternatives considered.**
- Start the edge's own admin server before enrollment. Not chosen: it
  would mean restructuring `NewEdge` and the edge package around a
  missing identity.
- Serve only under `-control-kex require`. Not chosen: an edge in prefer
  mode that cannot enroll has the same blind spot.
- A `/healthz` endpoint. Not added: the edge's admin server has `/livez`
  and `/readyz` only, before and after the hand-over.

**Consequences.** An enrolling edge's failures are visible and
classified; the error text stays out of `/readyz` (it is in `/status`,
512 bytes). The enrollment metrics disappear at the hand-over. A stop
during an attempt returns at once.

---

## D46. `-control-kex require` applies to the control-plane hop only; a refused CONNECT is a proxy failure

**Status:** adopted (kex-fixes); completes D30 for edges behind an
`https://` proxy (product defect TP-4)

**Context.** `RequireTransport` restricted the transport's
`TLSClientConfig`, which net/http clones for the handshake with an
`https://` proxy too. A classical `https://` proxy therefore failed every
control-plane request under `-control-kex require` and raised
`control_kex_refused`, although the control link inside CONNECT would be
hybrid. Separately, a proxy that refused CONNECT produced net/http's bare
status text, classified as `other`, or as a refused key exchange when
that text contained `tls: `.

**Decision.** Under `require` only the control-plane handshake (inside
CONNECT for a proxy) is restricted. Each `https://` proxy becomes an
internal `http://` alias whose dial runs the proxy's TLS with Go's
defaults, verified against the transport's roots, bounded by
`TLSHandshakeTimeout`, at most 16 proxies per transport. A failed proxy
handshake is `tlskex.ErrProxyHandshake`, a transport failure. A CONNECT
answered with anything but 200 is `assemble: the proxy refused CONNECT:
<status>` in prefer and require mode; neither ever raises
`control_kex_refused`, and both are enrollment class `proxy`.

**Alternatives considered.**
- Require the hybrid on the proxy hop too. Not chosen: the proxy
  terminates nothing of the control link, whose confidentiality comes
  from the handshake inside CONNECT; requiring it there refused working
  setups.
- Record the proxy hop on its own `tlskex` path. Not done: it would need
  a new path constant; the proxy hop was not counted before either.

**Consequences.** A classical `https://` proxy works under `require`.
The proxy hop's key exchange is not measured. A caller-supplied
transport with a `Proxy` is modified in place in prefer mode too, and a
`Proxy` or hook set after `NewEdge` is not covered.

---

## D47. Edges stamp their send time; skewed edges are placed on the control plane's clock

**Status:** adopted (analytics-clock); supersedes D39's placement of an
edge's data on its own clock for edges that stamp their send time, and
its consequence PD-analytics-carrier-send-time for them

**Context.** The collector estimated an edge's clock offset from
`reported - received`, which is low by however long the status waited
for a poll, so a first-sight judgement could count summaries missing
that ended before the control plane started (PD-analytics-carrier-send-time).
Summaries were filed in the minute of their End on the edge's own clock:
an edge 90s behind had its traffic filed in minutes the API had already
answered as complete, and one 3m30s ahead had every summary dropped as
`future`.

**Decision.** Every poll and report-only request carries `sent`, the
edge's wall clock when the request is built (about 40 bytes, outside the
summary budget). Each summary's carrier offset is the larger of `sent -
received` and `reported - received`; send times more than 24h off are
ignored and counted (`send_times_ignored`). A boot's offset estimate is
the largest carrier offset (a minimum-delay estimate). A stamped summary
from an edge more than 1s off is filed in the minute of End minus its
own carrier's offset, on the control plane's clock, and every partial
range of a gap moves with it. A malformed `sent` is a 400.

**Alternatives considered.**
- Keep placement on the edge's clock and use the offset only for the
  first-sight judgement (the first implementation). Changed in review:
  it left minutes answered complete gaining requests afterwards.
- Place with the boot's maximum offset. Rejected: after a backward clock
  step it is stale and files every later summary too early
  (`TestAnalyticsPlacementFollowsAClockStep`).
- A mean or EWMA of the offsets. Rejected: each sample is low by a
  one-sided, heavy-tailed delay, so averages are biased low.
- Judge a first sight at once when its carrier is stamped. Not done: a
  stamped carrier can still be short by its transit (a reconnect herd).

**Consequences.** NTP-synced edges (within 1s) change nothing; older
edges keep the old behaviour and its limitation. A summary is late by
one request's transit at most and, for an honest edge, never placed
after it arrived. An edge can still lie within 24h, which moves only its
own placement and first-sight judgement. The Hub's heap grows by 256
bytes per edge.

---

## D48. A disabled analytics collector answers that analytics is not configured

**Status:** adopted (analytics-clock)

**Context.** With a negative `-analytics-interval` nothing is collected,
but the analytics endpoints answered a window of zeros, every minute
partial, which read as no traffic and no gaps.

**Decision.** While the collector is disabled and no pass has run, both
analytics endpoints answer 404 `not_configured` (`control.ErrNotConfigured`),
as the fleet plan and `/api/v1/tls` do for features that are not set up,
after their parameter checks and the zone lookup. The control plane logs
one INFO line at start. A pass run by hand makes them answer again.

**Alternatives considered.**
- A `collected: false` field in a 200 response. Not chosen: a response
  with zero totals and zero gaps would still exist for clients that read
  only the figures.

**Consequences.** No response shows figures that were never collected.
An enabled collector before its first pass still answers 200 with
`partial` true and `passes` 0.

---

## D49. New config data travels in extension lines of string fields older edges already decode

**Status:** adopted (tunnel-keys, secret-rotation); generalises the
old-edge note of D28. For new data D60 replaces it: edges ignore a setting
they do not know, so new data gets a field of its own. The two extensions
below stay, because edges from before D60 accept them.

**Context.** `edgeconfig.Decode` recomputes the digest from the fields its
build knows, so an older edge does not ignore an unknown field: it rejects
the whole config (`edgeconfig: digest mismatch`), for every tenant, and a
staged rollout halts. The plan for this round assumed the opposite. Two of
its features, connector keys and challenge-key rotation, are used while a
fleet is being upgraded, so their data must reach old and new edges in one
config.

**Decision.** Such data goes into a string field that every edge decodes
and none interprets, as lines after the field's own value: `<name>`, then
`<ext-name>/<major> <body>` per line (`internal/edgeconfig/ext.go`).
`Policy.Bot.Version` carries `challenge-keys/1`, `Tunnel.Name` carries
`tunnel-auth/1`. The digest and the signatures cover it. Readers skip
extensions they do not know. An unknown major of a known extension refuses
that extension only, and each extension fails to its safe side: without the
accept-only key a visitor is challenged again, and a tunnel whose
authentication cannot be read refuses every connector. An entry without
such data is byte-identical to the previous build's.

**Alternatives considered.**
- A field outside the digest. Rejected: nothing would authenticate it, and
  configs are meant to pass through mirrors that are not trusted.
- A second digest and a second signature set for new fields. Not chosen: a
  general extension mechanism that touches trust policy, alarms and the
  limit of 8 signatures. It belongs with capability gating.
- "Upgrade every edge first" for each feature, as D28 does for origin CAs.
  Not enough here: one tenant's or operator's change would freeze every
  tenant on each edge that was missed.
- Bump `SchemaVersion`. Rejected: it makes older edges reject every
  config, used or not.

**Consequences.** An 80e418e edge accepts every config of these two
features (tested with its decoder and with fixtures it wrote). Two string
fields are no longer plain names; code that shows them must use
`VersionName` and `DisplayName`, and `/debug/config` of an older edge shows
the raw value. The method works only where such an inert field exists; for
zone data none did (D50).

---

## D50. HSTS is a real config field behind an opt-in flag, and the edge owns the header

**Status:** adopted (hsts); an exception to D49; for the origin's header it
decides what earlier decisions left to pass-through. Since D60 the flag is
**on by default**, and `-zone-hsts=false` turns it off; the rest stands.
Edges built before HSTS support still refuse every config that carries it.

**Context.** Zones needed a `Strict-Transport-Security` setting. No string
field of a zone can carry it without changing its own meaning, so an older
edge rejects a config in which any zone has a policy (measured with the
80e418e decoder). Unlike an origin CA, a zone's settings can be written by
any editor of that zone, so one tenant could halt the rollout for all.

**Decision.** The setting can always be stored, with warnings, but the
compiler emits it only under `platform control -zone-hsts` (default off).
By setting it the operator states that every edge is upgraded. For a zone
with a policy the edge writes the header itself on every TLS response whose
SNI belongs to the zone, and removes it everywhere else; without a policy
the origin's header passes through as before. `max_age` 0 with `enabled`
true withdraws a policy.

**Alternatives considered.**
- No flag, only documentation (as for `origin_ca_pem`). Rejected: any zone
  editor could freeze the fleet, and an edge downgrade would have no way
  back.
- Refuse the setting in the API. Rejected: it would not stop publishing
  zones that had already enabled it.
- A rendered header string in the config. Rejected: edges would copy
  arbitrary text into a security header.
- Outside the digest. Rejected: a mirror could add a two-year,
  subdomain-wide policy to every zone.
- Strip the origin's header before caching. Rejected: a zone that disables
  HSTS later would lose the origin's own on cache hits.

**Consequences.** Without the flag nothing changes on the wire. The aim
that older edges accept these configs is not met; they fail closed and
visibly instead. The flag changes compiled content but not the store's
revision, so it takes effect with the next write, in both directions, and
the config status says while it is pending. The exception is a latest
revision that never became stable (a halted rollout): the restart itself
publishes it with the new flag value, under a new number (D59). Going back needs a revision without
HSTS on every edge before one is downgraded. HSTS does not protect a
visitor's first visit, or one after `max_age` has passed: only the
browsers' preload list does, and the platform submits nothing to it.

---

## D51. The platform secret rotates in phases that wait for every live edge

**Status:** adopted (secret-rotation)

**Context.** Every zone's challenge key derives from one platform secret
that could not be changed. Replacing it in one step would invalidate every
clearance, and during a staged rollout edges with different keys would
challenge the same visitor over and over.

**Decision.** `POST /platform_secret/rotation` starts a state machine in
the store: `accept` (sign with the old key, also accept the new), `sign`
(sign with the new, also accept the old), retire. A phase advances only
when its revision is stable and has run on every live edge for 90 seconds
(the settle hold, for an edge's watchdog). The old key retires 37 minutes
after `sign` was in place on every live edge: 30 for a clearance, 5 for a
challenge, 2 for clocks.
If a live edge runs an older config in between, even briefly, it has
signed with the old key again, and the 37 minutes start over. Edges that
are not live are not waited for. Abort works in `accept` only.

**Alternatives considered.**
- Switch the signing key in the revision that introduces it. Rejected:
  edges that have not applied it yet would refuse what the others sign.
- Advance when the rollout reports the revision stable. Changed in review:
  the watchdog can revert after that, and an edge restarted from its last
  good config signs with the old key.
- An emergency mode that drops the old key at once. Not built: its cost is
  a new challenge for every cleared visitor and a mixed fleet during the
  rollout; it stays an open decision.
- A key hint in the challenge. Rejected: it would change a form that older
  edges check.
- Wait for edges that are not live. Rejected: one lost edge would keep an
  old, possibly leaked, key valid without end.

**Consequences.** About 51 minutes to the retirement in the default lane,
and one more rollout (about 6 minutes) until the last edge has it,
unattended, across restarts. A leaked secret works until then. With two
keys to try, a guessed challenge answer passes twice as often during a
rotation. An edge that is away past the retirement issues clearances the
others refuse. Older edges challenge some visitors again; they accept only
what their one signing key made, which is the old key until phase `sign`
reaches them.

---

## D52. The ACME account key is replaced in place, with the new key on disk before the CA hears of it

**Status:** adopted (secret-rotation)

**Context.** The ACME account key was made once and used without end. A
key change (RFC 8555 §7.3.5) can be lost half-way: if the CA has switched
and the control plane has not stored the new key, the account is gone.

**Decision.** `POST /acme_account/rollover` writes the new key to
`<key file>.pending` before it sends the change, and renames it over the
key file when the CA agrees. When the outcome is unknown, the pending file
stays and the CA is asked which key it knows, at start and every minute;
the platform follows the answer, gives a pending key up only 5 minutes or
more after the attempt, and registers no account until it is settled. A
start with the key file missing and a pending file present fails. Admin
only; an API call, no command and no schedule.

**Alternatives considered.**
- Register a new account with a new key. Not chosen: the account URL
  changes, and the old key stays valid for the old account.
- A command that edits the key file. Rejected: a running control plane
  resolves pending keys on the same files, and losing that race could
  delete the only copy of a key the CA had already accepted.
- After a crash, promote or drop the pending key without asking. Rejected:
  only the CA knows which key it has.

**Consequences.** Certificates are untouched and issuance continues during
an unresolved change as long as the CA knows the current key. The operator
has to copy the new key file to wherever the old one is kept. Key files
behind symbolic links cannot be rolled over.

---

## D53. A connector key signs the TLS connection it is used on

**Status:** adopted (tunnel-keys); completes D43, which left the tunnel's
hello as it was

**Context.** A connector sent the tunnel's secret to every edge it dialled.
Whoever controls one edge, or reads the file, can attach a connector and
receive the tunnel's traffic.

**Decision.** A tunnel may hold up to 8 public keys (Ed25519 or ML-DSA-65,
the config-signature code of D42). A connector with a key negotiates ALPN
`platform-tunnel/2` and signs keying material exported from that TLS
connection (RFC 5705), bound to the tunnel, connector, algorithm and key
IDs. A tunnel chooses `secret`, `secret_or_key` or `key`; in `key` there is
no secret at all. Config signing keys are refused as connector keys, at
registration and at the edge, and the signed messages differ in prefix and
context.

**Alternatives considered.**
- Put the key hello on `platform-tunnel/1` (the first design). Changed in
  review: the connector then learns only from a refusal that an edge is
  old, after it has sent its hello; with a protocol of its own TLS says so
  before anything is sent.
- A time in the signed message. Not needed: the keying material already
  makes a signature good for one connection, and no clock takes part.
- Publish an empty secret digest for a `key` tunnel. Rejected: a control
  plane rolled back to the previous build refuses to publish such a record
  and would stop publishing altogether; 64 zeros are a digest no secret
  has.

**Consequences.** An edge where a connector used its key, and anyone who
recorded that hello, hold nothing that attaches a connector elsewhere (a
connector on `platform-tunnel/1` still sends the secret, D55). Keys
protect the credential, not the traffic: the edge ends the tunnel, so
whoever controls an edge still sees, and can change, the requests and
responses that pass through it. Whoever copies the private key file can
attach a connector until the key is deleted and that change has reached
every edge. The edge itself still proves its identity with its
certificate. TLS 1.2 without extended master secret has no keying material
to export and is refused (`no_exporter`). The hello grows to 8 KiB for an
ML-DSA-65 signature.

---

## D54. A rotated tunnel secret stays valid for a grace, 24 hours by default, one at a time

**Status:** adopted (tunnel-keys); changes the behaviour of `rotate_secret`

**Context.** `rotate_secret` cut every connector off as the new secret
reached each edge, so a rotation meant an outage for every connector that
had not been restarted with the new secret first.

**Decision.** The replaced secret stays valid until an absolute time:
`grace` after the request, 24h by default, 168h at most; `0s` revokes it at
once. Edges enforce the end by their own clock plus a minute, and check
live connections at each ping. The compiler drops an expired secret from
whatever is published next. A second rotation with a grace during one is
refused (409 `grace_active`); one with `0s` revokes both.

**Alternatives considered.**
- Keep revoking at once unless a grace is asked for. Not chosen: the
  default should be the rotation that cuts nobody off, and the leak case an
  explicit `0s`.
- Chain rotations (the oldest is dropped). Rejected: a second call would
  silently cut off connectors that had not moved yet.
- End the grace with a revision published at that moment. Not done: edges
  end it by themselves, and a revision would add rollouts nobody asked for.

**Consequences.** Scripts that rotate because of a leak must send
`{"grace":"0s"}`. The grace counts from the request, so a short one can end
before the rollout reached the last edge (`grace_too_short` warns). An edge
with a slow clock accepts the secret longer. The first revision after the
end leaves the secret out. The rollout does not count that as a change
(`withoutEndedGraces`), so an ACME challenge, a purge or a revert in that
revision keeps its lane.

---

## D55. A connector with a key never falls back to the secret after a refusal

**Status:** adopted (tunnel-keys)

**Context.** During a migration a connector can hold a key and the secret.
The first design fell back to the secret when an edge refused the key.

**Decision.** The secret is sent only to an edge that negotiates
`platform-tunnel/1`, that is, one that cannot speak v2. An edge that speaks
v2 and refuses the key gets nothing more; the connector logs an ERROR that
says what to check and how to use the secret (restart without `-key-file`).
If an edge that spoke v2 before negotiates v1, the connector sends the
secret but logs an ERROR.

**Alternatives considered.**
- Fall back after `authentication failed`. Changed in review: any edge
  could collect the secret by refusing the key, which is what keys are
  meant to prevent, and a deleted key would keep working through the
  secret.
- Never send the secret from a connector that has a key. Rejected: in a
  mixed fleet the connector would lose every older edge.

**Consequences.** The order of a migration matters: a connector restarted
with a key before its edge knows it is refused there until the config
arrives, although it holds a valid secret. While `-secret-file` is given,
the holder of an edge certificate can still ask for the secret by posing as
an older edge, so remove it once the fleet is upgraded.

---

## D56. After another build ran, tunnels are published again; the rollout state file says when

**Status:** adopted (tunnel-keys)

**Context.** After a rollback, the older control plane publishes tunnels
without the extension line. When the newer build returns it compiles the
same store revision with the lines, but edges never fetch a revision they
already run, so connectors with keys stay refused with nothing to show it.

**Decision.** The rollout state file records which generation of config
content the build that compiled the running configs writes (`compiler`, 1).
An older build drops the member when it rewrites the file. When it is
missing or lower at start, each tunnel whose entry has an extension,
unless the saved latest config already carries it, is written again,
unchanged, in one new revision, before the first publish.

**Alternatives considered.**
- Tell the operator to make a write. Kept only for the case in which that
  revision cannot be stored: nothing would remind them.
- Republish the same revision with new content. Rejected: edges identify a
  config by epoch and revision.
- Do the same for every kind of object, `-zone-hsts` included. Not done: a
  changed flag should not roll out by a restart alone.

**Consequences.** Roll forward needs no manual step; it is one ordinary
rollout, and the versions of those tunnels advance once (one 412 for an
older `If-Match`). A later feature that adds content raises the number.

---

## D57. One clock per edge, and the rollout names its signature algorithms

**Status:** adopted (followups); completes D47 and D42

**Context.** D47 corrects an edge's clock from the send time in its
reports, but the source stamped that time with the system clock even when
the edge ran on a given one (`edge.Options.Now`), so a skewed edge could
not be tested end to end. And `GET /config/rollout` listed signing key IDs
without their algorithms, which D42 left to the start log.

**Decision.** `configsync.HTTPSourceOptions.Now` takes the edge's clock,
and `assemble` passes it on; the send time, the last contact behind `stale`
and the pause after a 404 use it. The rollout answers gain
`signing_key_algs`, in the order of `signing_keys`, which stays as it was.

**Alternatives considered.**
- Change `signing_keys` to `id(alg)` as in the log. Rejected: it breaks
  clients that compare IDs.

**Consequences.** `TestAnalyticsSkewedEdgeWholeClock` covers an edge whose
whole clock is off. With the default clock nothing changes. Long-poll
spacing and network deadlines still use elapsed time.

---

## D58. The crypto report is read-only, and classical signatures do not raise its status

**Status:** adopted (crypto-report)

**Context.** Keys and algorithms are spread over flags, files, the store
and the edges. Moving to post-quantum algorithms, and noticing what
expires, needs one list.

**Decision.** One builder makes the inventory for `GET /crypto` and for
`platform control -crypto-report`, which works without a running control
plane, writes nothing and exits 1 when an item is `bad`. `status` says
what needs an operator (expiry, broken or untrusted state, plaintext
links). `quantum` classifies the algorithm: a classical signature or
certificate does not raise the status, a classical key exchange on the
platform's own links is `warn`, since they all offer a hybrid.
Any global read token may read it, but the items on admin, node, join and
shared edge tokens and the file paths are for admins.

**Alternatives considered.**
- Mark classical algorithms `warn`. Rejected: certificates and most
  signatures are classical today and the platform cannot change that alone,
  so the report would always be yellow and real warnings lost in it.
- Admin only. Rejected: auditors and monitoring would need the most
  powerful token for data that holds no secret.

**Consequences.** A cron job can alert on the exit code. It is an
inventory of what the control plane knows, not an audit: `notes` says what
the caller's role or the offline mode left out, and for one live window
after a start that edges may be missing. It cannot tell which algorithms
edges require, since they do not report that. A new kind of key has to be
added to the builder by hand.

---

## D59. A revision number never stands for two contents

**Status:** adopted (review of the platform parameter warning)

**Context.** What a revision compiles to depends on the store, on the
flags that go into the config, and on the build. An edge never fetches a
number again that it runs. A control plane that restarted with a changed
flag while the latest revision was still rolling out compiled that number
again with other content: the edges that ran it kept the old content for
good, the rollout completed as if they had the new one, and that content
was saved as stable, so later changes were compared with something no edge
ran. Nothing warned.

**Decision.** The rollout state file also records the last revision
proposed after the stable one: its number, content digest and compile time.
At start the control plane compiles that revision again as of that time.
If the digest differs, or if nothing says how the revision was compiled (no
usable state file, or one that an older build wrote during a rollout), it
takes a new revision by writing the system item `recompiled`, which nothing
but later starts read. The new content takes the way of any change: it is
staged, and held after a halt or by the guard. When most edges run the
renumbered revision, its content is not known; the guard then compares
with the last saved stable config and with this process's own compile of
the same data, because the first shows what a flag or a build changed and
the second what was written since. If they report other content for it than
this process compiles, and the file does not tell of theirs, the new one
waits for an approval. A stable latest revision whose config is saved is
left alone: a changed flag still waits for the next write (§2).
A state file that a start cannot use is set aside, so that a later start
does not trust it again after others were published.

A store restored from a backup breaks the rule from the other side: it
counts again through numbers that edges know with other content. The store
skips every number that the state file or an edge names beyond its latest,
whether the edge runs, rejected or reverted it, and does so before it
decides what is stable. Edges report the digest of what they run, so that
one which was away, or which no file tells of, is found when it reports.
What the store holds then is compared with the saved config if the edges
run that, and waits for an approval otherwise: the control plane's own
compile of the restored data says nothing about what the edges run.
What reports can cause is bounded: one turn per edge and process, a widening
wait between turns, and a limit on how far one may move the store (§6e).

**Alternatives considered.**
- Always take a new revision when the latest one is not stable. Rejected:
  every restart during a rollout would start it again.
- Only warn, and ask for a write, when nothing says how the revision was
  compiled. Rejected after trying it: the warning has to outlive restarts,
  and the write it asks for was compared with this control plane's own
  compile, so a changed flag reached every edge without a bake.
- Keep serving the recorded content. Rejected: the file would have to hold
  a second whole config, and a halted revision would come back.
- Let edges fetch the same number when its digest differs. Rejected: older
  edges would not do it, and a revision number would name two contents in
  every log and report.
- Give a restored store a new epoch. Rejected: every edge would then run a
  revision of another epoch, which completes at once instead of in stages.
- Hold a restored store until an operator approves. Rejected after two
  reviews: the hold had to outlive restarts and writes, and each way around
  it left edges on the undone change with a status that said complete.
- Believe every report at any time. Rejected after a review: one edge that
  named a higher number in each report kept the store writing and every
  edge waiting for the stable revision.

**Consequences.** A flag changed during a rollout costs one revision, and so
does a start without a usable state file, whose rollout then takes the
stages of a change although often nothing changed. That one starts without
an approval only if most edges report what this start compiles: a lost file
together with a changed flag or build, or with a purge or grace that ended
since, looks the same as a restored store. Meanwhile an edge that runs
nothing (new, or wiped) waits for its stage, and a halt cannot take an edge
back: it keeps the candidate until a later revision is approved. A restored
store costs one revision, and an approval and mostly a second revision if
the state file is lost or was restored with it. Whoever holds an edge token
can make the store take spare revisions of unchanged data: in the long run
one an hour, and one with each write. They reach every edge at once, as a
new number of what it runs. For the same reason a candidate that waits for
an approval can get a new number with each write meanwhile, and one approval
an hour can be refused. Two
edges that claim other content under the stable number make every revision
take the stages of the normal lane while they do.

Not covered:
- Edges from before `applied_digest`, if the store has counted up to their
  number again when they report: they were away while the store was
  restored, or the state file is lost and the lane is immediate, which
  publishes before any edge reports. They keep the undone content until the
  next write.
- The same edges, if the control plane starts again or something is written
  between the restore and the approval, while the state file is lost or came
  back with the backup. The restored data then rolls out in stages without an
  approval, compared only with this control plane's own compile.
- A store that already stands exactly at the state file's stable number when
  the control plane starts, because something else wrote to it after the
  restore. It is taken for that revision; `platform parameters:` warns, and
  the next write corrects the edges.
- A store that stands exactly at a number that an edge rejected or reverted,
  with a state file that does not tell of it. The rollout halts with the
  edge's old reason. The next write takes a new number, but waits for an
  approval, as every change after a halt does.
- If an edge with other content under the candidate's number is the canary,
  that stage proves nothing about the candidate; the later stages do.

---

## D60. An edge ignores settings it does not know, and refuses only the zones that cannot do without one

**Status:** adopted; replaces "upgrade every edge first" (D28), extension
lines for new data (D49) and the opt-in flag (D50) for edges from this
version on

**Context.** An edge used to compute the digest of a config from the
settings it knows. One setting it did not know therefore made it refuse the
whole config, for every tenant, keep its last good one, and halt every
rollout. Nothing told the operator which edges were too old. So every new
setting needed one of three workarounds: a warning in the README (private
origin CAs, D28), data hidden in a string field (tunnel keys, D49), or a
flag that stays off until somebody is sure (HSTS, D50). Most planned
features add settings.

**Decision.**
1. **The digest covers what was received.** An edge accepts a config if its
   digest matches either the settings the edge knows or the bytes it
   received. In the second case it runs what it knows and keeps the
   received content whole, so the saved config, its digest and its
   signatures stay valid. A setting that no digest covers is dropped and
   never used. Nothing else about trust changes: whatever is in a signed
   config was signed.
2. **Every new setting has a recorded decision** for the edges that do not
   know it: *ignore* (with the reason why that is safe), *requires*, or
   *schema*. A test fails until the decision is written down, for a new
   member of the config and for a new value of an old one (ARCHITECTURE §4).
3. ***requires* works per zone and per service.** The control plane writes
   into a zone what an edge must have to serve it (`Zone.Requires`). A name
   that starts with `dns:` concerns the zone's DNS answers: an edge that
   lacks it answers REFUSED to every DNS query for the zone, and HTTP goes
   on. Any other name concerns HTTP and HTTPS: the edge answers 503
   `edge_too_old` for the zone's hosts, and DNS goes on. A setting that
   concerns both needs a name of each kind. The edge serves all other zones
   and applies the config, so certificates, purges and other tenants'
   changes go on. Neither answer is a fault: the rollout gate counts the 503
   answers as requests and not as errors, and the watchdog ignores both.
4. ***schema* is for what belongs to no zone.** A config is written with the
   lowest schema it needs, so a higher one reaches only fleets that use the
   setting. One connected edge that is too old halts the rollout, and the
   other edges go back, so until it is upgraded the setting is in force
   nowhere and no tenant's change goes out. A setting for the whole platform
   that older edges must not serve without is a *requires* on every zone.
5. **Edges say what they leave out:** `max_schema`, `ignored_settings` and
   `unmet_requirements` in their reports, and one line for each in `GET
   /config/status`. Any connected edge that refused a config is named with
   its reason and what to do.
6. **The upgrade order is edges first, control plane last.**
7. `-zone-hsts` is on by default. The flag stays for operators whose fleet
   has edges without HSTS support, or who do not want HSTS sent.

**Alternatives considered.**
- *Leave edges that are too old out of the rollout.* Rejected. The rollout
  would look complete while such an edge serves every tenant from an old
  config: withdrawn access still works there and certificates run out. A
  stage whose edges are all too old would wait for ever, and a write that
  waits for every edge, as certificate issuance does, would fail. A halt
  that names the edge is harder to miss.
- *One list of requirements for the whole config.* Rejected. An edge that
  lacks one item would refuse the config: it would go on serving the zone
  **without** the new restriction, from its old config, and freeze every
  other tenant as well. The 503 per zone closes only what needs closing.
- *Refuse to save a setting while an old edge is connected* (409).
  Rejected. The editor of a zone cannot upgrade edges, and the answer would
  show them which edges the platform runs. It depends on which edges are
  connected at that moment, so it lets everything pass right after a start
  of the control plane, and an old edge that comes back later is not
  covered.
- *A new schema for every setting.* Rejected. Every edge without it would
  refuse the whole config, for all zones: the old behaviour, made official.
- *Strip unknown settings for each old edge* and send it a second, signed
  config. Rejected. One revision number would name two contents (D59), a
  mirror could hand the stripped one to an edge that needs the full one,
  and every config would be encoded, digested and signed once for each
  kind of edge.
- *Requirements for HTTP only.* Rejected. An edge that lacks a setting for
  DNS answers would go on answering the zone's DNS queries without it. With
  REFUSED, a resolver asks the zone's other nameservers. HTTP is not
  refused for such a setting, because the edge can serve it correctly.
- *Edges report a list of features.* Not built. Nothing would use it: the
  control plane does not decide by it, and what an edge leaves out is known
  exactly once it runs the config.

**Consequences.** A new setting needs no flag and no hiding place, and the
first edge that lacks it is named. Extension lines stay for the two
features that have them. An edge needs more memory while it reads a config
(for 50 MB, 380 to 410 MB at the peak; before, 295 to 320 MB; with settings
it does not know, 460 MB), and keeps a config with such settings twice, as
received and as read. A control
plane that is rolled back does not use a saved rollout state whose config
holds settings it does not know: it could not edit that config.

Limits:
- Edges older than this version still refuse a whole config with a setting
  they do not know. They have to be upgraded once, before the control plane
  that first sends one. `earlier_edges` names them; nothing enforces it.
- An edge that is downgraded to such a version cannot read a saved config
  with a setting it does not know, and serves nothing until the control
  plane sends one without it.
- An upgraded edge uses the settings its saved config already holds as soon
  as it starts, without a rollout stage or the watchdog.
- A new value in an old string is not ignored: each part of the edge treats
  it in its own way. The test asks for a decision, but somebody has to read
  the code to make it.
- The tests see that a decision is written, not that the compiler carries
  it out.
- DNS goes on sending visitors of the zone to the edge that answers 503.
- REFUSED answers share the DNS rate limit's error budget per client
  prefix. A large resolver network can lose queries for the zone at that
  edge, and raise `dns_rrl_active` without an attack.
- If every edge answers REFUSED for a zone, ACME dns-01 cannot succeed for
  it.
- After a release, a line of `contract.txt` or `vocabulary.txt` must never
  be removed or changed. For a line with a decision no test sees it.
- `Decode` cannot tell an answer that nobody signed from a good one before it
  has built it, which can take gigabytes. D61 checks the signatures first on
  edges with trusted keys. There only the bytes received count: a setting
  that no digest covers is a digest mismatch, not dropped.
- A zone owner who disables HSTS while the operator runs with
  `-zone-hsts=false` gets no warning that browsers keep a policy that was
  sent before.
- Turning HSTS on by default sends stored settings with the first write
  after the upgrade, which can be the control plane's own. The warning at
  the start may come only seconds before.

Revisit if a feature needs the control plane to know before a write which
edges support it, or if DNS should steer a zone's visitors away from edges
that lack what it needs.

---

## D61. An edge with trusted keys checks an answer's signatures before it decodes it

**Status:** adopted; closes a limit of D60

**Context.** An edge decoded what its control URL answered and checked the
signatures after that. Decoded JSON takes far more memory than its text, and
gzip hides the text: 12 KB that nobody signed cost an edge 3 GB or more. So
whoever answers in place of the control plane, a mirror for example, could
not change a config, but could stop edges with one small answer, and the
signatures did not help. The worst of 28 forms of such answers took an edge
to 4.1 GB. Four more things came to light:
- an edge counted a config as fetched although it had refused it for its
  signatures. One unsigned answer that named the next revision made the edge
  miss the genuine config of that number;
- an edge can report only what a refused config claims to be. One unsigned
  answer to any edge could halt a rollout if it named the rolling or the next
  revision, and make certificate orders fail if it named a later one;
- net/http accepts 10 MiB of response headers and quotes parts of them in
  errors. With 40 requests at once, a direct origin with such headers took an
  edge over the 5 GB that it was allowed in the test;
- Go's HTTP client logs some of what a peer sends by itself, one line for
  each HTTP/2 frame it does not know: hundreds of MB of log in seconds.

**Decision.**
1. **Check first, in constant memory.** An edge with trusted keys hashes the
   answer while it arrives and compares the digest, then checks the
   signatures. It keeps only the bytes as they were sent. It decodes them
   only if the policy of D31 and D35 is satisfied (`VerifyReceived`,
   ARCHITECTURE §6j).
2. **The form of the encoding is part of the contract with edges in use.**
   The check reads bytes, not JSON: compact JSON, first `schema`, `epoch`,
   `rev`, `digest` and `generated`, last `signatures`. The control plane has
   always written this form. A test fails when it changes. A new form needs
   a new schema.
3. **At most 256 MiB for one answer, as sent.** The control plane publishes
   at most 256 MiB before compression by default, so every such config fits.
4. **An answer that fails the check decides nothing about what the edge asks
   for next.** The edge reports the refusal at once and asks for the same
   config again after a pause, which grows from 1s to 30s and starts again
   only after a config that the edge takes for loading. If such an answer
   names a revision that the edge runs or has reverted, or has the content of
   its last good one, it is not reported as a refusal. If it only claimed to
   be a later revision, the report is dropped when the edge takes its next
   genuine config.
5. **The control plane counts a refusal only of a revision that it has served
   the edge** since it started. Any other refusal is shown, but it halts no
   rollout and fails no wait. A genuine one among them, for example from
   before a restart, halts the rollout by the apply timeout instead of at
   once. An edge of an earlier build counts a claimed revision as fetched; it
   is served what it runs once more, so that it asks for the genuine one
   (ARCHITECTURE §6e, steps 6 and 7).
6. **Limits for what a peer can send around it:** 64 KiB of response headers
   and HTTP/2 frames of 16 KiB on the control link, 128 KiB of response
   headers from direct origins, short error texts in log lines, and lines
   that Go's HTTP client writes itself at debug level only.

Nothing changes on the wire, and there is no new upgrade order: an upgraded
edge is protected with every control plane in use, and point 5 holds for
edges of every build.

**Alternatives considered.**
- *Limit the size after decompression, the compression ratio, or the number
  of JSON elements.* Rejected. The memory that decoding takes depends on
  what the text says, not on its size. A genuine config with the same rules
  in every zone compresses 98 to 1, so a limit on the ratio would have to be
  about 200 to 1, and 515 KB could still take 113 MB. Any such number can
  refuse a genuine config later, and none bounds the CPU time: 16 MiB of
  empty compressed blocks cost 12.4s.
- *Check a signature of the envelope* (epoch, revision, digest) before
  decoding. Rejected. A mirror has genuine envelopes and can put any content
  behind one. The digest of the received bytes has to match first.
- *A signature in a response header or in front of the config.* Not done. It
  needs a new control plane first, and an edge would stay unprotected for as
  long as it accepts the old form.
- *Accept any white space and order of the members, as `Decode` does.*
  Rejected. The digest covers the exact bytes, so another form could only be
  checked after decoding.
- *Try every place that could be the start of the signatures.* Rejected. An
  answer of 2.7 KB cost about a minute of CPU time. Only the last place is
  tried.
- *Go on counting a refused config as fetched*, which saves the repeated
  download. Rejected, see the context.
- *Restart the pause after an empty answer.* Rejected. A host that sends a
  hostile and an empty answer in turn would keep the pause below 1s, and
  each check costs CPU time.
- *Count a refusal if its revision was published when the report arrived.*
  Rejected. Most edges are served a candidate only minutes after it is
  published, and an edge that somebody else answers often cannot report
  before that is over. In both cases a claim would still halt the rollout.
- *Believe every refusal after a restart*, as the process before may have
  served the revision. Rejected. An edge of an earlier build goes on
  reporting a claim after it has taken the genuine revision, so a restart
  would halt a good rollout. The other side costs only time: a genuine
  refusal from before the restart halts by the apply timeout.
- *A limit of 128 or 512 MiB.* Rejected. The first refuses configs that a
  control plane may publish by default. The second lets every hostile answer
  take twice the memory, for configs that only a raised limit allows.
- *An option of the HTTP source instead of the policy that `edge.New` hands
  to it.* Rejected. A caller who forgets it has no protection and no sign of
  that.

**Consequences.** The six worst answers take an edge to 24 to 31 MB instead
of 3.1 to 4.1 GB; an idle edge uses 20 to 25 MB. Large answers cost one and a half to
four times their size, and some more than before: 250 MiB of compressed
blocks that hold nothing took 23 MiB and now take 441 MiB, because the edge
keeps the bytes until it has checked them. A good config takes 10 to 50 ms
longer for 5 MB, and at most 0.4s longer for 50 MB; the peak memory is the
same. An edge whose keys do not fit the control plane's downloads the config
again after each pause, and `edge_rejects_total` grows; in return it takes
the config by itself once that is signed with a key it trusts. A mirror or
proxy must pass the config on byte for byte (compressed or not).

Limits:
- An edge without trusted keys decodes whatever its control URL answers.
- Config files are decoded first (`-config-file`, `check-config`, the
  last-known-good file). A small file from an untrusted place can take
  gigabytes.
- An answer still costs up to four times its size in memory, at most about
  650 MiB for a moment (estimate), and CPU time: up to 45s of one CPU for one
  answer, about 70 % of one CPU over time (estimate).
- With a raised `-max-config-bytes`, a config with very many certificates can
  be larger than 256 MiB as sent. Edges with trusted keys refuse it, and the
  control plane does not warn.
- A host in the control plane's place can withhold configs, and replay
  genuine ones. The health feed is not signed.
- Such a host can still halt a rollout that has reached the edge: by
  withholding the revision, by an unsigned answer that claims to be the
  revision once the edge has been served it, or by an answer that names no
  revision. The last two cannot be told from a genuine refusal.
- A config that is cut on its way counts as refused if HTTP does not show the
  cut (a proxy that sends no length). That halts the rollout, as before.
- An origin that needs more than 128 KiB of response headers gets a 502.
- At debug level nothing bounds the lines that Go's HTTP client writes.

Revisit if configs come near 256 MiB as sent, if cut configs halt rollouts
in practice (an edge could ask again before it reports one that ends too
early), or when unsigned configs are no longer accepted by default.
