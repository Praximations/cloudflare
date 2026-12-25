# Capability map: what to build together, independently, or after research

## Definitions

- **Together**
  - Runs inside the edge data-plane process.
  - Is configured only through the snapshot pipeline.
  - Shares the request pipeline and the fail-static failure domain.
  - Is designed jointly through shared contracts: policy IR, signals and decision trace.
  - An outage of anything upstream changes only how stale its config is, never whether it serves.
- **Independent**
  - Has its own service and its own failure domain.
  - Is reached only through a minimal, versioned contract.
  - Is never called synchronously on the request path for non-compute traffic.
- **Needs research**
  - The decision is deferred until a prototype has been tested against a falsifiable hypothesis with kill criteria. The hypotheses are listed in opportunities O0-O17.

Many capabilities split across categories. Each row gives the primary decision and then the split.

**Already built, for reference.** Zones, authoritative DNS, reverse proxy, traffic routing and TLS certificate selection are all **Together**. They form the tier T0 core.

---

## 1. Decision table

| # | Capability | Decision | What sits where | Contract(s) | Default failure behaviour |
|---|---|---|---|---|---|
| 1 | Caching / CDN | **Together**; tier topology needs research (O12) | The cache stage sits between router and dispatch. Cache-key specs, TTL policy and purge generations are carried in the snapshot. | C1 manifest, C6 policy IR (cache phase) | If the cache module fails, bypass to origin under per-origin concurrency caps (fail-open with origin protection). |
| 2 | Load balancing | **Together**; XDP L4 needs research (O11) | L7 origin selection lives in the proxy. Pools and strategies (including Maglev) are in the snapshot. Per-tenant fill and egress budgets apply (2025-08 lesson). | C1, C2 status | If all origins are unhealthy, fail open to the whole pool, or serve stale from cache. Declared per pool. |
| 3 | Traffic management (routes, origin rules, redirects, header transforms, per-route geo pools) | **Together** | These run as phases of the one policy pipeline, not as separate rule products. | C6 | Fail-stale (previous ruleset). Evaluation errors use the tenant-declared mode. |
| 4 | Health monitoring | **Together** for local probing; **Independent** for global aggregation | Each edge owns active and passive checks for its own LB (observed state). An aggregator builds the cross-PoP view; it is asynchronous and advisory. | C2 status, C4 bounded feeds | A stale feed is ignored (fail open). Health data can never remove more than a bounded share of capacity. |
| 5 | Failover | **Together** | Origin failover is local, driven by local health. PoP failover happens inside authoritative DNS, which consumes the bounded health feed. Floors apply: answers never go below k PoPs and are never empty. | C4 | If every target looks down, answer with the full set (fail open). |
| 6 | WAF | **Together** | Runs as a policy IR phase; matching is RE2-only and cost-bounded. Managed rulesets are generated artifacts and go through O2 diff guards and staged rollout. | C6, C1 | Fail-stale on bad updates. A runtime evaluator error is fail-open by default, alerted and traced; fail-closed is a per-tenant opt-in. |
| 7 | Rate limiting | **Together** for local counters; **needs research** for global accuracy (O14) | Local counters and sketches live per edge. Counter-key schema stays stable across N and N-1 versions. | C6, C5 | If counters fail, rate limiting fails open, alerted. A tenant may opt in to fail-closed. |
| 8 | Bot protection | Split: **Together** for runtime scoring; **Independent** for the model and feature pipeline; **needs research** on scoring method | The edge module emits a `bot.score` signal with an explicit `unknown` value, and rules decide. Training and feature generation run offline and ship as artifacts through the snapshot with diff guards (Nov 18 lesson). | C7 signals, C1, C5 | The score becomes `unknown`. This module never returns 5xx. |
| 9 | Access control | Split: **Together** for verification; **Independent** for login and IdP federation; Cedar evaluation is an experiment | Edges verify JWT or mTLS locally. JWKS and policies come from the snapshot, with make-before-break key rotation. There is never a per-request KV or IdP call (Jun 2025 lesson). | C7, C9, C6 | If the auth service is down, only new logins fail; existing tokens work until they expire. Policy evaluation fails closed (secure default, tenant-visible). |
| 10 | Secure tunnels | Split: **Together** for termination and dispatch; **Independent** for the connector; **needs research** on cross-edge connector location | `tunnel:<id>` origins are dispatched over multiplexed HTTP/2 (v1) or QUIC (v2) behind one stream interface. Connectors are outbound-only and attach to at least 2 edges in different cells or providers. | C10 tunnel protocol, C4 (locator feed), C3 identity | If the connector on this edge is lost, use another attached edge. Never wait for the CP. |
| 11 | Traffic monitoring | Split: **Together** for per-edge collection; **Independent** for aggregation | The edge collects metrics, sketches, sampled logs and decision traces. Telemetry never blocks requests: on backpressure it drops records and counts the drops. | C5 | Drop telemetry, never traffic. |
| 12 | Node management | **Independent** | A CP-side registry, enrollment (built with join tokens and bearer node tokens rather than a CA; see C3 as built) and drain flags. Drain is a desired-state flag in the snapshot. | C3 identity, C2 status, C1 | An expired identity blocks config fetch and reporting, never serving. |
| 13 | Config sync | **Independent** (the spine) | Compiler, rollout controller (cohorts and gates), signer and mirrors make up their own failure domain. | C1, C2 | Edges keep LKG indefinitely, with `max_stale` alarms. |
| 14 | Traffic distribution (across providers, PoPs and nodes) | Split: **Together** for computing DNS-steering answers; **needs research** on the RUM map, regional anycast and intra-PoP L4 | Steering answers are computed in edge DNS from the snapshot plus bounded feeds. Anycast is used only where providers allow BYOIP and BGP. | C1, C4 | Answer-set floors apply. A stale feed (5m) is ignored: every address is answered (fail open). |
| 15 | Scaling | **Independent**; automated capacity policy **needs research** | A fleet orchestrator with provider adapters (create, destroy, list, region, cost). Scale-out means enrolling a node and fetching the manifest. Snapshot-size scaling is handled by O4. | C11 provider adapter, C3 | If scaling fails, the existing fleet keeps serving; there is no request-path impact. |
| 16 | Failure recovery | Split: **Together** at the edge; **Independent** at the CP and fleet | At the edge: LKG, watchdog-driven revert, per-module fail policy and process supervision. At the CP and fleet: multi-provider CP, DR drills, and break-glass tools that do not depend on the products they manage. | C1, C2 | Revert to LKG is the only global fast path. |
| 17 | Edge compute | **Needs research** (O15); when built, an **Independent** process | A sandbox host process attached to the proxy over local IPC. Code is delivered as content-addressed chunks through config sync with progressive rollout. | C8 compute ABI, C1 | If the sandbox fails, only that tenant's compute routes fail, with a declared per-route fallback. The proxy is unaffected. |
| 18 | Serverless (deployments, versions, bindings, longer-running jobs) | **Needs research**; **Independent** product layer | Built on the C8 ABI plus the storage and queue contracts. Long work runs off the request path. | C8, C9, C1 | Not on the request path for non-compute traffic. |
| 19 | Distributed storage | **Independent**; **needs research** on engine and strong consistency (O16) | An S3 subset plus KV with the consistency level in the API. Raft-per-range is the research path. Avoid MinIO; evaluate Garage, noting its AGPLv3 licence. | C9 | Compute must handle storage being unavailable explicitly. Edges never depend on it for non-compute traffic. |
| 20 | Queues | **Independent**; **needs research** on engine | At-least-once delivery, explicit ack, idempotency keys and a dead-letter queue. NATS JetStream is never authoritative, because the Jepsen issues remain open. | C9 | Producers buffer locally with bounds and fail visibly. |
| 21 | Network analytics | **Independent** | An asynchronous pipeline that is lossy by design: multi-resolution sampling, sketches, and a ClickHouse-like store. It may influence the data plane only through the snapshot pipeline with diff guards (Nov 18 lesson). | C5 | If the pipeline is down, telemetry is lost and serving is unaffected. |
| 22 | Automation (API, Terraform, workflows) | **Independent** | Works only through the CP API and the snapshot pipeline. Guardrails: explicit selectors, dry-run diffs, change budgets, two-person approval for disabling a product (O9; built except two-person approval, see C12 as built). Terraform resources are hand-modelled with stable diffs (Terraform v5 lesson). | C12 automation API | Changes beyond budget are held, never applied implicitly. |

**Count.** Of the 22 capabilities:

- **Together, primary:** 12. These are caching, load balancing, traffic management, health monitoring, failover, WAF, rate limiting, bot protection, access control, secure tunnels, traffic monitoring and traffic distribution. Each has the Independent or research splits shown in its row.
- **Independent, primary:** 7. These are node management, config sync, scaling, distributed storage, queues, network analytics and automation.
- **Mixed:** 1. Failure recovery is split between the edge and the CP.
- **Needs research, primary:** 2. These are edge compute and serverless.

---

## 2. Why these boundaries (evidence)

**The request path must stay in one fail-static domain.** Cloudflare's worst cross-product outage came from a request-path dependency on a general-purpose store:

- On 2025-06-12, Workers KV failed, and Access, WARP, Gateway and others failed with it.
- 90.22% of KV requests failed for 2 h 28 m ([post-mortem](https://blog.cloudflare.com/cloudflare-service-outage-june-12-2025/)).

**Analytics must not silently feed the data plane.** On Nov 18 2025, a ClickHouse permissions change produced a doubled bot feature file. The proxy then failed fleet-wide ([post-mortem](https://blog.cloudflare.com/18-november-2025-outage/)).

**Couplings elsewhere had visible costs:**

| Provider | Coupling | Cost |
|---|---|---|
| Fly.io | Volumes tied to a host and not replicated | Data loss when a host dies ([docs](https://fly.io/docs/volumes/overview)) |
| Deno Deploy | KV and queues tied to the platform | Classic shut down on 2026-07-20; KV was not migrated automatically and queues were unsupported ([migration guide](https://docs.deno.com/deploy/migration_guide/)) |
| AWS | Lambda@Edge functions anchored in us-east-1 ([docs](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/lambda-at-edge-function-restrictions.html)) | Exposed to that region's outages, e.g. the 2025-10-19/20 DynamoDB DNS incident ([AWS](https://aws.amazon.com/message/101925); duration of about 14.5 h not re-verified) |
| Vercel | Moved first-party KV and Postgres to marketplace partners connected by a contract ([Vercel](https://vercel.com/docs/marketplace-storage)) | Evidence that loose coupling through a contract is sustainable |

**Observed-state feeds are the hard middle ground.**

- Cross-PoP health, tunnel connector location and RUM latency maps change too fast for progressive rollout.
- A wrong feed can still withdraw capacity globally. On Jul 14 2025, a topology reduced to one offline location withdrew 1.1.1.1 everywhere.
- **Decision:** these feeds travel on a separate fast channel, but every consumer enforces floors, rate limits on removals, and `max_stale`.
- This is the contract C4 below.

---

## 3. Minimal contracts between groups

Freeze these early. Each one is versioned and is plain data.

| ID | Contract | Minimal fields | Between |
|---|---|---|---|
| C1 | **Snapshot manifest** | schema version; revision; content-addressed chunk list (hash, type, size); signatures (TUF-style roles, expiry, monotonic version); cohort/wave target; per-artifact `max_stale` and embedded expiries; per-module fail policy | Config sync ↔ every Together capability |
| C2 | **Edge status report** | node ID; applied revision per artifact; gate metrics (5xx, panics/recovers, CPU, p99, per-module error counters); saturation; LKG age | Edge → rollout controller, health aggregation, fleet |
| C3 | **Node identity** | one-time join token → CSR → short-lived certificate from the CP CA (SPIRE uses a 1 h default X.509 SVID TTL as reference); rotation; *expiry blocks fetch and report only* | Node management ↔ edges, tunnels |
| C4 | **Bounded observed-state feed** | feed type (PoP health, tunnel locator, RUM map); sequence number; timestamp; `max_stale`; consumer-enforced floors (minimum answer set, maximum % removed per interval) | Health aggregation and steering ↔ edge DNS and proxy |
| C5 | **Telemetry event and sketch schema** | append-only events; **sample rate on every record**; decision-trace record; mergeable sketch encodings (count-min, HLL); drop counters | Edge → analytics, rate-limit research |
| C6 | **Policy IR** | typed field schema; phases; actions (terminating or not); cost class and static bound per rule and phase; rule IDs; trace emission rules | CP validator ↔ edge evaluators (WAF, rate limit, traffic management, cache, access) |
| C7 | **Signals** | module outputs (bot score, identity claims, threat lists) with an explicit `unknown` value and a confidence; rules decide, modules only signal | Bot, access and future modules ↔ policy pipeline |
| C8 | **Compute ABI** | WIT world shaped like `wasi:http/proxy`; explicit host capabilities; CPU and memory limits per tenant | Proxy ↔ compute host ↔ serverless |
| C9 | **Storage and queue APIs** | S3 subset; KV get/put with explicit `consistency` (eventual or linearizable); queue at-least-once with ack, idempotency key and dead-letter queue (DLQ) | Compute and serverless ↔ storage and queues |
| C10 | **Tunnel protocol** | connector identity (C3); multiplexed stream interface over HTTP/2 or QUIC; attach to at least 2 edges in distinct cells | Connector ↔ edge |
| C11 | **Provider adapter** | create, destroy and list nodes; region; capacity; cost; BGP/BYOIP capability flags | Scaling and fleet ↔ infrastructure providers |
| C12 | **Automation API semantics** | explicit selectors (empty never means "all"); dry-run diff with blast-radius preview; change budgets; approval tokens | Users, Terraform and workflows ↔ CP |

### As built (status at this revision)

The table above is the plan. Where the code differs, the code is what the
platform does (`docs/ARCHITECTURE.md` describes it); these notes say how.

| ID | Built | Differs from the plan |
|---|---|---|
| C1 | One signed JSON config per revision, in a fixed form that edges with trusted keys check before they decode it (DECISIONS D61): schema version, epoch, revision, digest, signatures (at most 8; ed25519 and, optionally next to it, post-quantum ML-DSA-65 (`mldsa65`, DECISIONS D42); a valid one needed for every required algorithm, `-require-sig-alg`, `ed25519` by default, while trusted but not required algorithms are checked and reported only, DECISIONS D35, which supersedes D31's rule), `max_stale`, every section the edge consumes. Data that older edges must not trip over travels as extension lines inside string fields they already decode (`challenge-keys/1`, `tunnel-auth/1`; DECISIONS D49) | An edge ignores a field its build does not know and reports it; a zone can name what an edge must have (`requires`), and an edge without it refuses one service of that zone only: its HTTP requests with 503 `edge_too_old`, or its DNS queries with REFUSED (DECISIONS D60). Edges built before that reject the whole config (digest mismatch), so they need one upgrade before the first new field. There is no capability negotiation: edges report what they leave out, not what they support. No content-addressed chunks yet; cohort targeting is done by the control plane's Hub (`Target`), not carried in the snapshot; no TUF roles or expiry; unsigned configs still accepted (alarm `unsigned_config`); signing keys come only from files (no KMS or HSM); config authenticity is post-quantum only on edges that require `mldsa65` |
| C2 | `configsync.Status`: applied and rejected versions with the error, gate counters since the applied revision (requests, 5xx, edge errors, panics), alarms, watchdog reverts, unhealthy origins, connected tunnels and, per tunnel, its connections by credential (`tunnel_auth`), the newest schema the edge reads (`max_schema`), what it leaves out of the config (`ignored_settings`) and what zones need and it lacks (`unmet_requirements`), the telemetry summary, `summary_dropped` | One applied revision for the whole config, not one per artifact; no CPU, p99 or saturation fields (CPU is in the edge's metrics) |
| C3 | Join token (single use by default; `max_uses` up to 1000, with a TTL); the node gets a bearer token (32 random bytes, 720h), rotated at half-life with a grace window bound to a request ID (DECISIONS D16); expiry blocks fetch and report only | Bearer tokens over TLS instead of a CSR and short-lived certificates from a CP CA |
| C4 | One feed type (node health: the nodes the control plane does not see as live), with epoch, sequence, `max_stale` (5m) and a heartbeat; edges enforce floors | Floors are per answer (at most 50% removed, at least 2 kept, all-down ignored); the per-interval cap is on the control plane, which adds at most 34% of the steered nodes (at least one) to the down list per minute |
| C5 | Per-interval summaries (per-zone counts by status, cache result and decision; top hosts, paths and client IPs; an HLL of visitors) with their sample rate; request-log records (every terminating decision and edge error, plus a 1% sample) carry their sample rate and decisions; drops counted (`dropped`, `summary_dropped`, `hub_evicted`, `gaps`; the Hub queues summaries from the control plane's start, within its bounds, and a summary dropped there carries `dropped` and `dropped_since` to the next one, DECISIONS D34); summaries numbered per edge boot (`boot`, `seq`, `final`), so skipped ones count in `missing_summaries` and a boot that stops without its final summary counts as a gap (DECISIONS D39); every poll and report carries the edge's send time, so a skewed edge's summaries are filed on the control plane's clock (DECISIONS D47) | Only the summaries travel to the control plane (in status reports); there is no log pipeline; edges of older builds do not number their summaries or stamp their send time, so for them a summary lost before the collector knows the edge, and an undelivered final report, are still not counted, and their summaries stay on their own clock; a first-sight count is an estimate; the ingestion counters are on the API only; with the collector disabled the analytics API answers 404 `not_configured` (DECISIONS D48) |
| C6 | `internal/policy`: typed fields, phases, actions, static cost per rule and phase, edge budgets, rule IDs, `rulesets/test` trace | Two cost classes: tenant rules (750,000 units, equal to the edge budget) and managed rules (12M/100M), costed apart (DECISIONS D11) |
| C7 | Signals with an explicit unknown (`bot.score`, identity claims) | No confidence field |
| C8, C9 | Not built | |
| C10 | HTTP/2 multiplexed streams (net/http's own HTTP/2 on both sides, DECISIONS D43; a connection at the connector's 250-stream limit queues requests); connectors attach to several edges (`-edge`, repeatable); the edge bounds connections before authentication (1024 in all, a newcomer taking the oldest slot of the client group, IPv4 address or IPv6 /48, holding the most when it holds 2 more than the newcomer's, DECISIONS D37; 4 per address or /64, 16 per IPv6 /48; 5s to finish the handshake and hello); the key exchange is measured per connection and a post-quantum hybrid can be required on both sides (`-tunnel-kex`, connector `-kex`; DECISIONS D30) | Connectors authenticate with a per-tunnel secret (rotated with a grace, DECISIONS D54) or with a key pair registered on the tunnel, whose signature is bound to the TLS connection (ALPN `platform-tunnel/2`, D53), not with a C3 identity; no QUIC; 1024 distinct client groups each redialling one idle connection can still hold every pre-auth slot (`docs/ARCHITECTURE.md` §11); the edge still authenticates with a classical certificate, and connectors with a post-quantum signature only if their key is ML-DSA-65 |
| C11 | `fleet.Provider` (static, exec); `fleet.Plan` with guards; `GET /fleet/plan` | Dry run only: plans are not executed |
| C12 | Explicit selectors (empty never means "all"); `?dry_run=true` on rulesets and lists; `POST /config/preview` (section stats, guard and budget violations, lane); change budgets over 1h; holds approved with `POST /config/rollout/approve`; scoped, expiring admin tokens (five roles, zone allow-lists; each token file applied on its own, fail static; DECISIONS D24, D25, D32); a hash-chained audit log of every change, refusal lines bounded to 1 KiB (DECISIONS D26, D33); global lists and pools shared with zones explicitly (`zones`, `PATCH /lists/{list_id}`, `PATCH /pools/{pool_id}`), an unshared one answering as missing to zone tokens (DECISIONS D40) | Approval is an API call that needs the rollout permission (the approver or admin role): no separate approval tokens and no two-person approval yet |

### Defense status (2026-12-14)

The first wave of `modern-defenses.md` (sections 4.1, 4.3, 4.4 and 4.5)
changed these capabilities; `docs/ARCHITECTURE.md` describes the result
and §11 there lists what stays open.

| # | Capability | Change |
|---|---|---|
| 2, 4 | Load balancing, health monitoring | A pool's `origin_ca_pem` verifies its origins in `ssl_mode strict` and its verifying https health checks in every mode (DECISIONS D28). In `ssl_mode` full and strict, TLS handshake failures with an origin, other than a timeout, are 502 `origin_tls_invalid` |
| 3 | Traffic management | `X-Real-IP` and `True-Client-IP` are always set by the edge, never passed from the visitor (DECISIONS D27) |
| 10 | Secure tunnels | Pre-auth bounds, see C10 above |
| 11 | Traffic monitoring | Metrics `edge_conns_open`, `edge_conn_refused_total`, `edge_response_write_timeouts_total`, `edge_http2_errors_total` and the DNS defense counters; alarms `conn_limited:<listener>`, `dns_rrl_active`, `admin_plaintext` |
| 14 | Traffic distribution (edge DNS) | Response rate limiting per client prefix with slip, DNS cookies, a UDP in-flight bound (DECISIONS D22, D23). Budgets are per client prefix, not per victim network |
| 22 | Automation | Scoped tokens and the audit log, see C12 above |

The edge's visitor listeners, which have no row of their own, gained
per-client connection caps (512 per address or /64, 2048 per IPv6 /48,
32768 in all), HTTP/2 stream and ping limits and a 60s write-idle
timeout (DECISIONS D19-D21). Not changed: DDoS absorption. These limits
bound what one client or prefix holds or reflects; nothing absorbs a
flood that fills the link.

### Defense status (2026-12-15)

The second batch of the first wave (`modern-defenses.md` sections 4.2 and
4.6, plus two defect fixes) changed these capabilities; §6g, §6i, §6j,
§7 and §11 of `docs/ARCHITECTURE.md` describe the result.

| # | Capability | Change |
|---|---|---|
| 1, 2, 4 | Caching, load balancing, health monitoring | Origin and health-check handshakes are counted by key-exchange group (`edge_tls_handshakes_total`, paths `origin` and `probe`); measured only, never enforced |
| 10 | Secure tunnels | Tunnel key exchange measured, alarm `tunnel_kex_classical:<tunnel_id>`, hybrid-only on request; see C10 above |
| 11 | Traffic monitoring | Metrics `edge_tls_handshakes_total{path,group}` and `edge_tunnel_kex_classical_untracked_total`; alarms `pq_unavailable`, `control_link_classical`, `control_link_plaintext`, `control_kex_refused`, `tunnel_kex_classical:<tunnel_id>`, `unsigned_config`, `lkg_untrusted`; edge telemetry no longer silently loses an observation being recorded at an interval rotation (it waits up to 250ms, then marks the summary truncated and warns) |
| 13 | Config sync | Signature policy: AND across algorithms, OR within one, unknown key IDs skipped (DECISIONS D31); the control plane verifies what it signs before publishing; an untrusted last-known-good config is not served; the edge → control link can require a post-quantum hybrid (`-control-kex require`, failing static) |
| 21 | Network analytics | Summaries queued from the control plane's start (within the Hub's bounds); drops counted as gaps with partial minutes (DECISIONS D34); see C5 above |
| 22 | Automation | Admin token files fail static per file; refusal audit lines bounded; `GET /api/v1/tls`; see C12 above |

Not changed: authentication on every link stays classical (ECDSA P-256
certificates from the dev CA and ACME, operator certificates of whatever
type their files hold, typically ECDSA, RSA or Ed25519, with post-quantum
certificates untested; Ed25519 config signatures); ML-DSA signatures are
planned, not built.

### Defense status (2026-12-20)

The wave 1 follow-ups (trusting a signing key apart from requiring its
algorithm, tunnel pre-auth, numbered analytics summaries, list and pool
sharing, the rollout canary after a restart) changed these
capabilities; §6e, §6g, §6h, §6i, §6j, §7 and §11 of
`docs/ARCHITECTURE.md` describe the result.

| # | Capability | Change |
|---|---|---|
| 2, 6 | Load balancing, WAF | Global pools and lists are shared with zones explicitly; to a zone-scoped token an unshared one answers exactly as a missing one, and its refused references pin nothing (DECISIONS D40); see C12 above |
| 10 | Secure tunnels | Pre-auth slots: fair eviction by client group, 1024 by default (DECISIONS D37); mitigated, not closed; see C10 above |
| 11 | Traffic monitoring | Metrics `edge_config_sig_unverified_total{alg,reason}`, `edge_sig_algs_unsigned`, `edge_sig_algs_requirable` and the `edge_conn_refused_total` reason `preauth_evicted`; alarms `lkg_corrupt`, `sig_alg_unsigned:<alg>`, `sig_alg_requirable:<alg>`; client-side key-exchange counts only completed handshakes, and through an `https://` proxy only the target's (DECISIONS D38) |
| 13 | Config sync | Trusting a key no longer requires its algorithm: `-require-sig-alg`, AND across the required algorithms only (DECISIONS D35); an unreadable last-known-good file raises `lkg_corrupt` (D36); a rollout stage starts from a fresh view of the live edges: the canary stage goes to the canary-cohort edges that have reported, else to a stand-in until one does (D41) |
| 21 | Network analytics | Numbered summaries; `missing_summaries` and `unplaced_gaps`; a boot that stops without its final summary counts as a gap (DECISIONS D39); see C5 above |
| 22 | Automation | `PATCH` endpoints for list and pool sharing; see C12 above |

Not changed: unsigned configs are still accepted by default; only
Ed25519 is registered and the control plane cannot yet sign with a
second algorithm, so an algorithm migration has been rehearsed only with
a test algorithm (replay R8c); trust settings are read at start only.

### Defense status (2026-12-20, wave 2 start)

The start of wave 2 (`modern-defenses.md` §4.7 mldsa-sign, plus the
tunnel's move off deprecated `x/net/http2` APIs, key-exchange fixes and
analytics clock offsets) changed these capabilities; §6g, §6h, §6i, §6j,
§7 and §11 of `docs/ARCHITECTURE.md` describe the result. The "not
changed" notes above about ML-DSA and a second signing algorithm no
longer hold.

| # | Capability | Change |
|---|---|---|
| 10 | Secure tunnels | net/http's own HTTP/2 on both sides (DECISIONS D43); a connection at the connector's 250-stream limit queues requests instead of failing with 502; the connector checks HTTP/2's TLS requirements before it sends the tunnel secret; a failed handshake gives its pre-auth slot back before the client sees the refusal line or the close (a TLS alert sent inside a failing TLS handshake still reaches it first); see C10 above |
| 11 | Traffic monitoring | An enrolling edge answers on its admin address: `/readyz`, `/metrics` (`edge_enrolling`, `edge_enrollment_attempts_total`, `edge_enrollment_failures_total{class}`), `/status`, alarm `enrollment_failed:<class>` (DECISIONS D45); `edge_config_sig_unverified_total` and the `sig_alg_*` alarms can now fire, for `mldsa65` |
| 12 | Node management | Enrollment failures are classified (`kex_refused`, `certificate`, `tls`, `proxy`, `dns`, `connect`, `timeout`, `http_status`, `other`); a proxy that refuses CONNECT is a proxy failure, never a refused key exchange (DECISIONS D46) |
| 13 | Config sync | Configs can be dual-signed with Ed25519 and ML-DSA-65 and edges can require both (DECISIONS D42); the migration is rehearsed by replay R8d; `-control-kex require` applies to the control-plane hop only, so a classical `https://` proxy works (D46); the key-exchange self-test passes under every GODEBUG `tlsauth` setting (D44) |
| 21 | Network analytics | Edge send times: per-summary clock offsets, placement on the control plane's clock for edges more than 1s off, `send_times_ignored` (DECISIONS D47); a disabled collector answers 404 `not_configured` (D48); see C5 above |

Not changed: TLS authentication on every link stays classical (ML-DSA-65
protects config authenticity, not links); unsigned configs are still
accepted by default; ML-DSA-65 protects nothing on an edge until it
requires `mldsa65`; no test rehearses retiring Ed25519; trust settings
are read at start only.

### Defense status (2026-12-22, wave 2 round 2)

This round (`modern-defenses.md` §4.7 secret-rotation, tunnel-v2, hsts and
crypto-report, plus follow-ups to D42 and D47) changed these capabilities;
§4, §6c, §6d, §6g, §6k, §6l, §6m, §7 and §11 of `docs/ARCHITECTURE.md`
describe the result.

| # | Capability | Change |
|---|---|---|
| 3 | Traffic management | Per-zone HSTS: the edge owns the header of a zone with a policy; published only under `-zone-hsts`, since older edges reject the field (DECISIONS D50) |
| 8 | Bot protection | The secret behind the zones' challenge keys rotates in phases; clearances stay valid throughout on upgraded edges, and older ones challenge some visitors again (D51) |
| 10 | Secure tunnels | Connector keys (Ed25519 or ML-DSA-65) bound to the TLS connection, auth modes `secret`, `secret_or_key`, `key`, and secret rotation with a grace, 24h by default (D53, D54, D55); see C10 above |
| 11 | Traffic monitoring | Metrics `edge_tunnel_auth_total{method}`, `edge_tunnel_auth_failures_total{reason}` and `edge_tunnel_connections{auth}`; no new edge alarm; config-status warnings for a stalled or unreadable platform secret rotation, a retired key still accepted, an unresolved ACME key change, and HSTS that does not match the flag |
| 13 | Config sync | Extension lines (D49); `signing_key_algs` next to `signing_keys` in the rollout answers (D57); after a rollback and return, tunnels are published again by themselves (D56) |
| 21 | Network analytics | The edge's own clock reaches the config source, so a wholly skewed edge is tested end to end (D57) |
| 22 | Automation | New operations: platform secret rotation and abort (D51) and ACME account key rollover (D52), admin only; tunnel credentials through the API (operator or admin); `GET /crypto` (any global read token) and `platform control -crypto-report` list the keys and algorithms the control plane knows of (D58) |

Not changed: edges do not report their build or features, so nothing in
the platform can tell that a fleet is ready for a new config field; TLS
authentication on every link stays classical; the dev CA cannot be
replaced without a break; there is no emergency rotation that cuts the old
platform secret off at once, and no fast rollout lane for revoked tunnel
credentials.

### Defense status (2026-12-23, configs that older edges can read)

This round (`modern-defenses.md` §4.7 cap-gating and decision 5, DECISIONS
D60) changed these capabilities; §4, §6b, §6c, §6e, §6g, §7 and §11 of
`docs/ARCHITECTURE.md` describe the result.

| # | Capability | Change |
|---|---|---|
| 3 | Traffic management | HSTS is sent to the edges by default; `platform control -zone-hsts=false` keeps it from them. For a zone that needs something the edge does not have, the edge answers HTTP requests with 503 `edge_too_old`, or DNS queries with REFUSED, whichever the setting is about |
| 4 | Health monitoring | A `tcp` check of an origin without a port tries ports 80 and 443. A check of a type the edge does not know runs as a `tcp` check |
| 11 | Traffic monitoring | `edge_errors_total{code="edge_too_old"}`; config-status lines for edges that refused a config, are of an earlier build, ignore settings or lack what a zone needs; no new edge alarm |
| 13 | Config sync | An edge runs a config that holds settings it does not know, ignores them, reports them, and keeps the config whole in its saved file. Every new field or value has a recorded decision (ignore, requires, schema) that tests ask for |
| 16 | Failure recovery | An edge that runs no config at all takes a revision that its watchdog reverted earlier: a config with a fault is better than none |

Of the list above, one point has changed: edges now report the newest
config schema they read and what they leave out of their config, so an edge
that is too old for a setting is named once it runs, or refuses, a config
with it. They still do not report their build, or what they support.

### Defense status (2026-12-24, signatures checked before decoding)

This round (`modern-defenses.md` §4.6, DECISIONS D61) changed these
capabilities; §4, §6c, §6e, §6g, §6j and §11 of `docs/ARCHITECTURE.md`
describe the result.

| # | Capability | Change |
|---|---|---|
| 2 | Load balancing | A direct origin may send at most 128 KiB of response headers (before: 10 MiB); more is 502 `origin_unreachable` |
| 11 | Traffic monitoring | `edge_rejects_total` counts every refusal, also when the same config is refused again. Lines that Go's HTTP client writes itself are debug lines |
| 13 | Config sync | An edge with trusted keys checks what its control URL answers before it decodes it, takes at most 256 MiB for one answer, and asks again after a growing pause when it refused one. The control plane counts a refusal only of a revision that it has served the edge since it started. The form of the encoding is part of the contract with edges in use |

Not changed: an edge without trusted keys decodes whatever it is sent;
config files are decoded before they are checked; the health feed is not
signed; a host in the control plane's place can still halt a rollout that has
reached the edge.

**Dependency-tier rule.** Enforce it in `internal/archtest` and with runtime egress allowlists.

| Tier | Contents |
|---|---|
| T0 | Edge data plane |
| T1 | Distribution mirrors |
| T2 | CP, CA, fleet |
| T3 | Storage, queues, analytics, compute host |

- T0 may not call T1-T3 synchronously on the request path. The one exception is the local compute dispatch, which is isolated.
- T1 may not depend on T3.
- Admin and break-glass tools may not depend on the products they manage.

---

## 4. Sequencing

### Phase 0: contracts and safety rails

Do this now, before or alongside the traffic-layer work.

**Why first:** retrofitting these after features exist is what made Cloudflare's 2025-2026 "Code Orange" necessary.

1. Make C1 the manifest shape, even with a single chunk. Include the cohort label, `max_stale`, fail-policy fields and a signature slot (O4 contract).
2. Add per-cohort target revisions, the edge watchdog with auto-revert to LKG, and the compressed emergency lane (O1).
3. Add artifact typing and diff-magnitude guards (O2), plus expiry-aware LKG (O3).
4. Add the dependency-tier archtest, the no-panic lint, recover boundaries and per-module fail declarations (O5 in-process, O7).
5. Write the policy IR skeleton with cost classes and decision trace (O6). Wire it into the existing routing phase.
6. Fix the automation API semantics (O9). Add herd controls: jittered backoff, retry labels, admission control (O8 part).
7. Build the incident-replay harness (O0), covering every fault class in the assessment.

**Exit criteria:** H1, H2, H3 and H7 pass in the replay harness on a 3-edge dev fleet.

### Phase 1: traffic and security on the rails

1. Caching, with purge generations and per-origin protection.
2. Load balancing, adding the Maglev strategy.
3. Health and failover, with answer-set floors (C4).
4. WAF and local rate limiting on the IR.
5. Access verification from the snapshot.
6. A slot for the bot signal, with `unknown` semantics.
7. HTTP/2 tunnels.
8. Telemetry collection (C5).
9. Node enrollment (C3).

**Exit criteria:**
- Per-feature replay tests pass.
- Every block or challenge is traceable to a rule ID plus revision.

### Phase 2: a multi-provider fleet

1. Content-addressed sharding and multi-provider mirrors (O4 experiment; H4a and H4b).
2. Cells and shuffle-sharding (O5).
3. Federated CP across 3 or more providers (O8; H8).
4. DNS steering with RUM measurement (O10; H10).
5. Analytics pipeline and sketches (O13).
6. Bot model pipeline.
7. Automatic cache tiering (O12).

**Exit criteria:**
- Losing one provider, measured: no tenant outage, and CP writes back within 5 min.

### Phase 3: research tracks with kill criteria

1. Global rate limiting (O14).
2. Regional anycast where BGP is available.
3. XDP L4 on bare metal (O11).
4. Wasm compute (O15), then serverless.
5. Storage and queue engines (O16).
6. Cedar-based Access policies.
7. QUIC tunnels (O17).

**Exit criteria:** each track either meets its hypothesis or is stopped and documented.

**Note on the existing task order** (*Inference*). The planned order is traffic layer, then security, then distributed foundations, then compute and storage. Phase 0 pulls the safety parts of "distributed foundations" ahead of the traffic and security work:

- cohort rollout;
- diff guards;
- expiry-aware LKG;
- dependency tiers.

Every later capability then ships as data through an already-guarded pipeline, instead of each adding its own side channel.
