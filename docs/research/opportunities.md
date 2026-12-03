# Opportunities: fundamentally different approaches, each with a falsifiable hypothesis

All targets below are **our proposals**, not reported facts. Baselines come from the assessment.

## How we differ from Cloudflare

| Dimension | Cloudflare (as assessed) | Proposed for us |
|---|---|---|
| Fleet | One homogeneous fleet that Cloudflare owns; every service runs on every server | Heterogeneous cells spread across providers and regions, running staggered versions |
| Traffic steering | Global anycast plus backbone traffic management | DNS-first steering based on measured latency; regional anycast as an optional tier |
| Config delivery | A fast global KV push; progressive rollout (Snapstone) only since 2026 | Signed, content-addressed manifests targeted per cohort, fetched from untrusted mirrors, with gates on the size of each diff |
| Control plane | Core data centres; HA database failover took 7 min in 2024 | Federated across 3 or more providers |
| Policy | Several rule products on one engine; phase semantics; a simulated trace | One typed intermediate representation (IR), static cost bounds, and a decision trace recorded from real requests |
| Internal dependencies | Products coupled through an internal KV store | Enforced dependency tiers; nothing on the request path calls a stateful service |
| Compute | V8 isolates | WebAssembly (WASI/WIT) |

## Recommendation scale

- **adopt-now**: low cost and clear benefit. Do it before adding more features.
- **experiment**: build a prototype and a measurement harness, then decide against pre-set kill criteria.
- **research**: study and spike only; no production commitment.
- **reject**: do not pursue; the reason is given.

## Baselines

| Incident or measure | Baseline |
|---|---|
| Nov 18 2025 | Nearly all customers affected; main impact about 11:20 to 14:30 UTC |
| Dec 5 2025 | About 28% of HTTP traffic for 25 min |
| 2019 | Global outage of about 27 min |
| Jul 14 2025 | 62 min global withdrawal of 1.1.1.1 |
| Feb 20 2026 | About 1,100 prefixes withdrawn; 6 h 07 m incident |
| Control-plane recovery after losing a data centre | About 6 h (2023), then 7 min (2024) |
| Anycast routing literature | About 20% of clients sent to a suboptimal front-end (Bing, 2015); 35% of users see any inflation (Microsoft CDN, 2021) |

---

## O0. Incident-replay and chaos harness as a product artifact

**Recommendation: adopt-now.** Every hypothesis below depends on being able to replay faults. Without the harness, none of them can be falsified.

- **Approach:** a CI-runnable suite that injects the fault classes behind the verified incidents:
  - a CPU-explosive rule;
  - a generated artifact whose size has doubled;
  - a nil or panic path in a rarely used action;
  - an unknown record type combined with expiring signed data;
  - an empty-selector delete;
  - a topology that shrinks to one location;
  - loss of a dependency provider;
  - a reconnect herd after a CP restart;
  - a break-before-make secret rotation.
- **Hypothesis:** every listed class can be reproduced deterministically against a multi-edge dev fleet in under 15 min of CI time.
- **Metrics:**
  - number of fault classes covered;
  - flake rate, which must stay at or below 1%.
- **Benefit:** turns the reliability claims into regression tests.
- **Trade-offs and costs:** moderate engineering effort, plus test-fleet compute.
- **Risks:** replays of known faults can give false confidence about unknown ones. Pair the suite with randomized fuzzing of the loader and the policy IR.

---

## A. Delivering change safely

### O1. Cohort-targeted progressive delivery: advance slowly, revert fast

**Recommendation: adopt-now.** Without it, our long-poll of a single global "latest" revision has exactly the failure shape of Cloudflare's 2019 and 2025 outages. The cost is a medium-sized change to `configsync`: add a cohort label to edge status and a target revision per cohort. This is now industry parity rather than a differentiator, but we cannot ship without it.

- **Approach:**
  - The CP publishes a *target revision per cohort* in waves: canary (1 PoP, at most 1% of traffic), then 10%, then 50%, then 100%.
  - Gates compare each cohort with a control cohort on 5xx rate, panics and recovers, CPU, p99, per-module error counters and synthetic probes.
  - Each edge runs a local watchdog that reverts to last-known-good (LKG) without needing the CP.
  - Reverting to LKG is the *only* path allowed to reach the whole fleet in under 60 s.
  - An emergency lane compresses the stages (for example 60 s each, about 3-5 min to global) but never skips them.
  - Kill switches are config, ride the emergency lane, and are exercised continuously in canaries.
- **Hypothesis H1:** in replays of the 2019, Nov 2025 and Dec 2025 fault classes:
  - a bad revision reaches at most 1% of requests;
  - every affected edge is back on LKG within 120 s of the first gate breach;
  - good changes reach 100% of the fleet at p50 within 10 min on the normal lane and within 5 min on the emergency lane.
- **Falsified if** any of these happen:
  - blast radius exceeds 1% in any replay;
  - false rollbacks exceed 1% of good changes over 30 days;
  - emergency-lane p50 exceeds 5 min.
- **Metrics:** blast radius (% of edges and % of requests on the bad revision before halt), time to revert, false-rollback rate, propagation time per lane.
- **Benefit:** a bounded blast radius, compared with about 100% of customers (Nov 18) or 28% (Dec 5).
- **Trade-offs and costs:**
  - Propagation takes minutes instead of seconds.
  - Revisions N and N-1 coexist during a rollout, so cache keys, rate-limit counter keys and session tokens need cross-version compatibility rules.
  - Low-traffic cohorts give noisy gates; they need minimum sample sizes plus synthetic probes.
  - The CP must hold per-cohort state.
- **Risks:**
  - The rollout machinery itself can fail. Cloudflare had two such cases: a progressive-release bug in Workers KV (Jul 2023) and Code Orange automation (Feb 2026). Stage changes to the rollout system and keep revert-to-LKG independent of it.
  - Attack traffic during a rollout can look like a regression and trigger false rollbacks; Nov 18 itself was first mistaken for a DDoS. Gates should compare against the control cohort, not absolute thresholds.

### O2. One pipeline for every byte the edge consumes, with gates on the size of each diff

**Recommendation: adopt-now.** Gates 2 and 3 already exist, so adding artifact types and diff guards now is cheap. Retrofitting after side channels exist is expensive.

- **Approach:**
  - All of the following become typed artifacts in the snapshot manifest:
    - generated data: bot features, IP reputation lists, managed rulesets, ML models;
    - kill switches;
    - routing state: BGP announcements and IP bindings;
    - steering topology.
  - A CP-side gate computes the delta against the previous revision. A change is held for two-person approval and rate-limited application when:
    - size or cardinality changes by more than X%;
    - more than X% of prefixes would be withdrawn;
    - more than Y% of zones or records would be deleted;
    - the service footprint would shrink by more than Z%.
  - APIs reject empty or "all" selectors on destructive operations.
- **Hypothesis H2:**
  - 100% of injected faults of these kinds are held before any edge receives them:
    - duplicate rows or a size doubling;
    - an empty selector;
    - a topology shrinking to one location.
  - The false-hold rate stays at or below 0.5% of changes, measured on synthetic history now and on 90 days of real history once we have it.
- **Metrics:**
  - share of edge-consumed bytes that carry a manifest version (target 100%);
  - precision and recall of holds.
- **Benefit:** targets the incident classes behind Nov 18 2025, Jul 14 2025, Jan 22 2026 and Feb 20 2026.
- **Trade-offs and costs:**
  - Large legitimate changes (migrations, full list refreshes) need explicit approval paths.
  - Thresholds have to be tuned per artifact type.
- **Risks:**
  - Approval fatigue leads to rubber-stamping. Mitigate by showing the diff and a blast-radius preview, and by keeping thresholds high enough to stay rare.

### O3. Expiry-aware last-known-good

**Recommendation: adopt-now.** It is cheap (metadata plus alarms) and closes a failure mode that LKG alone cannot detect.

- **Approach:**
  - Every artifact carries `max_stale` and the embedded expiries of what it contains: certificate notAfter, OCSP, DNSSEC RRSIG expiration.
  - The edge alarms at 50% of remaining validity and never silently serves past expiry.
  - Behaviour at expiry is declared per artifact.
- **Hypothesis H3:** in replays of the Oct 2023 1.1.1.1 class (newer input cannot be parsed while old signed data ages):
  - the alarm fires at least half the validity window before expiry in 100% of trials;
  - silent serving past expiry happens 0 times.
- **Metrics:** alarm lead time; count of expired items served.
- **Trade-offs and costs:** we have to decide what happens at expiry. For some data, such as DNSSEC signatures, serving expired data fails for validating resolvers anyway.
- **Risks:** alarm noise if `max_stale` values are set too tight.

### O4. Content-addressed, sharded, signed snapshots served from untrusted multi-provider mirrors

**Recommendation: adopt-now for the contract; experiment for sharding and mirrors.**

- Adopt the manifest schema now, even with a single chunk: chunk list, hashes, signature slot, cohort, `max_stale`. `docs/ARCHITECTURE.md` rates wire encoding as low cost to change and distribution as medium, so the contract is cheap to fix early.
- Build sharding, multi-provider mirrors and peer fetch behind the H4 harness before relying on them.

- **Approach:**
  - A Merkle manifest plus chunks, split per zone, per policy module and per derived artifact.
  - Edges fetch only the hashes they are missing, from any mirror: the CP, a peer edge, or any S3-compatible bucket on any provider.
  - Manifests are signed with TUF-style roles, expiry and monotonic versions, which defends against rollback and freeze attacks ([TUF, CNCF graduated](https://www.cncf.io/projects/the-update-framework/)).
  - Atomicity is kept at the manifest level, so every request still sees one revision. Rollback is a pointer swap.
- **Hypothesis H4a:** at 100k zones with a one-zone change:
  - bytes transferred per edge are at most 1% of a full snapshot;
  - apply p99 is at most 200 ms;
  - rollback takes at most 10 ms.
- **Hypothesis H4b:** with the CP down and only 1 of 3 provider mirrors up:
  - 100% of edges converge to the latest signed manifest;
  - 0 edges accept a forged or rolled-back manifest.
- **Metrics:** bytes per edge per change; p99 time to converge as zone count grows; mirror-failure convergence; forged or rollback acceptance count.
- **Benefit:**
  - Removes the CP as the only distribution point, which the "no single provider" requirement demands.
  - Stops the O(total config) cost per change. Cloudflare's config store needed replica and proxy roles at 1.6 TB ([Quicksilver v2](https://blog.cloudflare.com/quicksilver-v2-evolution-of-a-globally-distributed-key-value-store-part-1/)).
  - Reconnect herds land on static, cacheable objects.
- **Trade-offs and costs:**
  - Key management becomes critical.
  - Signing-service downtime must block *updates* only, never serving. TUF expiry semantics must not freeze serving.
  - Content-addressed state needs debugging tools.
  - There are more moving parts than one JSON blob. We keep the existing limit (512 MiB encoded) until sharding lands.
- **Risks:**
  - Clock skew interacting with expiry.
  - Signing-key compromise; mitigate with threshold or offline root keys.
  - Partial-fetch storms after a large change; mitigate with peer fetch and jitter.

---

## B. Containing faults

### O5. Heterogeneous cells instead of one homogeneous fleet ("fail small by construction")

**Recommendation:** adopt-now for the in-process containment pieces; experiment for cells and shuffle-sharding once the fleet spans at least 3 providers.

**What to adopt now (cheap, and they prevent the Nov 18 and Dec 5 classes):**
- per-module fail-policy declarations;
- recover boundaries;
- a lint against panics;
- step budgets.

**Approach:**
- Group edges into cells by provider and region.
- Shuffle-shard tenants across cells.
- Stagger binary and snapshot versions per cell, keeping the N-1 binary live.
- Each module declares, in code and covered by tests, whether it fails stale, open or closed.
- Put `recover()` boundaries per request and per module, and enforce a no-panic lint on the data plane.
- Isolate evaluation per tenant, with step-counter budgets. Go has no per-goroutine CPU limit, so budgets have to live inside the evaluators.

**Hypothesis H5** (chaos tests):
- A malformed config or pathological rule for tenant A causes 0 extra errors for tenant B on shared edges.
- A forced panic in the bot module degrades only bot signals (score becomes `unknown`), with at most a 0.01-point rise in 5xx.
- Losing any single provider removes at most 1/P of capacity, and no tenant loses all of its cells.

**Metrics:**
- cross-tenant error leakage;
- 5xx attributable to a single module;
- per-provider loss impact;
- tenant cell-overlap probability.

**Benefit:** directly counters Cloudflare's "every service on every server" shared fate.

**Trade-offs and costs:**
- **DDoS absorption.** Capacity per cell is less fungible, and attack absorption per cell is smaller than whole-fleet absorption. This is a real step back from Cloudflare's main strength: autonomous mitigation at multi-Tbps scale.
- Version skew adds operational load.
- Failing open in security modules is a bypass route. It must be a per-tenant opt-in, alerted and logged.

**Risks:**
- Go's `recover()` cannot catch fatal runtime errors (concurrent map writes, stack exhaustion) or OOM kills. Process-level supervision and fast restart from the on-disk LKG are still required.

---

## C. Policy

### O6. One typed, statically cost-bounded policy IR with a real decision trace

**Recommendation:** adopt-now for the IR design, RE2-only matching, budgets and trace. Experiment with the prefilter and the analyzer. Designing these in now is cheap; retrofitting them is not.

**Approach:**
- **One pipeline.** A single policy pipeline with explicit, documented phases replaces separate rule products. Modules contribute signals; rules decide.
- **Syntax and compilation.** Wirefilter-like syntax over a typed field schema, compiled to Go closures.
- **Cost bounds.**
  - A static cost bound per rule and per phase, checked at gate 2.
  - A runtime budget that halts evaluation when exceeded.
  - The model is CEL-style. For reference, Kubernetes uses 1M cost units per call (about 0.1 s) and 10M per object (about 1 s) ([k8s source](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/apis/cel/config.go)).
- **Matching.** RE2 semantics only; Go `regexp` runs in linear time. Inputs are capped, and an Aho-Corasick literal prefilter screens requests first.
- **Analysis.** A static analyzer finds shadowed or contradictory rules.
- **Decision trace.** Every block or challenge emits a trace record: phase, rule ID, module, snapshot version, action. Records are available through logs and the API.
- **Fallback engine.** If writing our own evaluator proves costly, use cel-go.

**Hypothesis H6:**
- Under adversarial fuzzing, per-request policy CPU never exceeds the compiled static bound (target: at most 250 µs for 1,000 rules).
- The analyzer flags 100% of injected shadowed or contradictory rules.
- The prefilter gives at least 5x throughput at 10k rules, compared with naive sequential evaluation.
- 100% of blocks and challenges can be attributed to a rule ID plus a snapshot version.

**Benefit:**
- Catastrophic regex backtracking, the 2019 class, becomes impossible by construction.
- Other sources of unbounded CPU (rule count, body size) are bounded by the budget. This does not make every CPU blow-up impossible.
- Users stop having to simulate the pipeline in their heads, and the trace records real requests instead of a simulation.

**Trade-offs and costs:**
- RE2 has no backreferences or lookarounds, so some community rule sets cannot be ported directly.
- Writing our own DSL and compiler is real work.
- Conservative cost estimates will reject some legitimate rules.
- The trace costs log volume, so non-terminating decisions are sampled.

**Risks:**
- The analyzer is only as good as the field schema.
- Cost-model estimates can drift from real CPU use; calibrate against benchmarks in CI.

**Access policy.** Use Cedar semantics, or [cedar-go](https://pkg.go.dev/github.com/cedar-policy/cedar-go), as an **experiment**. As of v1.9.4 (2026-11-23), its validator is experimental and it lacks partial evaluation and templates. Speed claims relative to Rego are (unverified): the AWS blog says 42-60x and the paper possibly says 42.8-80.8x.

---

## D. Dependencies and control plane

### O7. Static stability with enforced dependency tiers

**Recommendation: adopt-now.** `internal/archtest` already exists, and enforcing this invariant now costs almost nothing.

**Approach.** Define four tiers and enforce them in CI:

| Tier | Contents |
|---|---|
| T0 | Data plane: DNS, TLS, proxy, cache, policy, LB and health |
| T1 | Distribution mirrors |
| T2 | CP, CA, enrollment, fleet |
| T3 | Storage, queues, analytics, compute host |

Rules:
- Nothing in T0 synchronously calls T1-T3 on the request path.
- Access verifies tokens locally, using JWKS carried in the snapshot.
- An expired node identity blocks config fetch and reporting, never serving.
- Admin and break-glass tools never depend on the products they manage.

**Hypothesis H7:** with the CP, CA, storage, queues and analytics hard-down for 7 days:
- edges serve 100% of non-compute traffic with no increase in error rate (certificates that expire inside the window are excluded and covered by O3 alarms);
- tracing finds 0 request-path RPCs to T2 or T3.

**Benefit:** prevents the cascade shape of three past Cloudflare incidents:
- Jun 12 2025: a KV outage took down Access, WARP and Gateway.
- Nov 2023: hidden dependencies.
- Feb 2025: an R2 circular dependency.

**Trade-offs and costs:**
- Revocation is stale: revoked tokens or certificates and deleted zones keep working until the edge receives a new snapshot. Bound this with short token lifetimes and `max_stale`.
- Certificate lifetime caps how long an edge can stay fail-static (*Inference*).
- Some data is duplicated into snapshots.

**Risks:** a hidden dependency can slip in through a library. Mitigate with archtests plus runtime egress allowlists on edges.

### O8. Federated multi-provider control plane with herd-proof reconnect

**Recommendation:** adopt-now for herd controls (cheap); experiment with the multi-provider CP.

**Approach:**
- The desired-state store runs Raft (3-5 nodes) across at least 3 providers and regions. If etcd is used, it holds desired state only. Its limits: 2 GiB default quota, 8 GiB suggested maximum, 1.5 MiB per request ([etcd limits](https://etcd.io/docs/v3.5/dev-guide/limit/)).
- CP frontends are stateless.
- Chaos tests remove an entire provider or region.
- Edges reconnect with jittered exponential backoff and labelled retries.
- The CP runs admission control.
- Mirrors from O4 absorb fetch load.

**Hypothesis H8:**
- Config writes are accepted again within 5 min of losing any single provider or region (Cloudflare: 7 min in 2024, about 6 h in 2023).
- A full-fleet reconnect at 10x normal QPS keeps CP p99 within SLO and causes no restart loop.

**Trade-offs and costs:**
- Every commit pays cross-provider round-trip latency, from tens of ms to over 100 ms (*Inference*).
- Losing 2 of 3 providers loses quorum. Edges keep serving, but writes stop.
- Multi-provider networking and identity add cost and operational load.

**Risks:** an operator forcing recovery can cause split-brain. Use fenced leadership and audited break-glass.

### O9. Guarded automation: API semantics as a safety feature

**Recommendation: adopt-now.** The API is being designed now, so this costs little.

**Approach:**
- Destructive operations require explicit selectors (no empty-means-all), a dry-run diff and a blast-radius preview.
- Change budgets cap the rate, for example the maximum % of prefixes or zones changed per minute.
- Secret rotation is make-before-break, with visibility into which credential is in use.
- Disabling a product-wide service needs two-person approval.
- Automation uses only the public API and the snapshot pipeline.

**Hypothesis H9:** replays of three past incident classes are blocked, or limited to the change budget, in 100% of trials:
- Feb 2026: empty selector.
- Feb 2025: over-broad disable.
- Mar 2025: break-before-make rotation.

**Trade-offs and costs:** friction for bulk operations; needs pre-approved bulk workflows.

**Risks:** the guardrails themselves can have bugs, as the Feb 2026 automation did. Test the guardrails in the O0 harness.

---

## E. Traffic

### O10. DNS-first, provider-agnostic steering by measured latency, with regional anycast as an optional tier

**Recommendation:**
- **Experiment** with DNS-first steering as the v1 default, with the measurement harness built first.
- **Research** regional anycast, moving to an experiment wherever providers support BYOIP plus BGP. That needs our own ASN, RPKI ROAs, and a provider-independent /24 for IPv4 (/48 for IPv6). For example, Vultr supports BGP sessions with a customer ASN ([Vultr BGP](https://docs.vultr.com/configuring-bgp-on-vultr)).

**Approach:**
- Authoritative DNS chooses answers from GeoIP, plus EDNS Client Subnet (ECS) when present, plus a real-user-measurement (RUM) latency map, plus PoP health.
- Answer-set floors:
  - never fewer than k PoPs;
  - never an empty answer;
  - if health data says every PoP is down, fail open to the full set;
  - cap the % of PoPs removed per interval.
- Steering data passes the O2 guards. A steering bug must not become our version of the Jul 14 2025 global withdrawal.

**Hypothesis H10:**
- Without BGP, steered DNS keeps p90 RTT within 15% of the best possible PoP for at least 90% of client /24s.
- PoP failover completes within TTL plus 2x the health interval (60 s or less with a 30 s TTL).
- Fewer than 10% of clients are served more than 5 ms worse than the best available PoP. This is not directly comparable with the 20% and 35% figures from the literature.
- Where deployed, regional anycast improves p90. Expectations should be anchored to deployment numbers, not testbed numbers:
  - Imperva North America p90 went from 110 to 38 ms.
  - DNS mis-mapping is the weak point: Imperva Latin America p90 *rose* from 93 to 102 ms, and 0-21% of probes were mis-mapped ([SIGCOMM'23](https://shhaos.github.io/papers/sigcomm23-regionalanycast.pdf)).
  - The paper's 58.7-78.6% p90 reduction comes from the Tangled testbed with an idealized partition, not from production.

**Metrics:** catchment quality against the best PoP; failover time; share of answers mis-mapped.

**Benefit:**
- Independent of any provider.
- Catchment is measured rather than decided by BGP.
- Control over each PoP individually.

**Trade-offs and costs:**
- **DDoS absorption.** Unicast or DNS-steered PoPs concentrate attack traffic and can be targeted directly, while global anycast spreads it. This is Cloudflare's major strength, so a mitigation plan is required (regional anycast, scrubbing capacity).
- **Failover speed.** DNS TTL caps it, and some resolvers ignore TTLs (*Inference*).
- **ECS.** It has privacy weaknesses its own RFC 7871 authors concede ([RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871.html)). Not every resolver sends it; whether 1.1.1.1 sends it is (unverified).
- **RUM.** The pipeline costs money to run.
- **Akamai comparison (unverified this session).** Akamai's end-user mapping gains (about 2x lower RTT, 30% better TTFB, 8x more DNS queries) come from the [SIGCOMM'15 paper](https://groups.cs.umass.edu/ramesh/wp-content/uploads/sites/3/2019/12/End-user-mapping-Next-generation-request-routing-for-content-delivery.pdf).

**Risks:**
- A steering bug could withdraw PoPs globally. The floors and O2 guards are mandatory.
- Peering differs per provider, which makes anycast traffic engineering uneven.

### O11. Maglev-hashed origin selection now; XDP L4 later

**Recommendation:**
- **adopt-now** for Maglev as a fifth LB strategy. It is a pure, deterministic, testable function ([Maglev, NSDI'16](https://research.google/pubs/pub44824/)); the paper's exact disruption figures are (unverified).
- **research** for XDP L4. It needs kernel and NIC driver support and C BPF code, provider VMs often lack native XDP, and Katran's per-core figures are (unverified) ([Katran](https://engineering.fb.com/2018/05/22/open-source/open-sourcing-katran-a-scalable-network-load-balancer/)).

**Hypothesis H11:**
- Removing 1 of N origins remaps at most 1/N + 1% of keys.
- Max-to-mean load is at most 1.05 at N=64, with a prime table size such as 65537.
- Origin selection adds at most 1 µs.

**Trade-offs and costs:**
- The table must be rebuilt when a pool changes.
- Weights need an extension, as Katran did.

### O12. Automatic cache topology instead of customer-selected tiers

**Recommendation: experiment.** The benefit is plausible but trace-dependent, and the cross-node hop adds coupling.

**Approach:**
- Consistent hashing inside a PoP, so each object has one owner node.
- Regional upper tiers chosen automatically by measured latency to the origin.
- Long-tail retention is not gated behind a paid tier.
- Purge is a generation bump per zone, tag or prefix, carried as data.
- Purges travel on the emergency lane with rate limits, because a purge-everything can stampede origins.

**Hypothesis H12** (targets are our proposals), on replayed, production-like traces at equal total storage:
- Intra-PoP consistent hashing raises the long-tail hit ratio by at least 10 percentage points and origin offload by at least 5 points, compared with independent per-node LRU.
- A regional upper tier cuts origin requests for objects popular across PoPs by at least 50%.

**Benefit:** removes a configuration burden. Cloudflare's long-tail results depend on Cache Reserve or Enterprise tiers; its Docker Hub case study is vendor-reported.

**Trade-offs and costs:**
- The extra intra-PoP hop adds latency (sub-ms, *Inference*).
- Node loss rehashes 1/N of objects.
- If the upper tier fails, requests must fall through to the origin with origin-protection limits.

**Risks:** origin overload during purges or tier failures. Use per-origin concurrency caps.

---

## F. Observability

### O13. Sketch-first telemetry with correct sampling estimators

**Recommendation:**
- **adopt-now** for the telemetry schema: every event carries its sample rate.
- **experiment** for sketches and multi-resolution storage.

**Approach:**
- Each edge keeps mergeable count-min sketches (heavy hitters) and HyperLogLog (distinct counts, standard error about 1.04/√m) ([DataSketches HLL](https://datasketches.apache.org/docs/HLL/HllSketches.html)).
- Storage uses ABR-style multi-resolution sampling, as Cloudflare does ([ABR](https://blog.cloudflare.com/explaining-cloudflares-abr-analytics/)).
- Security events (blocks and challenges with their decision trace) are always logged unsampled.

**Hypothesis H13:**
- Heavy-hitter detection reaches at most 1% relative error using at most 1 MiB per edge.
- Analytics ingest cost falls at least 10x compared with full logs, with at most 5% error on top-k and percentile queries.

**Trade-offs and costs:**
- Approximations are not suitable for billing or legal records.
- Sampling misses rare events, which is why the security stream stays unsampled.

### O14. Global (cross-edge) rate limiting

**Recommendation: research.** Compare three designs:
- local sketches with periodic merge;
- CRDT counters;
- sharded owner nodes.

**Hypothesis to test:** at N edges, global over-admission stays at or below Y% with convergence within X s, with no request-path dependency on a remote counter service.

**Kill criterion:** if no design meets both bounds, ship local-only limits with documented per-edge semantics.

---

## G. Compute and state

### O15. WebAssembly edge compute instead of V8 isolates

**Recommendation: research, then experiment.**

**Approach:**
- Run **wazero** in-process for small core-module filters. wazero still supports WASI preview1 only, as of v1.12.0 on 2026-05-28 ([wazero](https://github.com/tetratelabs/wazero)).
- Run **Wasmtime out-of-process** for `wasi:http` components and WASI 0.3.
  - WASI 0.3.0 shipped on 2026-06-11. Wasmtime 46 (2026-06-22) enables it by default.
  - 0.3.x releases arrive about every two months: 0.3.1 in August, 0.3.2 in October, 0.3.3 due 2026-12-08 ([WASI releases](https://github.com/WebAssembly/WASI/blob/main/docs/Release.md)).
- Freeze the guest ABI as a WIT world.
- Meter with epochs, which cost about 10% and are non-deterministic, or with fuel, which is deterministic and costs more ([Wasmtime interruption](https://github.com/bytecodealliance/wasmtime/blob/main/docs/examples-interrupting-wasm.md)).

**Hypothesis H15:**
- p99 instantiation is at most 100 µs with precompiled modules. Claims of single-digit-µs instantiation are (unverified): the cited Wasmtime doc gives no timing.
- Metering overhead is at most 15%.
- A crash or OOM in one tenant never affects other tenants or the proxy.
- **Falsified if** wazero cannot stop a tight loop within 10 ms.

**Trade-offs and costs:**
- JavaScript developers get a weaker experience than with isolates (*Inference*).
- The IPC hop to Wasmtime adds latency.
- The spec changes every two months.

**Reject V8 isolates:** embedding them from Go is a poor fit, and they carry an ongoing Spectre-mitigation burden.

### O16. Storage and queues as independent services, with consistency level in the API

**Recommendation:**
- **adopt-now** for the API contract shape.
- **research** for engines and for strongly consistent edge state.

**Approach:**
- An S3 subset for objects.
- KV get/put with an explicit consistency level: eventual or linearizable.
- Queues are at-least-once, with explicit ack and idempotency keys.
- Raft-per-range is the research path for strongly consistent edge state. For example, CockroachDB uses 512 MiB ranges with one Raft group each ([CockroachDB](https://www.cockroachlabs.com/docs/stable/architecture/replication-layer)).

**Engine findings:**
- **Garage:** evaluate. It is CRDT-based, has no Raft, and is AGPLv3, so check the licence ([Garage](https://garagehq.deuxfleurs.fr/documentation/design/goals/)).
- **MinIO:** avoid. The Community Edition went into maintenance mode in Dec 2025 ([InfoQ](https://infoq.com/news/2025/12/minio-s3-api-alternatives/)). The GitHub repo is archived (last push 2026-04-24, so a "Feb 2026" archive date is probably wrong).
- **NATS JetStream:** never use for authoritative data.
  - The issues Jepsen filed against 2.12.1 (#7549, #7556, #7564, #7567) are still open.
  - Single-bit corruption on a minority of nodes lost acknowledged writes even with `sync_interval: always`.
  - The 2-minute default fsync separately loses acknowledged data when nodes crash together.
  - Sources: [#7549](https://github.com/nats-io/nats-server/issues/7549) and [Jepsen](https://jepsen.io/analyses/nats-2.12.1). The Jepsen report date is (unverified).

**Hypothesis (research):**
- The linearizable KV option holds a pre-set p99 write latency within a region.
- Zero acknowledged writes are lost under Jepsen-style fault injection.

**Trade-offs:**
- Running stateful services multiplies operational load.
- Independent failure domains mean edge compute must handle storage being unavailable explicitly.

### O17. Tunnels: HTTP/2 in v1, then QUIC with parallel fallback

**Recommendation:**
- **adopt-now** for HTTP/2 (already planned).
- **experiment** for QUIC v2. Go implementations exist via quic-go, plus [connect-ip-go](https://pkg.go.dev/github.com/quic-go/connect-ip-go) for a later L3 product.

**Approach:**
- One stream interface.
- QUIC is raced against HTTP/2 in parallel (happy eyeballs), instead of cloudflared's serial exponential backoff (2 to 64 s) before falling back.
- Connectors attach to at least 2 edges in different cells or providers.

**Hypothesis H17:**
- On UDP-blocked networks, p99 time to the first ready tunnel is at most 2 s.
- Under 1% loss, head-of-line stalls are lower than with HTTP/2.

**Trade-offs:** two transports to maintain; QUIC CPU cost.

---

## H. Rejected approaches

| Approach | Why rejected | Evidence |
|---|---|---|
| Gossip or CRDT as the config distribution substrate | There is no single point to validate before applying. Merges create states no human reviewed. At Fly.io, it caused an internal DDoS and restart loops. Keep SWIM/Lifeguard for local liveness only. | [Fly infra-log](https://fly.io/infra-log/2024-11-30/) (incident date unverified), [Corrosion](https://fly.io/blog/corrosion), [Lifeguard](https://arxiv.org/abs/1707.00788) |
| etcd or ZooKeeper watch fan-out to edges | Size limits, and watch fan-out does not scale to a fleet. Meta's figures on its ZooKeeper bottleneck are (unverified). | [etcd limits](https://etcd.io/docs/v3.5/dev-guide/limit/), [Meta LAD](https://engineering.fb.com/2018/07/19/data-infrastructure/location-aware-distribution-configuring-servers-at-scale/) |
| Envoy xDS as our wire protocol | Ties us to Envoy's resource model. Delta xDS is the default in Istio 1.22, but no benchmark was published. We take the delta idea through content addressing instead. | [Istio 1.22](https://istio.io/latest/news/releases/1.22.x/announcing-1.22/upgrade-notes/) |
| An emergency path that skips gates and pushes globally | It caused the Dec 5 2025 outage. Use a compressed lane instead. | Assessment §3 |
| V8 isolates | Poor fit for Go embedding, plus the Spectre-mitigation burden. | O15 |
| OPA/Rego on the hot path; Cedar for the WAF | Rego is hard to bound. Cedar is an authorization model and suits Access. | O6 |
| Global anycast as the only steering foundation for a multi-provider fleet | It depends on peering and traffic engineering we do not control. Kept as a research tier. | O10 |
| A single third-party provider backing any internal service | This is the Jun 12 2025 failure shape. | Assessment §3 |
| Plan-gating safety features (false-positive feedback, basic rate limiting, deeper TLS) | Usability and safety regression, observed at Cloudflare. | Assessment §4 |

---

## Portfolio summary

| ID | Approach | Recommendation | Cost | Primary metric |
|---|---|---|---|---|
| O0 | Incident-replay and chaos harness | adopt-now | Medium | Fault classes reproducible in CI |
| O1 | Cohort-targeted progressive delivery, fast revert | adopt-now | Medium | Blast radius ≤1%, revert ≤120 s |
| O2 | One pipeline plus diff-magnitude gates | adopt-now | Low | 100% of injected faults held, ≤0.5% false holds |
| O3 | Expiry-aware LKG | adopt-now | Low | 0 silent serving past expiry |
| O4 | Signed content-addressed manifests and mirrors | adopt-now (contract) / experiment | Medium-High | ≤1% bytes per change; convergence with CP down |
| O5 | In-process fault containment / heterogeneous cells | adopt-now / experiment | Low / High | 0 cross-tenant error leakage |
| O6 | Cost-bounded policy IR plus decision trace | adopt-now / experiment | Medium | CPU ≤ static bound; 100% attribution |
| O7 | Dependency tiers enforced in CI | adopt-now | Low | 7 days serving with T2/T3 down |
| O8 | Herd controls / federated CP | adopt-now / experiment | Low / High | Writes back ≤5 min after provider loss |
| O9 | Guarded automation semantics | adopt-now | Low | 100% of replayed incident classes blocked |
| O10 | DNS-first measured steering / regional anycast | experiment / research | Medium-High | p90 within 15% of best PoP for ≥90% of /24s |
| O11 | Maglev / XDP | adopt-now / research | Low / High | ≤1/N+1% remap |
| O12 | Automatic cache topology | experiment | Medium | +10 pp long-tail hit ratio |
| O13 | Sketch-first telemetry | adopt-now (schema) / experiment | Low / Medium | ≥10x ingest cost cut at ≤5% error |
| O14 | Global rate limiting | research | — | Over-admission ≤Y% |
| O15 | Wasm compute | research → experiment | High | p99 instantiation ≤100 µs; tenant isolation |
| O16 | Storage and queues | adopt-now (API) / research | High | 0 acknowledged-write loss under faults |
| O17 | QUIC tunnels with parallel fallback | experiment | Medium | p99 ≤2 s to first ready tunnel |
