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

**Decision.** Write the platform in Go 1.24. Allow three dependencies:

- `miekg/dns` for the DNS wire format;
- `x/crypto/acme` for ACME;
- `x/net` for HTTP/2 framing in tunnels.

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
