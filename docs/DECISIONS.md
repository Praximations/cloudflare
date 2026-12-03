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
- Cloudflare's own outage record shows that most failures came from config and
  data changes, not from the choice of language. A Rust panic took down FL2 on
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

**Why.** Cloudflare's 2019, Nov 2025 and Dec 2025 outages share one shape: a
single bad artifact reached every server within seconds.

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
- The control plane compares each new snapshot with the last one and *holds*
  it for approval when the change is too large: a section shrinks or grows
  past a threshold, or a section goes from non-empty to empty.
- Destructive API operations reject empty or "all" selectors.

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
- Answer sets have floors: at least k addresses, never empty, and a cap on how
  much can be removed per interval.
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
