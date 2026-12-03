# Edge compute, serverless, storage, queues, analytics and automation

This note turns the capability map (rows 17–22) into concrete next steps.
For each capability it records:

- what we build now;
- what we only specify (a contract);
- what stays research, with the experiment that would move it forward.

The guiding rule is the dependency-tier rule from `capability-map.md`. Nothing
in this note may put a T3 service (storage, queues, analytics, compute host)
on the request path of ordinary proxied traffic.

## Summary

| Capability | Status | Built now | Placement |
|---|---|---|---|
| Network analytics | **Build** (minimal) | Edge sketches and summaries (`internal/edge/telemetry`). The CP merges them into a bounded per-zone view. | Collection is *together* with the edge. Aggregation is *independent* and asynchronous. |
| Automation | **Build** (API semantics) | Explicit selectors, dry-run, `If-Match`, change budgets via the rollout guard (`internal/rollout`). | *Independent*. It acts only through the CP API and the snapshot pipeline. |
| Edge compute | **Research → experiment** | Contract C8 only (below). Experiment E1. | *Independent* sandbox host process, dispatched to over local IPC. |
| Serverless (deployments, versions, jobs) | **Research** | Nothing. | A product layer on top of C8 and C9. |
| Distributed storage | **Research** (engine); **contract now** | Contract C9-S. Experiment E2. | *Independent* service in its own failure domain. |
| Queues | **Research** (engine); **contract now** | Contract C9-Q. Experiment E3. | *Independent* service in its own failure domain. |

**Why compute and state are not built yet.**

- The core platform does not need them to deliver its main value (DNS, proxy,
  cache, security, tunnels).
- Each one brings a large operational surface: a sandbox runtime, consensus
  and durable storage.
- Building them before the contracts and the replay harness have settled would
  commit us to an engine before we can measure it. The user asked us to avoid
  exactly that kind of premature commitment.

---

## 1. How compute would plug in without disturbing the data plane

A route already selects a *dispatch target*. Today the targets are a pool of
origins, or a tunnel (`tunnel:<id>`) as an origin address. Compute becomes a
third target:

```
ingress -> security phases -> router -> cache phase -> cache -> dispatch
                                                                 |- forward (pool)
                                                                 |- tunnel  (tunnel:<id>)
                                                                 '- compute (compute:<deployment>)  <- future
```

- **Isolation.** The proxy does not embed a sandbox. A local compute host
  process serves `wasi:http` requests over a Unix socket (HTTP/2 framing,
  reusing the tunnel stream code). If it crashes, only routes that target
  compute fail. Each such route declares a fallback: a 503 page or a pool.
  This is O15, and it follows D6.
- **Delivery.** Compiled modules are content-addressed blobs. The snapshot
  carries `{deployment, version, sha256, size, limits}`. The compute host
  fetches the blob from a mirror and verifies its hash. Modules therefore go
  through the same staged rollout, diff guards and signing as every other
  config byte (O2 and O4). There is no side channel.
- **No hidden state dependency.** A module reaches storage or queues only
  through host capabilities declared in its deployment (C8). A module that
  declares none cannot make network calls at all.

### Contract C8: the compute ABI (sketch)

The interface is a WIT world shaped like `wasi:http/proxy`, plus explicit
capabilities. Each capability is opt-in and granted per deployment.

```wit
package platform:edge@0.1.0;

world handler {
  import wasi:clocks/monotonic-clock@0.2.0;
  import wasi:random/random@0.2.0;
  import wasi:logging/logging;            // bounded; dropped under pressure
  import platform:kv/store;               // only if granted; consistency is explicit
  import platform:queue/producer;         // only if granted
  import wasi:http/outgoing-handler@0.2.0; // only if granted, with an egress allowlist
  export wasi:http/incoming-handler@0.2.0;
}
```

Every deployment declares these limits, and the host enforces them:

- CPU time per request, enforced by fuel or epoch interruption;
- wall time;
- memory;
- request and response body size;
- the number of outbound calls.

If a limit is exceeded, the request gets an attributable `X-Edge-Error`
(D5: every terminating action is traceable).

### Experiment E1: WebAssembly host (O15)

- **Build.** A standalone `computehost` prototype with two engines behind the
  same socket protocol:
  - wazero, in-process, for core modules;
  - Wasmtime, out-of-process, for components.
- **Measure.**
  - p50 and p99 instantiation time from a precompiled module;
  - throughput against a native Go handler;
  - metering overhead (fuel versus epoch interruption);
  - time to kill a tight loop;
  - whether one tenant's OOM or trap affects another tenant or the proxy.
- **Kill criteria.** Stop the experiment if any of these holds:
  - p99 instantiation is above 100 µs;
  - metering overhead is above 15%;
  - stopping a tight loop takes more than 10 ms;
  - any cross-tenant effect is observed.
- **Dependency decision needed.** wazero is a Go module (Apache-2.0). It would
  be the fourth third-party dependency and needs a D1 amendment. Wasmtime is a
  separate binary and would not touch the Go module.

---

## 2. Storage and queues as independent services

Neither service is ever reached from the edge for non-compute traffic. Compute
modules reach them only through capabilities.

### Contract C9-S: storage

Objects use an S3-compatible subset:

- `PUT`, `GET` (with `Range`), `HEAD` and `DELETE` on objects;
- `ListObjectsV2`;
- multipart upload;
- conditional requests (`If-Match`, `If-None-Match: *`);
- SigV4 authentication.

Choosing a subset of the S3 API keeps us portable. Any S3-speaking engine can
sit behind it (D10).

KV uses an explicit consistency level in every call. Nothing about
consistency is implicit.

```
GET    /kv/v1/{namespace}/{key}?consistency=eventual|linearizable
PUT    /kv/v1/{namespace}/{key}            If-Match: <version> | If-None-Match: *
DELETE /kv/v1/{namespace}/{key}            If-Match: <version>
GET    /kv/v1/{namespace}?prefix=&cursor=&limit=   (eventual only)
```

- **Responses** carry `Version` (monotonic per key) and `Consistency` (the
  level actually served).
- **`eventual` reads** may be served from an edge-local replica. Each read
  states its staleness bound (`Max-Age`).
- **`linearizable` reads and writes** go to the key's home region. They fail
  visibly (`503` with `Retry-After`) when that region is unreachable. They are
  never silently downgraded to `eventual`.
- **Limits:**
  - key: 512 bytes;
  - value: 25 MiB;
  - namespace: explicit quota, with a 429 when it is exceeded.

### Contract C9-Q: queues

```
POST /queues/v1/{queue}/messages        Idempotency-Key: <k>   body: message (<= 256 KiB)
POST /queues/v1/{queue}/receive         {max: 1..100, visibility_timeout: 30s}
        -> [{id, receipt, attempts, body, enqueued_at}]
POST /queues/v1/{queue}/ack             {receipts: [...]}
POST /queues/v1/{queue}/nack            {receipts: [...], delay: 10s}
```

- **Delivery.** At-least-once delivery, with an explicit ack.
- **Idempotency.** A repeated `Idempotency-Key` within the deduplication
  window (default 24 h) returns the original message ID.
- **Retries.** After `max_attempts` (default 5), a message moves to
  `{queue}.dlq`.
- **Ordering.** FIFO is guaranteed only per `ordering_key`.
- **Backpressure.** Producers buffer locally up to a bound, then fail
  visibly. The edge never blocks a request on enqueue.

### Experiments

- **E2: storage engine.** Put the C9-S contract in front of Garage (note its
  AGPLv3 licence; the service runs as a separate process, which may be
  acceptable) and in front of SeaweedFS.
  - Run a Jepsen-style workload (partitions, clock skew, kill -9, disk
    corruption).
  - **Acceptance:** zero lost acknowledged writes; `linearizable` reads are
    linearizable under the checker.
- **E3: queue engine.** Compare two designs:
  - Postgres with `SKIP LOCKED` (simple, a single region);
  - a Raft-replicated log (for example, embedded etcd raft).
  - **Acceptance:** zero lost acknowledged messages under the same fault
    injection; the DLQ catches poison messages; duplicate delivery is at most
    1% under normal operation.
  - NATS JetStream is excluded as an authority (see O16).

---

## 3. Network analytics (built now, minimal)

- **Edge** (`internal/edge/telemetry`):
  - counters and histograms;
  - mergeable sketches (count-min, HyperLogLog, top-k);
  - sampled request logs that always keep blocks, challenges and edge errors.
  - Every record carries its sample rate.
  - Telemetry drops records under backpressure and counts the drops. It never
    drops traffic.
- **Transport.** The edge sends its interval summary in `Status.Summary`,
  bounded to 64 KiB, on the existing report channel. This adds no new
  dependency.
- **CP.** The CP merges summaries per zone and serves a bounded rolling window
  (`GET /api/v1/analytics`). This is deliberately not a time-series database.
  The next step is to ship sampled logs to a column store such as ClickHouse
  through a queue. That pipeline must never feed the data plane except through
  the snapshot pipeline with diff guards (Nov 18 lesson).

## 4. Automation (built now: API semantics)

These are the C12 semantics, enforced at the API layer:

- **Explicit selectors.** Bulk operations require explicit IDs, or an
  explicit `all: true` with a confirmation token. An empty selector is an
  error, never "everything".
- **Dry run.** `?dry_run=true` on writes validates, compiles and returns the
  snapshot diff statistics (`rollout.Stats` and `rollout.Check` violations)
  without committing.
- **Optimistic concurrency.** `If-Match` with the object version. Every write
  returns `X-Config-Revision`.
- **Change budgets.** The rollout guard holds snapshots whose sections shrink
  or grow beyond limits until someone explicitly calls
  `POST /api/v1/config/rollout/approve`.
- **Staged delivery.** All automation flows through the same cohort rollout,
  so a bad automated change reaches the canary first.

Terraform and other providers should model resources by hand, with stable
diffs, instead of generating them from the API. That work is out of scope
until the API stabilises.

## 5. When to revisit

| Trigger | Action |
|---|---|
| A customer use case needs per-request logic that config rules cannot express | Start E1 |
| Compute exists and needs durable state | Start E2 and E3. Ship `eventual` KV first, because a snapshot-distributed read-only KV covers many cases with no new service |
| Analytics queries outgrow the CP's in-memory window | Add the queue to column-store pipeline |
| Rate-limit accuracy across edges becomes a requirement | O14 global rate limiting (sketch exchange), independent of storage |
