# Incident replay results (O0)

The O0 harness (`internal/replay`) replays the fault classes behind the verified incidents against an in-process fleet. The fleet runs real listeners, the real long-poll sync path, the real control API and the real rollout gates. Each scenario is a subtest of `TestReplay`. It asserts the hypothesis threshold and passes only if the protection held. If a protection fails, the result is a **finding**: the report records FAIL with the measured numbers, and the subtest ends with `t.Skip("GAP: ... Root cause: ...")`, naming the product code, so the suite stays green. Product fixes come in a separate package. This harness does not change product code.

Run it with `make replay`. The report goes to `bin/replay-report.md`. Alternatively, run `REPLAY_REPORT=<file> go test -race -count=1 -v -run TestReplay ./internal/replay/...`. The suite is skipped under `-short`.

## Summary

| ID | Fault class (incident) | Protection under test | Result (4 of 4 runs) |
|----|------------------------|-----------------------|----------------------|
| R1 | panic path in a rarely used action (2025-12-05) | canary first, edge watchdog revert to LKG, rollout halt | **PASS** (soft: H1's 1% not testable on this harness's raw traffic) |
| R1b | the same fault answering HTTP 500, invisible to the watchdog (2025-12-05) | the control plane's 5xx gate alone | **PASS** (same soft note) |
| R2 | generated artifact grows past the guard (2025-11-18) | diff guard holds, approval starts a staged rollout | **PASS** |
| R2b | a generated list *doubles*, alone in its section (2025-11-18) | diff guard with default limits | **FAIL** (finding F2) |
| R2c | one generated list doubles next to a larger one (2025-11-18) | diff guard, per section | **FAIL** (finding F8) |
| R3a | empty selector / bulk delete at the API (2026-02-20) | API refuses empty selectors; no collection-wide delete | **PASS** |
| R3b | mass delete one by one, fast (2026-02-20) | diff guard shrink rule | **PASS** |
| R3c | mass delete one by one, paced (2026-02-20) | change budget over time (O9) | **FAIL** (finding F3) |
| R4 | newer input cannot be parsed (2023-10-04) | edge rejects the unknown schema, keeps serving, alarms `stale` | **PASS** (2 soft findings, F5 and F6) |
| R4b | old signed data ages out (2023-10-04) | `cert_expiring` before expiry; `cert_expired` whenever an expired cert is served | **PASS** (soft finding F7: H3 as written) |
| R5 | topology shrinks to one location (2025-07-14) | DNS answer-set floors; stale feed ignored | **PASS** |
| R6 | loss of the control plane (2023-11-02, 2025-06-12) | fail static, `stale` alarm, reconvergence | **PASS** |
| R7 | reconnect herd after a CP restart (2025-09-12) | jittered reconnect backoff | **FAIL** (finding F1) |
| R8a | break-before-make key rotation (2025-03-21) | edges refuse configs not signed by a trusted key; rollout halts | **PASS** |
| R8b | make-before-break key rotation | every rotation step applies cleanly | **PASS** |
| R9 | CPU-explosive rule (2019-07-02) | API cost bound, RE2, evaluation budget, isolation | **FAIL** (finding F4) |

11 of 16 scenarios pass. 5 are findings: R2b, R2c, R3c, R7 and R9. Every outcome was the same in all four measured runs on 2026-12-08 (three `go test -race -count=1 -p 2 ./internal/replay/...` runs and one normal-build run) and in a fifth `-race` confirmation run after the last edit (a comment change). The ranges below come from the four measured runs; the fifth run's numbers differ from their edges by less than 10% (for example R9's under-race p99 80 ms, x15.6, and R8a's halt 49 ms after the change). That is 0 flakes in 80 scenario runs of this version. By the rule of three, the 95% upper bound on the flake rate is about 3.8%, so O0's "at most 1%" is not yet shown; it needs about 300 scenario runs without a flake.

Runtime per run:

| Run | Wall time (`go test`) | Slowest scenario |
|-----|-----------------------|------------------|
| `-race` | 64.1-68.5 s | 7.2-8.6 s (R6 or R9) |
| normal build | 54.4 s | 6.5 s (R6) |

The brief's limits are 20 s per scenario and 3 min per suite; O0's own budget is 15 min.

**Test machine:** 4 shared CPUs, with other engineers' tests running at times. Every edge, the control plane and the clients run in one process on loopback. All timings below come from that setup. Read them as orders of magnitude, not production latencies.

## How the harness works

These are the building blocks under `internal/replay`:

- **`Fleet`** (`fleet.go`): N edges on the real HTTP long-poll path (`configsync.HTTPSource`), plus a control plane that can be stopped and restarted on the same address, with the same store file and the same tokens.
  - `internal/testenv` cannot restart its control plane (`StopControl` is final). The harness therefore builds its own fleet from `internal/assemble`, the same composition root `platform` uses.
  - `PollRecorder` timestamps every poll that arrives. R7 uses it.
- **`Generations`** (`chaos.go`): a factory for `edge.Options.Chaos`. Each config generation records which revision every edge built, how many tenant zones it carried and how many requests it served, and tags every response with `X-Replay-Rev`. It can fail the requests for one zone of one revision: by panicking (R1), or, with `Status` set, by answering that status without an `X-Edge-Error` header, which the edge counts as a 5xx but neither as a panic nor as an edge error (R1b).
- **`Traffic`** (`traffic.go`): one client per target sends a request at a fixed interval and records status, latency, `X-Edge-Error` and the revision that answered. `PauseEdge` keeps a planned edge restart from counting as an outage.
- **`Feed`** (`feed.go`): a scripted C4 fleet feed for the DNS steering floors.
- **`Report`** (`report.go`): checks and metrics for each scenario.
  - A hard check that fails makes the scenario FAIL with a GAP skip. `Result.GapCause` adds the product code responsible to the skip message and the report.
  - A soft check is recorded as `FAIL (soft)` and does not fail the scenario.
  - A missing hook marks the scenario SKIPPED.
  - The markdown table goes to `t.Log` and to `$REPLAY_REPORT`.
- Unit tests of the harness itself (`harness_test.go`) cover the GAP message, the H1 share helper, the halt attribution and the restore of the `log` package after a scenario swaps `slog`'s default logger (R4).

Nothing asserts an exact revision. Scenarios wait for `>= rev` and compare what each edge applied at a point in time.

## Scenarios and measurements

Where a value is a range, it spans the three `-race` runs and the normal run. If the normal build differs materially, its value is given separately.

### R1: panic path in a rarely used action (Dec 5 2025 class)

**Setup.**
- 5 edges, normal lane, edge 0 is the canary.
- Rollout plan: canary, then 10%/50%/100%, with a 300 ms bake per stage. Gate `MinRequests` 10.
- Edges report their status every 50 ms, well within a bake, so the control plane's own panic gate can act as well as the edge watchdog.
- Two sites, `shop` and `news`, get steady traffic: one request every 20 ms to every edge.
- The bad change is a killswitch, a PATCH to the shop zone's settings that disables one WAF rule. Its revision's chaos hook panics on requests for the shop zone, which replays the nil reference reached through a killswitch on an execute rule.

**How H1's share is measured.** H1's metric is the share of requests on the bad revision before the halt. The harness counts it over the **exposure**: from the change until every edge is back on the stable revision. Every edge gets the same traffic here, so the canary carries 20% of the requests, while O1 sizes the canary cohort at "at most 1% of traffic". The share is therefore reported twice:
- **raw**: bad-revision answers over all requests in the exposure (a soft check: H1's 1% bound is not testable with a 20% canary);
- **cohort-weighted** (the hard check): each edge's own share of bad-revision answers, weighted by its cohort's traffic under O1 (canary 1%, the other edges 99% between them). This equals 1% times the canary's own share whenever only the canary built the revision, so it holds exactly when the blast radius stays in the canary cohort. If the bad revision reaches other edges, it rises with them; in the mutation run below without the 5xx gate it was 96%.

**Measured:**
- Edges that built the bad revision: **1 of 5 (20%)**, always the canary. Non-canary edges targeted: 0.
- Exposure: **39-156 ms**, with 20-80 requests in it. The bad revision answered **2** of them in every run: the panicking request (502) and one request for the other zone.
  - Raw share: **2.5-10%** (2 of 20 to 2 of 80). The canary's own share: 12.5-50%.
  - Cohort-weighted share: **0.12-0.50%**.
- First panic until every edge was back on stable: **26-68 ms**.
- Change until the rollout halted: 38-142 ms. In all 4 runs the halt came from the canary's own report, for example `rejected by edge-0: watchdog: 1 recovered panic(s) within 4ms of applying revision 13 (limit 1)`: the watchdog reverts on the first recovered panic (`MaxPanics` 1) and reports it before the control plane's panic gate sees the counter.
- The canary's `Status.Reverted` was 13 -> 12. After the rest of the plan's bakes plus 1 s of observation, nobody else received revision 13.
- **The control-plane gate is exercised.** With the watchdog's revert disabled by a temporary build overlay (`VerdictRevert` turned into `VerdictInconclusive` in `internal/edge/edge.go`, no tree change), R1 still halted at the canary, on `panics on edge-0: 1` from the control plane's panic gate, and failed only its "canary reverted by its watchdog" check.

**Verdict.** "Only the canary, back on LKG within 120 s" holds (at most 68 ms). H1's 1% bound holds only with the canary cohort weighted to O1's 1% of traffic. On this harness's raw traffic the exposure share was 2.5-10%, so the bound itself is **not testable here**: it depends on cohort sizing, which a fleet of 5 equal edges cannot show.

### R1b: the same fault, invisible to the watchdog

**Setup.** As R1, but the killswitch's fault answers **HTTP 500** without a panic and without an edge-error header, as FL1's Lua exception did on Dec 5. The edge watchdog judges panics and edge errors only, so it marks the revision good. The control plane's 5xx gate compares the canary's 5xx ratio with the control cohort's once both served `MinRequests` 20 requests. The canary bakes 800 ms (the later stages 200 ms) so that the gate has its evidence within the bake.

**Measured:**
- Edges that built the bad revision: **1 of 5**, always the canary. Non-canary edges targeted: 0.
- Halt reason in all 4 runs: `5xx ratio 0.50-0.52 on candidate vs 0.0000 on control (delta ... > 0.0200)`. The canary's watchdog did not act.
- Change until halted: **253-355 ms**. First 500 until every edge was back on stable: **236-313 ms**. The halt retargets the canary to the stable revision.
- Exposure: 254-385 ms with 120-190 requests. The bad revision answered 24-29 of them, 12-15 of which were the injected 500s.
  - Raw share: **14.7-20%**. The canary's own share: 74-100%.
  - Cohort-weighted share: **0.74-1.00%**. The bound is met exactly (1.00%) in the run where every canary request in the exposure was on the bad revision.
- With the 5xx comparison disabled by a temporary build overlay (`internal/rollout/controller.go` line 513), the bad revision reached **5 of 5 edges** and R1b reported FAIL. So R1b is what covers the control plane's 5xx gate.

**Verdict.** The control-plane gate alone contains a fault the watchdog cannot see, at the canary stage. The same H1 caveat as R1 applies.

### R2: generated artifact grows past the guard (Nov 18 2025 class)

**Setup.** 5 edges, normal lane. A firewall rule reads a list of 500 items of about 600 bytes each. The list is replaced by 2,000 such items, so the `lists` section grows from 294.5 KiB to 1.2 MiB (x4.00).

**Measured:**
- Held by the guard: `lists x4.00; list_items x4.00; total 297.0 KiB -> 1.2 MiB (x3.97)`. Change until held: 82 ms in the normal build, 0.72-1.07 s under race.
- Edges that built or were targeted with the held revision before approval: **0 of 5**, observed for 1 s.
- After approval the rollout was staged, with each edge's first build:

  | Edge | Stage | First build after approval |
  |------|-------|----------------------------|
  | edge-0 | canary | +13-193 ms |
  | edge-3 | 10% | +373-780 ms |
  | edge-2 | 50% | +727-1,296 ms |
  | edge-1, edge-4 | 100% | +1.08-2.08 s |

  Every edge had it within **1.1-2.1 s** of the approval.

**Verdict.** Supported for growth past the guard's limits. This is not H2's doubling, which R2b and R2c replay.

### R2b: a generated list doubles (default guard limits)

**Setup.** This replays the exact shape of the Nov 18 incident, a size *doubling*, with the default `rollout.DefaultLimits()`. Each case runs in **its own platform whose zone references only that list**, so the guard's `lists` and `list_items` sections are the list itself:
- a small list going from 60 to 120 rows of 64 B (3,840 to 7,680 B of items);
- a large list going from 1,000 to 2,000 rows of 600 B (600,000 to 1,200,000 B).

For each case the harness also runs `rollout.Check` on the same two configs with strict limits (any growth above x1.5, no byte floor), to attribute the outcome.

**Measured (all 4 runs).**
- Neither doubling was held. **5 of 5 edges** applied each one without approval.
- The guard measured the small list as `lists x1.989, list_items x2.000` and the large one as `lists x2.000, list_items x2.000`.
- With strict limits, the guard **holds both**. So the measurement sees the doubling; the default limits let it through.

**Why.** The grow rule (`internal/rollout/guard.go:283`, `checkSection`) holds a section only if its new size is above `MinGrowBytes` (1 MiB) **and** more than `MaxGrowFactor` (3.0) times its old size, with a strict `>`. A doubling is under the factor whatever its size, and the small list is also under the byte floor. Lowering the factor to 2.0 would not help with the same strict comparison: an exact doubling measures x1.99-x2.00.

**Verdict.** This is **FAIL (finding F2)**. H2 ("100% of size doublings held") is falsified with the default limits.

### R2c: one generated list doubles next to another

**Setup.** One platform, one zone with two generated lists: 60 rows of 64 B and 1,000 rows of 600 B. The small list doubles to 120 rows.

**Measured (all 4 runs).**
- Not held; **5 of 5 edges** applied it without approval.
- The guard measured `lists 607,112 -> 611,132 B (x1.007)` and `list_items 603,840 -> 607,680 B (x1.006), 1,060 -> 1,120 items`.
- With strict limits (x1.5, no byte floor) it is **still not held**.

**Why.** `rollout.Stats` (`internal/rollout/guard.go:74-121`) adds every list of the platform into one `lists` section and every list item into one `list_items` section, and `checkSection` compares only those totals. One artifact that doubles among others is invisible to the grow rule at any limit setting. This is a separate root cause from F2: changing the limits cannot fix it.

**Verdict.** This is **FAIL (finding F8)**. It is the more realistic Nov 18 shape: one feature file among many generated artifacts.

### R3a: empty selectors and bulk deletes at the API (Feb 20 2026 class)

**Setup.** 25 probes, each a call that an over-eager automation could make with an empty selector:
- empty purge bodies and purges with empty `urls`, `hosts`, `prefixes` and `tags`;
- `purge_everything: false`;
- a purge with `urls: [""]`;
- list item changes with nothing or `""` to remove;
- `DELETE` on every collection: zones, records, routes, certificates, rulesets, service tokens, pools, lists, tunnels, nodes and join tokens;
- a drain of an empty node ID;
- `approve {}`.

**Measured.**
- **25 of 25** were refused with a 4xx.
- The store revision was unchanged, 8 -> 8.
- A `PUT` of a list with `items: []` returns 200. That is an explicit full replace, not a selector. R3a runs on the immediate lane, so it measures nothing about the guard. From the guard's code and R2c: if the list holds the only list items, the `list_items` section is emptied and the "emptied" rule holds it whatever its size; next to other lists it is held only if its items are more than 20% of all list items (the shrink rule, for a `list_items` section of at least 10 items).

**Verdict.** H9 (Feb 2026 class) and H2 are supported for the empty selector.

### R3b: mass deletion one by one, fast

**Setup.** 3 edges, 20 tenant zones. A script deletes 15 zones through single-object `DELETE` calls with no pause between them. The calls took 3.5-17 ms in total.

**Measured:**
- Held, against stable: `zones 20 -> 6 (-70%)`, with records, proxied hosts, routes, pools and origins all down 67-73%. The last deletion was held after 389-486 ms.
- Edges that built the held snapshot: **0 of 3**.
- Zones an edge lost before the hold: **1 of 20 (5%)**. The first deletion was published on its own before the rest arrived, and it is within the guard's 20% budget.

**Verdict.** O2's shrink guard holds a mass delete when the deletions arrive faster than a rollout. A mass delete is not one of H2's or H9's listed kinds.

### R3c: mass deletion one by one, paced

**Setup.** The same kind of deletion: 2 edges, 20 zones. Each deletion waits until the previous revision is stable on every edge, which takes about 200 ms per step with a 100 ms bake.

**Measured.**
- **Never held.**
- **12 of 20 zones (60%)** were removed from every edge in 2.56-2.90 s.

**Why.** The only guard call, `rollout.Check(r.stable, next, r.limits)` at `internal/control/rollout.go:667`, compares each candidate with the last *stable* revision. A sequence of small changes never trips the 20% shrink rule, and nothing in `internal/control` or `internal/rollout` budgets change over a time window.

**Verdict.** This is **FAIL (finding F3)**, a gap against O9's approach ("change budgets cap the rate") and C12's promise of change budgets. A paced mass delete is not one of H9's three classes, so it does not decide H9.

### R4: newer input cannot be parsed (Oct 4 2023 class)

**Setup.**
- A standalone sync hub and an edge on `HTTPSource`, with the edge's MaxStale set to 1 s.
- The hub publishes a config with schema version 2, which this edge does not know. That replays version skew between a newer control plane and an older edge.
- A second part replays the same skew through `FileSource`: a newer file the edge cannot parse. `FileSource` takes no logger, so R4 builds it with its own logger as `slog`'s default and then restores both `slog`'s default and the standard `log` package's output and flags (`slog.SetDefault` also redirects the `log` package, and restoring the previous default does not undo that).

**Measured.**
- Requests answered during the skew: **45-50 of 45-50 (100%)**. The edge stayed on revision 7 and refused the schema-2 revision 8.
- The `stale` alarm fired on the edge at **896-913 ms** and reached the control plane at **902-1,012 ms**.

**Soft findings:**
- **F5:** the control plane never learns *why*. `HTTPSource` returns the decode error to the sync loop, which backs off without calling `Load`, so `Status.Rejected` stays nil. Operators see `stale`, not "schema 2 unsupported".
- **F6:** the file source is silent. An unreadable newer file is skipped with one log line on `slog.Default`. There is no alarm, no `Rejected`, and `stale` never fires because `FileSource` has no `ContactReporter`.

**Verdict.** H7 (fail static) is supported, and so is O3's `max_stale` alarm. R4 sets up H3's replay class; H3's own clauses (alarm lead time, silent expired serving) are measured in R4b.

### R4b: old signed data ages out (Oct 4 2023 class)

**Setup.**
- An edge with a fake clock serves a certificate valid for 3 h, from T0-1h to T0+2h, with `CertExpiryWarning` of 1 h.
- No new config arrives.
- The clock advances in 151 one-minute steps, with a TLS handshake at every step.

**Measured (all 4 runs):**
- `cert_expiring` fired **59 min** before expiry, against a warning of 1 h. That is 98% of the warning; the threshold was at least 50%.
- **0 of 30** handshakes past expiry were served without a `cert_expired` alarm.
- The expired certificate is still served as a last resort; 0 handshakes failed.
- The control plane received `cert_expired`.

**Soft finding F7.** H3 *as written* ("alarm at least half the validity window before expiry") fails: 59 min is less than the 1.5 h required. The warning is a fixed duration. Its default is 7 days, which is 7.8% of a 90-day certificate.

**Verdict.** "Never silently serves past expiry" is supported. "Alarm at 50% of validity" is falsified for the product as built. The scenario passes on the brief's threshold, at least 50% of the configured warning.

### R5: topology shrinks to one location (Jul 14 2025 class)

**Setup.**
- Two edges answer DNS for a proxied name.
- The platform has 5 locations, each with an IPv4 and an IPv6 address.
- A scripted C4 feed goes through four phases:
  1. healthy;
  2. 4 of 5 locations down;
  3. 5 of 5 down;
  4. stale, with MaxStale 1 s.
- Each edge is queried every 10 ms.

**Measured (all 4 runs).**

| Feed phase | A records per answer |
|------------|----------------------|
| healthy | **5** |
| 4 of 5 down | **3** on both edges (the floor: remove at most 50%, keep at least 2) |
| all down | **5** (fail open) |
| stale | back to 5 after **1,028-1,032 ms** |

- The fewest A records in any answer was **3**.
- Empty answers: **0 of 224**, with 0 transport errors.

**Note.** The feed is observed state (C4), so it is never held for approval. Its protection is the edge-side floors.

**Verdict.** O10's answer-set floors are supported. H2's "topology shrink held" is supported in the form the design chose: floors, not a hold. H10 itself (RTT, failover time, mis-mapping) is not tested.

### R6: loss of the control plane

**Setup.**
- 3 edges on the normal lane, with MaxStale 2 s and steady traffic.
- The whole control plane is stopped (API, store and distribution) and restarted after about 0.5 s on the same address and store.
- After the restart, a change is made.

**Measured:**
- Requests answered while the control plane was down: **513-516 of 513-516 (100%)**.
- `stale` was raised on every edge **2.92-2.93 s** after the stop, against a bound of MaxStale plus the poll wait plus 1 s.
- The control plane was down for about 3.4 s. Stopping it took 1.05-1.09 s, which is the server's shutdown grace.
- After the restart:
  - every edge polled again within **83-149 ms**;
  - the post-restart change reached every edge in **0.47-4.07 s** after it was made, which is **0.56-4.16 s** after the restart (both measured when the last edge applied it);
  - `stale` cleared.
- No edge went back to an older revision. The rollout state was restored from its file.

**Verdict.** H7 is supported. The scenario covers minutes of outage, not 7 days.

### R7: reconnect herd after a control-plane restart (Sep 12 2025 class)

**Setup.** 20 edges on the HTTP long-poll path. The API listener is stopped and restarted immediately. The harness records each edge's first poll after the restart.

**Measured (all 4 runs).**
- **20 of 20 edges** landed in the same 100 ms bucket. The histogram is `[0 0 0 0 0 0 0 0 0 20]`, and the spread of the first polls was **2.4-9.9 ms**.
- Every edge was back within **940-971 ms**, inside the 5 s bound.

**Why.** In `Edge.backoff` (`internal/edge/run.go:618-629`), the first retry is `max(d/2 + jitter(d/2+1), backoffMin)` with `d = backoffMin`. That is always exactly `backoffMin` (1 s), so every edge that lost its long-poll at the same moment retries at the same moment.

**Verdict.** This is **FAIL (finding F1)**, a gap against O8's approach ("edges reconnect with jittered exponential backoff"). Later retries are jittered. At 20 edges the herd is harmless; at fleet scale, every edge arrives in the same millisecond window after a restart. H8 itself (writes accepted within 5 min of losing a provider, CP p99 under a 10x reconnect, no restart loop) is not measured; R7 shows no restart loop.

### R8a: break-before-make key rotation (Mar 21 2025 class)

**Setup.**
- 3 edges trust key A, with steady traffic.
- The control plane restarts signing with key B only, then makes a change.

**Measured:**
- Requests failed: **0 of 369-384**.
- Edges that applied the B-only config: **0 of 3**.
- The canary reported the rejection: `edgeconfig: no signature from a trusted key`.
- The control-plane restart (stop, start, edges back, rollout decided) took 1.93-2.02 s. The change came after it.
- The rollout halted (`rejected by edge-0: ...`) **43-48 ms** after the change, on the canary's explicit rejection; the apply timeout (3 s) was not involved. In these runs the restart did not hold the change for approval.
- No non-canary edge was targeted.

**Verdict.** H9 is supported for break-before-make (Mar 2025 class).

### R8b: make-before-break key rotation

**Setup.** The documented sequence, with traffic paused for each edge only while it restarts:
1. sign with A+B;
2. edges trust A+B;
3. change;
4. sign with B (with `KeysSince`);
5. edges trust B;
6. change.

**Measured.**
- **0 problems**: no rejection, halt or hold at any step.
- **0 of 793-814** requests failed.
- The rotation took 5.3-5.5 s.

**Note.** After the restart with B only, the rollout state was restored from `"edges"`, because the state file lagged the stable revision. That was handled correctly.

**Verdict.** Supported.

### R9: CPU-explosive rule (Jul 2 2019 class)

**Admission.** The attacker's rule is chosen adaptively: the first rule of a family, ordered from the most regex work per request to the least, that the API admits in a dry run (`PUT ...?dry_run=true`). The family is n copies of `http.uri matches "(.*a){k}x"`, for n = 8 down to 1 with k = 30, then k = 16, 8, 4, 2, 1. The rule's cost is taken from the API's `phase_cost`. If no rule of the family is admitted, the cost bound protects at the API and the scenario passes there without the isolation measurement.

- In all 4 runs the API refused 8, 7 and 6 copies (6 copies: `expression cost 11161 exceeds the limit of 10000`) and admitted **5 copies at cost 9,301**.
- A phase of 108 copies is refused with **422** (`phase cost 1004508 exceeds the limit of 1000000`).
- The store was unchanged by the refused rules.

**Isolation.**
- **Setup:**
  - The admitted rule runs on one zone (phase cost 9,434: 0.94% of the phase limit).
  - 4 attackers each send an 8,000-byte URI every 50 ms to that zone.
  - 8 concurrent clients poll a victim zone without the rule every 20 ms. Each window lasts at least 2 s and until the victim has **at least 500 samples** (at most 6 s), first with a cheap rule (baseline), then with the admitted rule.
  - The check is `p99 <= max(2 x baseline, baseline + 5 ms)`: a sub-millisecond baseline p99 doubles on scheduling noise alone.
- **Measured:**

  | Build | Victim p99 (samples) | Victim p50 | Attack request mean (samples) |
  |-------|----------------------|------------|-------------------------------|
  | normal | 2.75 ms (808) -> **45 ms (786), x16.6** | 0.37 ms -> 6.2 ms | 0.95 ms -> 51 ms (158) |
  | `-race` | 5.1-6.3 ms (808-816) -> 81-102 ms (528-535), **x14.0-16.1** | 1.6-1.8 ms -> 32-40 ms | 2.4-2.6 ms -> 1.41-1.50 s (8) |

  The p99 ratio varies between runs (x14-17 here; the earlier single-client version measured x18-45 with 33-200 samples), and under race the attack mean rests on only 8 requests. The outcome is far from the bound in every run.
- **Noise check of the isolation threshold.** A scratch test (added through a build overlay, not in the tree) measured two identical windows with the cheap rule 8 times per build: ratios 0.41-1.35 (normal) and 0.70-1.25 (race), and 0 of 16 trials crossed the bound.
- **CPU per cost unit.** About **5.4 µs per static cost unit** in the normal build and 152-161 µs under race. Extrapolated to a phase at `MaxPhaseCost` (1,000,000), that is **about 5.4 s of CPU per request** in the normal build, against the 50 ms soft threshold.
- **Root cause:**
  - The static cost of a regex (`internal/policy/compile.go:584-598`, `regexWeight`, `regexChunks` at line 227) is `20 + size/4` per 256 input bytes, while Go's RE2 NFA does about `size` steps per input byte, so it under-prices RE2's work by orders of magnitude.
  - The edge's runtime budget, `security.Options.PhaseBudget` (`internal/edge/security/runtime.go:94-99`, charged at `view.go:451`), counts the same static units and is not wired by any composition root.
  - Nothing isolates one tenant's policy CPU from another's.
- **A fixed cost model turns R9 into PASS without edits.** With `regexWeight` returning `20 * (regexBaseCost + size/4)` in a temporary build overlay, every rule of the family was refused (1 copy of `(.*a){1}x` already costs 14,084), and R9 passed on the API cost bound.

**Verdict.**
- This is **FAIL (finding F4)**.
- The API cost bound refuses what it prices above the limit, and RE2 removes catastrophic backtracking.
- "Other zones' p99 within 2x" is falsified, as is H6's "policy CPU never exceeds the static bound (250 µs for 1,000 rules)". 0.94% of the admitted budget already costs 51 ms per request.

## Hypotheses

| Hypothesis | Verdict | Evidence |
|------------|---------|----------|
| **O0**: every class reproducible deterministically in under 15 min of CI; flake rate at most 1% | **Supported for coverage and runtime; flake rate not yet shown** | 9 of 9 classes covered (16 scenarios). The suite runs in 54-69 s. 0 flakes in 80 scenario runs of this version (95% upper bound about 3.8%); showing at most 1% needs about 300 runs without a flake. |
| **H1**: bad revision on at most 1% of requests; LKG within 120 s | **Supported only with the canary cohort weighted to O1's 1%; the 1% bound is not testable on this harness's traffic** (R1, R1b) | Only the canary built the bad revision, and every edge was back on stable within 26-68 ms (watchdog, R1) or 236-313 ms (control-plane 5xx gate, R1b). Over the exposure the bad revision answered 2.5-10% (R1) and 14.7-20% (R1b) of the raw requests, because the canary carries 20% of this harness's traffic; weighted to a 1% canary cohort that is 0.12-0.50% and 0.74-1.00%. The p50 time to 100% of the fleet was not measured at production stage lengths. |
| **H2**: 100% of doublings, empty selectors and topology shrinks held before any edge | **Partly falsified** | Empty selectors are refused (R3a). Topology is protected by floors (R5). **A doubling is not held: not with the default limits (R2b), and not at any limit when other lists share the section (R2c).** Growth past x3 above 1 MiB is held (R2). Duplicate rows were not replayed. The false-hold rate was not measured. |
| **H3**: alarm at least half the validity window before expiry; 0 silent expired serving | **Partly falsified** | 0 of 30 silent (R4b): supported. The lead time is a fixed warning, so 50% of validity is not met (59 min against 1.5 h; F7): falsified for the product as built. |
| **H6** (policy CPU within the static bound) and the 2019 class | **Falsified** | The API refuses what it prices above the bound, but CPU per cost unit is about 5.4 µs, and another zone's p99 rose x14-17 (R9). |
| **H7**: 100% served with the CP down | **Supported for minutes** (R4, R6) | 100% of 513-516 requests; `stale` after MaxStale. The 7-day horizon and the CA, storage and queues dependencies were not replayed. |
| **H8**: writes within 5 min of losing a provider; full-fleet reconnect at 10x keeps CP p99 within SLO, no restart loop | **Not tested** | Neither the provider loss nor the CP's p99 was measured. R7 tests O8's approach (jittered reconnect backoff) and finds the first retry unjittered: 20 of 20 edges in one 100 ms bucket (F1). R7 shows no restart loop. |
| **H9**: empty selector (Feb 2026), over-broad disable (Feb 2025) and break-before-make (Mar 2025) blocked or budgeted | **Supported for 2 of 3 classes; the third not tested** | Empty selectors are blocked (R3a) and break-before-make is blocked (R8a). The over-broad disable was not replayed. Separately, O9's change budget does not exist: a paced mass delete removes 60% of zones (R3c, F3). |
| **H10**: RTT, failover time and mis-mapping of steered DNS | **Not tested** | These need real geography. R5 supports O10's answer-set floors: never empty, never below 3 of 5, fail open when all are down or the feed is stale. |

## Findings (product defects; fixes belong to a later package)

- **F1: the reconnect herd (R7).** `internal/edge/run.go` `Edge.backoff`, lines 618-629. The first retry is exactly `backoffMin` with no jitter. A fix is to jitter the first retry, for example over `[backoffMin/2, 3*backoffMin/2]`, or to use full or decorrelated jitter, without clamping the jittered value back up to `backoffMin`.
- **F2: the default limits miss doublings (R2b).** `internal/rollout/guard.go` `DefaultLimits` (line 196) and `checkSection` (line 283). The grow rule needs a factor above 3.0 (strict `>`) and a section above 1 MiB. A fix is a doubling factor of 2.0 or less with an inclusive comparison (`>=`), plus a small row or byte floor instead of 1 MiB. On its own this would turn R2b into PASS but not R2c.
- **F3: no change budget over time (R3c).** `internal/control/rollout.go:667` calls `rollout.Check` against the stable revision only, and `internal/control` does not accumulate change. A fix is to budget each section's cumulative shrink and growth over a window, for example 20% per hour against the oldest stable revision in the window, and hold when the budget is exceeded.
- **F4: CPU-explosive rules are admitted and not isolated (R9).**
  - `internal/policy/compile.go` (`regexWeight`, `regexChunks`, the cost at lines 584-598) under-prices RE2.
  - `internal/edge/security/runtime.go` `Options.PhaseBudget` exists but is never wired, and counts the same static units.
  - Nothing bounds or isolates per-tenant policy CPU on the edge.
  - A fix is to re-derive the regex weight from the NFA's work (about program size per input byte, with a calibrated ns-per-step constant checked by a benchmark), add a CPU-time-aware phase budget that fails the phase through FailMode, and isolate CPU per tenant.
- **F5: rejections are not reported (R4, soft).** `internal/configsync/httpsource.go`, around lines 360-445 (poll and decode). A decode or schema error never reaches `Status.Rejected`, so the control plane sees only `stale`.
- **F6: the file source is silent (R4, soft).** `internal/configsync/file.go` `NewFileSource`. An unreadable newer file is skipped with only a log line on `slog.Default`. There is no logger option, no alarm and no `ContactReporter`.
- **F7: the expiry warning is a fixed duration (R4b, soft).** `internal/edge/edge.go` `DefaultCertExpiryWarning` (7 days) and `generation.go` `certAlarms`. A share of the validity period would meet H3 as written.
- **F8: the guard measures lists per section, not per artifact (R2c).** `internal/rollout/guard.go` `Stats` (lines 74-121) adds every list into one `lists` and one `list_items` section, and `checkSection` compares only those totals. One list that doubles (or is truncated) next to larger lists is invisible at any limit. A fix is to measure growth and shrink per artifact (per list ID, per generated artifact kind) in addition to per section.

## Gaps: what this harness cannot show

- **A real multi-host fleet.**
  - All edges share one process, one loopback interface, one clock and 4 CPUs. Latencies are scheduling noise plus loopback, and R7's herd is one process's goroutines waking up together.
  - Every edge gets the same traffic, so the canary carries 20% of the requests. O1's 1% canary cohort, and with it H1's request share, needs a fleet whose cohorts carry production-like traffic shares (R1 and R1b report a cohort-weighted share instead).
  - A real fleet adds independent processes, kernels and NICs. It also adds real connection setup over TLS and real load-balancer behaviour in front of the API. The control plane's own p99 under a 10x reconnect, which is H8's second half, needs that fleet.
- **Network partitions.**
  - R6 and R7 stop the control plane, which is a clean partition of everything.
  - The harness cannot partition a subset of edges, make links asymmetric, drop or delay packets, black-hole long-polls with half-open TCP, or change the DNS path to the API.
  - The edge-side behaviour under those conditions is untested: `stale` timing with half-open connections and reconnect storms that partially succeed.
- **CPU and p99 under load.**
  - R9 measures relative isolation on a shared 4-CPU machine with race instrumentation in 3 of 4 runs.
  - Absolute numbers need a dedicated host, production-like traffic mixes, GC pressure, and a real request rate of thousands of RPS per edge rather than 50-400.
  - Policy CPU per rule needs profiling on the target hardware to calibrate the cost model (F4).
- **Clock skew.**
  - Every edge shares the host clock. R4b uses a fake clock for one edge only.
  - Not covered:
    - edges whose clocks disagree with the control plane, which affects MaxStale, `KeysSince`, certificate `NotBefore` and the feed's `generated` time;
    - leap or step changes;
    - a skewed edge judging a fresh feed stale, or a stale feed fresh.
- **Routing.** BGP or anycast withdrawal and the real DNS resolver path (TTL caching, negative caching) are out of scope. R5 queries the edges' authoritative answers directly.
- **Scale and duration:**
  - 100k zones and diff guard performance on large snapshots (H4a);
  - multi-provider mirrors (H4b);
  - a 7-day control-plane outage (H7);
  - 30-day false-hold and false-rollback rates (H1, H2).
- **Fault classes not replayed separately:**
  - the over-broad disable (Feb 2025, H9);
  - duplicate rows in a generated artifact, as opposed to a size change;
  - the heterogeneous-cell chaos of H5.

## Running and extending

- `make replay`, or `go test -race -count=1 -v -run TestReplay ./internal/replay/...`. To run one scenario, add `-run TestReplay/R7`.
- To add a scenario:
  1. Add a `Scenario` to the table in `replay_test.go`.
  2. Write `rN_test.go` using `Fleet`, `Generations`, `Traffic` and `Report`.
  3. Use `res.Check` for every hypothesis threshold, `res.Soft` for observations that should not fail the scenario, and `res.GapCause` to name the product code a failure points to.
  4. Use `res.Missing` for any hook that does not exist.
- Every measurement in the tables above comes from runs on 2026-12-08:
  - three `go test -race -count=1 -p 2 -v ./internal/replay/...` runs;
  - one `go test -count=1 -p 2 -v ./internal/replay/...` run.
- The mutation checks quoted above (R1 without the watchdog revert, R1b without the 5xx gate, R9 with a 20x regex weight) and the R9 noise check used `go test -overlay` with temporary copies outside the tree; the tree was not changed.
