# Incident replay results (O0)

The O0 harness (`internal/replay`) replays the fault classes behind the verified incidents against an in-process fleet. The fleet runs real listeners, the real long-poll sync path, the real control API and the real rollout gates. Each scenario is a subtest of `TestReplay`. It asserts the hypothesis threshold and passes only if the protection held. If a protection fails, the result is a **finding**: the report records FAIL with the measured numbers, and the subtest ends with `t.Skip("GAP: ... Root cause: ...")`, naming the product code, so the suite stays green. Product fixes come in separate packages. This harness does not change product code.

Run it with `make replay`. The report goes to `bin/replay-report.md`. Alternatively, run `REPLAY_REPORT=<file> go test -race -count=1 -v -run TestReplay ./internal/replay/...`. The suite is skipped under `-short`.

**Version measured.** This document describes the tree at `bbf3c74` (the W2 changes: the WAF regex prefilter, the ACME challenge lane, the rotation request ID, the ACME CA flag and status warnings, the analytics summary queue), with uncommitted edits to code comments, a benchmark file and documentation only (no other code change). The previous version of this document described `8e7dc82`, where 11 of 16 scenarios passed and five were findings (F1, F2, F3, F4 and F8). The commits in between fixed all eight findings; the [Findings](#findings) section says what changed, where and in which commit.

**Status 2026-12-20 (work-in-progress tree: commit `4cd917f` plus uncommitted fixes).** N1 and N2 are fixed (see [New observations](#new-observations)), and a 17th scenario, [R8c](#r8c-adding-a-signature-algorithm-trust-before-require), was added. On that tree, `go test -race -count=20 -timeout 45m -v -run 'TestReplay/R(1|2|8)' ./internal/replay/` passed 160 of 160 scenario runs (R1, R1b, R2, R2b, R2c, R8a, R8b and R8c, 20 each; 0 GAP; 828 s wall). Twenty `-race` iterations exceed `go test`'s default 10 min timeout, hence `-timeout 45m`. The other nine scenarios were not re-run on that tree, and the rest of this document still describes `bbf3c74`.

**Status 2026-12-20, wave 2 start (uncommitted tree on top of `f6c1aba`).** An 18th scenario, [R8d](#r8d-adding-ml-dsa-65-dual-sign-trust-require), rehearses the move from Ed25519 to Ed25519 + ML-DSA-65 config signatures with the real ML-DSA-65 signer. On that tree `go test -race -p 2 -count=3 -v -run 'TestReplay/R8d$' ./internal/replay/` passed 3 of 3 runs and one normal-build run passed. The other 17 scenarios were not re-run on that tree.

**Status 2026-12-22, wave 2 round 2 (the commits that follow `0fffb60`).** No scenario was added: connector keys, the rotation of the platform secret and HSTS are covered by end-to-end tests in `internal/e2e`, not by a replay, and `internal/replay` is unchanged since `80e418e`. On this tree one normal-build run, `go test -count=1 -v -run TestReplay ./internal/replay/`, passed all 18 scenarios (0 GAP, about 70 s). No `-race` run was made, so the flake counts below still stand for the trees they name.

**Status 2026-12-24, configs that older edges can read (uncommitted tree on top of `74670a9`).** A 19th scenario, [R8e](#r8e-a-later-builds-settings-in-a-mixed-fleet), runs a fleet of two versions whose control plane sends settings that only the newer version knows. On this tree one normal-build run, `REPLAY_REPORT=<file> go test ./internal/replay -run TestReplay -count=1 -v` with Go 1.27.5, passed all 19 scenarios (0 GAP, `TestReplay` 85.4 s, slowest R8e with 14.1 s). No `-race` run was made. Builds of other programs ran on the same machine during the first scenarios.

**Status 2026-12-24, signatures checked before decoding (uncommitted tree on top of `d7ab43e`).** No scenario was added: answers of a host in the control plane's place are covered by tests in `internal/edge`, `internal/configsync` and `internal/assemble`, not by a replay. On this tree one race-detector run, `go test -race -count=1 -v -run TestReplay ./internal/replay/...` with Go 1.27.5, passed all 19 scenarios (0 GAP, `TestReplay` 113.0 s, slowest R9 with 20.6 s). Three soft checks read FAIL, the same as in earlier runs under `-race`: the unweighted H1 share in R1 and R1b, and R9's CPU-time check. Other programs ran on the same machine.

## Summary

| ID | Fault class (incident) | Protection under test | Result (4 of 4 runs) | At `8e7dc82` |
|----|------------------------|-----------------------|----------------------|--------------|
| R1 | panic path in a rarely used action (2025-12-05) | canary first, edge watchdog revert to LKG, rollout halt | **PASS** (soft: H1's 1% not testable on this harness's raw traffic) | PASS |
| R1b | the same fault answering HTTP 500, invisible to the watchdog (2025-12-05) | the control plane's 5xx gate alone | **PASS** (same soft note) | PASS |
| R2 | generated artifact grows past the guard (2025-11-18) | diff guard holds, approval starts a staged rollout | **PASS** | PASS |
| R2b | a generated list *doubles*, alone in its section (2025-11-18) | diff guard with default limits | **PASS** | FAIL (F2) |
| R2c | one generated list doubles next to a larger one (2025-11-18) | diff guard, per artifact | **PASS** | FAIL (F8) |
| R3a | empty selector / bulk delete at the API (2026-02-20) | API refuses empty selectors; no collection-wide delete | **PASS** | PASS |
| R3b | mass delete one by one, fast (2026-02-20) | diff guard shrink rule | **PASS** | PASS |
| R3c | mass delete one by one, paced (2026-02-20) | change budget over time (O9) | **PASS** | FAIL (F3) |
| R4 | newer input cannot be parsed (2023-10-04) | edge rejects the unknown schema, keeps serving, alarms `stale`, reports why | **PASS** | PASS (soft F5, F6) |
| R4b | old signed data ages out (2023-10-04) | `cert_expiring` before expiry; `cert_expired` whenever an expired cert is served | **PASS** (H3 as written, with the share of validity set to 0.5) | PASS (soft F7) |
| R5 | topology shrinks to one location (2025-07-14) | DNS answer-set floors; stale feed ignored | **PASS** | PASS |
| R6 | loss of the control plane (2023-11-02, 2025-06-12) | fail static, `stale` alarm, reconvergence | **PASS** | PASS |
| R7 | reconnect herd after a CP restart (2025-09-12) | jittered reconnect backoff | **PASS** | FAIL (F1) |
| R8a | break-before-make key rotation (2025-03-21) | edges refuse configs not signed by a trusted key; rollout halts | **PASS** (see N1: the halt came from a non-canary edge in 1 of 4 runs, 4 of 19 with the flake runs; N1 fixed since) | PASS |
| R8b | make-before-break key rotation | every rotation step applies cleanly | **PASS** | PASS |
| R8c | adding a signature algorithm (test algorithm), trust before require | the safe order applies; requiring early is contained to the edge that did it | **PASS** (added 2026-12-20, not in the 4 runs) | not run |
| R8d | adding ML-DSA-65: dual-sign, trust, require | as R8c, with the real ML-DSA-65 signer; a control plane that loses its ML-DSA key is halted at the canary | **PASS** (added 2026-12-20, wave 2 start; 3 of 3 `-race` runs and 1 normal run, not in the 4 runs) | not run |
| R8e | the control plane sends settings that part of the fleet does not have (no incident: an upgrade that is not finished) | an edge ignores a setting it does not know, answers 503 `edge_too_old` for a zone that needs one, and reports both; the rollout gate counts those answers as requests and not as errors | **PASS** (added 2026-12-24; 1 normal run, not in the 4 runs) | not run |
| R9 | CPU-explosive rule (2019-07-02) | API cost bound, RE2, evaluation budget, per-zone CPU share | **PASS** (soft under `-race`: the CPU-time check) | FAIL (F4) |

**16 of 16 scenarios pass.** Every outcome was the same in the four measured runs on 2026-12-13 (three `go test -race -count=1 -p 2 -v ./internal/replay/...` runs and one normal-build run) and in 15 further `-race` runs of the same tree made only to count flakes (their numbers are not used in the ranges below). That is **0 flakes in 304 scenario runs** of this version (19 runs of 16 scenarios). By the rule of three, the 95% upper bound on the flake rate is 3/304, about **0.99%**: O0's "at most 1%" is now shown, with no margin. A bound of 0.5% would need about 600 flake-free scenario runs.

The soft checks that read FAIL (soft) were: the unweighted H1 share in R1 and R1b in every run; under `-race`, R9's CPU-time check in every run; and once in the 15 flake runs, R9's isolation check under the budget-sized rule, which is soft under `-race` (x2.5, 4.28 -> 10 ms against a bound of 9.28 ms). Two new observations are not scenario failures: **N1**, in R8a a non-canary edge was offered the candidate first, in 4 of the 19 runs, because the rollout proposed it on a stale view of the edges; and **N2**, three report lines of the harness that say less than they seem to (see [New observations](#new-observations)).

Runtime per run:

| Run | Wall time (`go test`, with compile) | `TestReplay` | Slowest scenario |
|-----|-------------------------------------|--------------|------------------|
| `-race` (3 measured runs) | 79.2-81.2 s | 70.8-73.7 s | R9, 17.9-20.2 s |
| `-race` (15 flake runs) | 76.1-83.0 s | 69.7-75.2 s | R9, 17.7-18.8 s |
| normal build | 60.9 s | 54.8 s | R6, 8.2 s (R9 7.1 s) |

The brief's limits are 20 s per scenario and 3 min per suite; O0's own budget is 15 min. The suite meets both suite limits. **R9 under `-race` is at the per-scenario limit**: 17.7-20.2 s over the 18 `-race` runs, over 20 s once (20.19 s, in the third measured run). In the normal build it takes 7.1 s.

The package also holds `TestChallengeLaneUnderNormalBakes` (the W2 challenge lane, outside `TestReplay`) and four unit tests of the harness. They passed in every run; see [Outside TestReplay](#outside-testreplay).

**Test machine:** 4 shared CPUs (2.3 GHz Xeon), Go 1.24.7. Other engineers' tests may run on the same host at the same time; none were running when the measured runs started, but the host was not watched during them. Every edge, the control plane and the clients run in one process on loopback. All timings below come from that setup. Read them as orders of magnitude, not production latencies.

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
  - A soft check is recorded as `FAIL (soft)` and does not fail the scenario. R9 makes its two CPU-time checks soft under `-race` only (see R9).
  - A missing hook marks the scenario SKIPPED.
  - The markdown table goes to `t.Log` and to `$REPLAY_REPORT`.
- Unit tests of the harness itself (`harness_test.go`) cover the GAP message, the H1 share helper, the halt attribution and `withDefaultLogger`, which restores the `log` package after swapping `slog`'s default logger. R4 no longer uses that helper: the file source now takes a logger (F6).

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
- **cohort-weighted** (the hard check): each edge's own share of bad-revision answers, weighted by its cohort's traffic under O1 (canary 1%, the other edges 99% between them). This equals 1% times the canary's own share whenever only the canary built the revision, so it holds exactly when the blast radius stays in the canary cohort. If the bad revision reaches other edges, it rises with them; in the mutation run of R1b below, without the 5xx gate, it was 96.1%.

**Measured:**
- Edges that built the bad revision: **1 of 5 (20%)**, always the canary. Non-canary edges targeted: 0.
- Exposure: **40-168 ms**, with 20-90 requests in it. The bad revision answered **1-2** of them: the panicking request (502) in every run, and in 2 of the 4 runs one more request for the other zone.
  - Raw share: **1.1-5.0%** (1 of 90 to 1 of 20). The canary's own share: 5.6-25%.
  - Cohort-weighted share: **0.06-0.25%**.
- First panic until every edge was back on stable: **16-44 ms**.
- Change until the rollout halted: 39-147 ms. In all 4 runs the halt came from the canary's own report, for example `rejected by edge-0: watchdog: 1 recovered panic(s) within 8ms of applying revision 13 (limit 1)` (5-13 ms in the four runs): the watchdog reverts on the first recovered panic (`MaxPanics` 1) and reports it before the control plane's panic gate sees the counter.
- The canary's `Status.Reverted` was 13 -> 12. After the rest of the plan's bakes plus 1 s of observation, nobody else received revision 13.
- **The control-plane gate is exercised.** With the watchdog's revert disabled by a temporary build overlay (a `VerdictRevert` from the watchdog turned into `VerdictInconclusive` in `Edge.checkWatchdog`, `internal/edge/edge.go`; no tree change), R1 still halted at the canary, 137 ms after the change, on `panics on edge-0: 3` from the control plane's panic gate. It failed only its "canary reverted by its watchdog" check. The bad revision answered 8 of 80 requests (10% raw, 0.50% weighted), and every edge was on stable 92 ms after the first panic.

**Verdict.** "Only the canary, back on LKG within 120 s" holds (at most 44 ms). H1's 1% bound holds only with the canary cohort weighted to O1's 1% of traffic. On this harness's raw traffic the exposure share was 1.1-5.0%, so the bound itself is **not testable here**: it depends on cohort sizing, which a fleet of 5 equal edges cannot show.

### R1b: the same fault, invisible to the watchdog

**Setup.** As R1, but the killswitch's fault answers **HTTP 500** without a panic and without an edge-error header, as FL1's Lua exception did on Dec 5. The edge watchdog judges panics and edge errors only, so it marks the revision good. The control plane's 5xx gate compares the canary's 5xx ratio with the control cohort's once both served `MinRequests` 20 requests. The canary bakes 800 ms (the later stages 200 ms) so that the gate has its evidence within the bake.

**Measured:**
- Edges that built the bad revision: **1 of 5**, always the canary. Non-canary edges targeted: 0.
- Halt reason in all 4 runs: `5xx ratio 0.48-0.50 on candidate vs 0.0000 on control (delta ... > 0.0200)`. The canary's watchdog did not act.
- Change until halted: **239-345 ms**. First 500 until every edge was back on stable: **231-281 ms**. The halt retargets the canary to the stable revision.
- Exposure: 240-372 ms with 120-190 requests. The bad revision answered 24-28 of them, 12-14 of which were the injected 500s.
  - Raw share: **14.7-20.0%**. The canary's own share: 74-100%.
  - Cohort-weighted share: **0.74-1.00%**. The bound is met exactly (1.00%) in the normal-build run, where every canary request in the exposure was on the bad revision.
- With the 5xx comparison disabled by a temporary build overlay (the `cr-kr > MaxErrorRateDelta` test in `gateFailureLocked`, `internal/rollout/controller.go:574`), the bad revision reached **5 of 5 edges** and never left them, it answered 15,212 of 15,710 requests (96.8% raw, 96.1% weighted), and R1b reported FAIL. So R1b is what covers the control plane's 5xx gate.

**Verdict.** The control-plane gate alone contains a fault the watchdog cannot see, at the canary stage. The same H1 caveat as R1 applies.

### R2: generated artifact grows past the guard (Nov 18 2025 class)

**Setup.** 5 edges, normal lane. A firewall rule reads a list of 500 items of about 600 bytes each. The list is replaced by 2,000 such items, so the `lists` section grows from 294.5 KiB to 1.2 MiB (x4.00).

**Measured:**
- Held by the guard: `lists x4.00; list_items x4.00; total 297.0 KiB -> 1.2 MiB (x3.97); list bot_features 293.0 KiB -> 1.1 MiB (x4.00), 500 -> 2000 items (x4.00)`. The last part is the new per-artifact measure (F8). Change until held: 57 ms in the normal build, 0.66-0.89 s under race.
- Edges that built or were targeted with the held revision before approval: **0 of 5**, observed for 1 s.
- After approval the rollout was staged, with each edge's first build:

  | Edge | Stage | First build after approval |
  |------|-------|----------------------------|
  | edge-0 | canary | +11-177 ms |
  | edge-3 | 10% | +367-734 ms |
  | edge-2 | 50% | +718-1,205 ms |
  | edge-1, edge-4 | 100% | +1.07-1.90 s |

  Every edge had it within **1.08-1.90 s** of the approval.

**Verdict.** Supported for growth past the guard's limits. H2's doubling is replayed by R2b and R2c.

### R2b: a generated list doubles (default guard limits)

**Setup.** This replays the exact shape of the Nov 18 incident, a size *doubling*, with the default `rollout.DefaultLimits()`. Each case runs in **its own platform whose zone references only that list**, so the guard's `lists` and `list_items` sections are the list itself:
- a small list going from 60 to 120 rows of 64 B (3,840 to 7,680 B of items);
- a large list going from 1,000 to 2,000 rows of 600 B (600,000 to 1,200,000 B).

Each case must be held, and held by the grow rule on the list itself. The harness also runs `rollout.Check` on the same two configs with strict limits (any growth above x1.5, no byte floor), for comparison.

**Measured (all 4 runs).**
- **Both doublings were held.**
  - The small list was held on its own measure: `list bot_small: 60 -> 120 items (x2.00)`. Its sections, `lists` 4,066 -> 8,086 B (x1.989) and `list_items` 3,840 -> 7,680 B (x2.000), are under the sections' 1 MiB floor, so the section rule alone would not have held it.
  - The large list was held twice: `list_items: 585.9 KiB -> 1.1 MiB (x2.00)` (section) and `list bot_large: 585.9 KiB -> 1.1 MiB (x2.00), 1000 -> 2000 items (x2.00)` (artifact).
- Strict limits hold both as well.
- Edges that received a doubling before approval: 0 of 5. This number follows from the hold (a held candidate is offered to no edge); R2b does not observe it separately as R2 does, and after it approves, all 5 edges apply the revision (see N2).

**Verdict.** **PASS; F2 is fixed.** H2 ("100% of size doublings held") is supported for a list doubling alone, small or large.

### R2c: one generated list doubles next to another

**Setup.** One platform, one zone with two generated lists: 60 rows of 64 B and 1,000 rows of 600 B. The small list doubles to 120 rows.

**Measured (all 4 runs).**
- **Held**, on the list's own measure: `list bot_small: 60 -> 120 items (x2.00)`.
- The sections that sum every list hardly moved: `lists 607,112 -> 611,132 B (x1.007)` and `list_items 603,840 -> 607,680 B (x1.006), 1,060 -> 1,120 items`. Before F8 was fixed, these totals were all the guard measured, and no limit setting held the change.

**Verdict.** **PASS; F8 is fixed.** This is the more realistic Nov 18 shape: one feature file among many generated artifacts.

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
- A `PUT` of a list with `items: []` returns 200. That is an explicit full replace, not a selector. R3a runs on the immediate lane, so it measures nothing about the guard. From the guard's code (not replayed): on a guarded lane, a list that had items and is replaced by an empty one is held by the per-artifact "emptied" rule whatever its size (`judge`, `internal/rollout/guard.go:610`, applied to each list since F8's fix), and a list of at least 10 rows that loses more than 20% of them by the per-artifact shrink rule.

**Verdict.** H9 (Feb 2026 class) and H2 are supported for the empty selector.

### R3b: mass deletion one by one, fast

**Setup.** 3 edges, 20 tenant zones. A script deletes 15 zones through single-object `DELETE` calls with no pause between them. The calls took 2.0-18 ms in total.

**Measured:**
- Held, against stable: `zones 20 -> 6 (-70%)`, with proxied hosts, hosts, routes, pools and origins all down 73%. The last deletion was held after 388-435 ms.
- Edges that built the held snapshot: **0 of 3**.
- Zones an edge lost before the hold: **1 of 20 (5%)**. The first deletion was published on its own before the rest arrived, and it is within the guard's 20% budget.

**Verdict.** O2's shrink guard holds a mass delete when the deletions arrive faster than a rollout. A mass delete is not one of H2's or H9's listed kinds.

### R3c: mass deletion one by one, paced

**Setup.** The same kind of deletion: 2 edges, 20 zones. Each deletion waits until the previous revision is stable on every edge, which takes about 200 ms per step with a 100 ms bake. The scenario plans up to 12 deletions and stops at the first hold. It must be held before more than 20% of the zones are gone, by the change budget (`budget_shrink` on `zones`).

**Measured (all 4 runs).**
- **Held at the 5th deletion**, 0.81-0.84 s after the first.
- **4 of 20 zones (20%)** were removed from every edge before the hold: exactly the budget.
- The hold names the change budget: `zones: 21 -> 16 within 1h (-23%, change budget 20%; the most it had since revision 2)`, with proxied hosts, hosts, routes, pools and origins at `20 -> 15 within 1h (-25%)`. The 21 zones include the platform's own zone. Records no longer appear in the hold: the synthesised SOA, NS and dns-01 records do not count toward a shrink.

**Verdict.** **PASS; F3 is fixed.** O9's approach ("change budgets cap the rate") holds for a paced mass delete. A paced mass delete is not one of H9's three classes, so it does not decide H9.

### R4: newer input cannot be parsed (Oct 4 2023 class)

**Setup.**
- A standalone sync hub and an edge on `HTTPSource`, with the edge's MaxStale set to 1 s.
- The hub publishes a config with schema version 2, which this edge does not know. That replays version skew between a newer control plane and an older edge.
- A second part replays the same skew through `FileSource`: a newer file the edge cannot parse. The file source is built with `configsync.NewFileSourceWith` and the scenario's logger.

**Measured (all 4 runs).**
- Requests answered during the skew: **45-49 of 45-49 (100%)**. The edge stayed on revision 7 and refused the schema-2 revision 8.
- The `stale` alarm fired on the edge at **907-915 ms** and reached the control plane at **913-980 ms**.
- **The control plane learns why** (was soft finding F5): the edge's `Status.Rejected` is revision 8, with `Status.Error` `configsync: poll: edgeconfig: unsupported schema 2 (this build supports 1..1)`, and the control plane's record of the edge shows the same rejection.
- **The file source is no longer silent** (was soft finding F6): the file-source edge raised `stale` and reported `Rejected` revision 8 with `configsync: read file .../config.json: edgeconfig: unsupported schema 2 (this build supports 1..1)`, and logged the skipped file. It kept serving revision 7 (200).

**Verdict.** H7 (fail static) is supported, and so is O3's `max_stale` alarm. F5 and F6 are fixed; both checks are now hard. R4 sets up H3's replay class; H3's own clauses are measured in R4b.

### R4b: old signed data ages out (Oct 4 2023 class)

**Setup.**
- An edge with a fake clock serves a certificate valid for 3 h, from T0-1h to T0+2h, with `CertExpiryWarning` of 1 h and `CertExpiryWarningFraction` of 0.5 (H3's "half the validity window"; the product's default share is 0.25).
- No new config arrives.
- The clock advances in 151 one-minute steps, with a TLS handshake at every step.

**Measured (all 4 runs):**
- `cert_expiring` fired **1 h 30 min** before expiry: half the 3 h validity, and more than the 1 h warning.
- **0 of 30** handshakes past expiry were served without a `cert_expired` alarm.
- The expired certificate is still served as a last resort; 0 handshakes failed.
- The control plane received `cert_expired`.

**F7 is fixed.** The lead is now `max(CertExpiryWarning, min(fraction x validity, CertExpiryWarningFractionMax))`. H3 as written ("alarm at least half the validity window before expiry") is a hard check and passes, **with the share set to 0.5**. With the defaults (0.25, capped at 30 days) a 90-day certificate alarms 22.5 days ahead, a quarter of its validity, not half. The edge's documentation gives the reason: managed certificates are renewed with a third of their lifetime left, so a half would alarm on every healthy certificate. The `platform edge` binary has no flag for these options, so it always runs the defaults.

**Verdict.** "Never silently serves past expiry" is supported. "Alarm at 50% of validity" is supported when configured; the defaults deliberately alarm at 25%.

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
| stale | back to 5 after **1,030-1,032 ms** |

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
- Requests answered while the control plane was down: **513 of 513 (100%)** in every run.
- `stale` was raised on every edge **2.917-2.923 s** after the stop, against a bound of MaxStale plus the poll wait plus 1 s.
- The control plane was down for about 3.4 s. Stopping it took 1.05-1.09 s, which is the server's shutdown grace.
- After the restart:
  - every edge polled again within **181-451 ms** (83-149 ms at `8e7dc82`: the first retry is now jittered over [0.1 s, 1 s], F1's fix);
  - the post-restart change reached every edge in **0.74-3.42 s** after it was made, which is **1.16-3.80 s** after the restart (both measured when the last edge applied it);
  - `stale` cleared.
- No edge went back to an older revision. The rollout state was restored from its file.

**Verdict.** H7 is supported. The scenario covers minutes of outage, not 7 days.

### R7: reconnect herd after a control-plane restart (Sep 12 2025 class)

**Setup.** 20 edges on the HTTP long-poll path. The API listener is stopped and restarted immediately. The harness records each edge's first poll after the restart.

**Measured.**
- The largest 100 ms bucket held **3-5 of 20 edges (15-25%)**, against a bound of 50%. The histograms spread over 9-10 buckets, for example `[1 4 2 3 0 4 0 2 3 1]`, and the spread of the first polls was **683-867 ms**. At `8e7dc82` all 20 edges landed in one bucket, within 2.4-9.9 ms.
- Every edge was back within **844-928 ms**, inside the 5 s bound.
- The API was down for 1.06-1.09 s (the stop's shutdown grace).

**Verdict.** **PASS; F1 is fixed.** O8's approach ("edges reconnect with jittered exponential backoff") now holds from the first retry. H8 itself (writes accepted within 5 min of losing a provider, CP p99 under a 10x reconnect, no restart loop) is not measured; R7 shows no restart loop.

### R8a: break-before-make key rotation (Mar 21 2025 class)

**Setup.**
- 3 edges trust key A, with steady traffic. Edge 0 is the canary.
- The control plane restarts signing with key B only, then makes a change.

**Measured:**
- Requests failed: **0 of 339-426**.
- Edges that applied the B-only config: **0 of 3**.
- The control-plane restart (stop, start, edges back, rollout decided) took 1.70-2.30 s, and the rollout restored its stable revision from the edges' reports (`"edges"`). The change came after it. In these runs the restart did not hold the change for approval.
- The rollout halted **16-58 ms** after the change, on an edge's explicit rejection (`edgeconfig: no signature from a trusted key`); the apply timeout (3 s) was not involved.
- **The rejecting edge was the canary in 3 of 4 runs.** In the second `-race` run the halt read `rejected by edge-2: ...`: edge 2, not the canary, had been offered the candidate. The check "non-canary edges targeted: 0" still passed, because it reads the targets after the halt, when every edge is back on stable. Over all 19 runs of this version the halt came from edge-2 in 4 (all under `-race`) and from edge-0 in 15. See N1.

**Verdict.** H9 is supported for break-before-make (Mar 2025 class): no edge applied the untrusted config and no request failed. That a non-canary edge can stand in for the canary after a restart is N1, outside H9.

**Status 2026-12-20.** With N1 fixed, R8a halted on `rejected by edge-0` and only edge-0 was served the untrusted revision in 20 of 20 `-race` runs. R8a now checks this: "edges served the untrusted revision (each rejected it)" (threshold: only the canary, edge-0, read from each edge's `Status.Rejected`), "the halt names the canary's rejection", and "rejection reported by the canary" now requires edge-0's own rejection. The old "non-canary edges targeted" check is renamed "non-canary edges targeted with the untrusted revision after the halt" (same assertion).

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
- **0 of 647-781** requests failed.
- The rotation took 4.3-5.2 s.

**Note.** After the restart with B only, the rollout state was restored from `"edges"`, because the state file lagged the stable revision. That was handled correctly.

**Verdict.** Supported.

### R8c: adding a signature algorithm: trust before require

Added 2026-12-20 (`internal/replay/r8c_test.go`, which registers it after R8b from an `init()`); hypothesis H9 (Mar 2025 class: the safe order applies cleanly, the unsafe one is contained to the edge that took it). Not part of the `bbf3c74` runs above.

**Setup.**
- 3 HTTP-polling edges trust ed25519 key A; the control plane signs with A; canary plan; steady traffic. The new algorithm is the test-only `test-hmac-sha256`, and a source wrapper adds its signature (the control plane cannot sign with a second algorithm yet).
1. Every edge restarts trusting a key of the new algorithm too, not requiring it; a change follows.
2. The canary restarts requiring the new algorithm before configs carry it.
3. Configs carry both signatures; a change follows.

**Measured** (from the trust-split implementer's runs):
- Requests failed: **0** (of 274 and 275 across runs).
- Step 1: 3 of 3 edges reloaded their last-known-good config; 3 of 3 reported `sig_alg_unsigned`.
- Step 2: the canary applied nothing (applied 0), showed alarms `[lkg_untrusted]` and an error naming `test-hmac-sha256`; the rollout stayed complete (the rejected revision was the completed stable one).
- Step 3: the dual-signed change applied on every edge, the canary included, in about 235 ms; 2 of 2 edges that did not require the algorithm reported `sig_alg_requirable`.
- R8c takes about 4.1 s. It passed 20 of 20 `-race` runs in the 160-run batch above.

**Verdict.** Supported for adding an algorithm, with a test algorithm and a wrapper standing in for a control plane that signs with two algorithms.

### R8d: adding ML-DSA-65: dual-sign, trust, require

Added 2026-12-20, wave 2 start (`internal/replay/r8d_test.go`, registered after R8c from an `init()`); hypothesis H9 (Mar 2025 class: the safe order applies cleanly, the unsafe one is contained to the edge that took it). Unlike R8c it uses the product's ML-DSA-65 signer (`edgeconfig.NewMLDSA65Signer`, `control.Options.Signers`), with no source wrapper. Not part of the `bbf3c74` runs above.

**Setup.** 3 HTTP-polling edges (edge-0 in the `canary` cohort) trust ed25519 key A alone; the control plane signs with A; normal lane with a canary plan of 200 ms bakes; steady traffic to one zone. `check-config` is modelled in process (`checkConfigAs`: the same `TrustPolicy.Verify` and `edge.CheckConfig` the command runs; the CLI itself is covered by `TestCheckConfigMLDSA65`).
0. Wrong order: the canary restarts trusting A and ML-DSA-65 key M and requiring both before configs carry M's signature, then goes back to its former trust.
1. Dual-sign: the control plane restarts signing with A and M; a change follows.
2. Trust: every edge restarts, one at a time, trusting M too without requiring it.
3. Require: every edge restarts requiring `ed25519` and `mldsa65`; a change follows.
4. The control plane restarts without M; a change follows; then it restarts with M again, a change follows, and the held candidates are approved (2 approvals) until that change completes.

**Checks** (all must pass): no request fails; `check-config` refuses requiring `mldsa65` before dual-signing, naming it; the canary requiring it early rejects the configs, applies nothing and shows `[lkg_untrusted]`, while the rollout stays complete; the canary back on its former trust serves without alarm; the restart that adds M restores the rollout from the edges (`restored` `edges`, keys [A, M]); the dual-signed change applies on every edge, which still trust A alone; 3 of 3 last-known-good files are dual-signed; 3 of 3 edges reload them trusting M and report `sig_alg_requirable:mldsa65`; `check-config` requiring `mldsa65` accepts 3 of 3; 3 of 3 reload requiring it, with no alarm; a change applies with `mldsa65` required; the change signed without M halts the rollout at the canary (`rejected by edge-0: edgeconfig: no signature from a trusted key for mldsa65 ...`) and no other edge applies it; with M restored a change applies again after approval; the step 1 and step 3 changes see no rejection, halt or hold.

**Measured** (docs writer's runs on 2026-12-20; one normal run, then `-race -p 2 -count=3`):
- Requests failed: **0** (of 1067 in the normal run; of 1234 in the last `-race` run; the implementer reported 0 of about 1050 to 1270 per run).
- The last-known-good file grows from 2190 B (Ed25519) to 6699 B (dual-signed), +4509 B.
- Dual-signed change to applied on every edge: 251 ms (normal run), 237 ms (last `-race` run); the implementer measured 228 ms.
- Change without M to halted: 35 ms (normal run), 25 ms (last `-race` run); the implementer measured 945 ms.
- Approvals to resume after restoring M: 2. `keys_since` 7 after the restart that added M.
- Again on 2026-12-22 (one normal run), after a restart without a usable state file began to take a new revision: 0 of 1265 requests failed, the dual-signed change applied in 393 ms, 1 approval to resume after restoring M, `keys_since` 9 after the restart that added M.
- R8d takes about 9.3 s (normal run) and 9.3 to 10.8 s under `-race`.

**Verdict.** Supported for adding ML-DSA-65 with the product's own signer: the safe order applies with no failed request, the early `-require-sig-alg` is caught by the preflight and contained to the edge that took it, and once required a control plane without its ML-DSA key cannot move past the canary. Not shown: retiring Ed25519, edges of earlier builds (checked once by hand with real binaries, outside this harness), and timings at production stage lengths.

### R8e: a later build's settings in a mixed fleet

Added 2026-12-24 (`internal/replay/r8e_test.go`, registered before R9 from an `init()`); no hypothesis. Not part of the `bbf3c74` runs above.

**Setup.** 5 HTTP-polling edges that trust an ed25519 key. Edges 0 (the canary) to 2 are of this build. Edges 3 and 4 play a later build: they know the new settings. The control plane plays that later build, too. This happens in process: `testenv.LaterBuild` rewrites the configs on their way to edges 0 to 2, adds the unknown settings, and digests and signs them as the later build would. Normal lane with bakes of 600 ms, gate `MinRequests` 20. Three zones get steady traffic: one request every 20 ms.
1. One zone gets a setting that an edge may ignore (`x_test_setting`).
2. Another zone gets a requirement that this build does not meet (`x-test-need`).
3. Both are taken back, so the config is an ordinary one again.

**Checks** (all must pass) and what the run on 2026-12-24 measured:

| Check | Threshold | Measured |
|-------|-----------|----------|
| both rollouts complete, no halt, no hold, no rejection, no watchdog revert | none | none |
| every edge reports exactly what it ignores and lacks, and the config status sums it up | 3 of 5 edges, then none | none misreported |
| the ordinary config reaches every edge, with no halt, hold, rejection or watchdog revert | none | none |
| requests of the other zones that failed, on any edge | 0 | 0 |
| requests of the zone that failed on the edges of the later build | 0 | 0 |
| edges of this build that answered 503 `edge_too_old` for the zone, and nothing else that failed | 3, 0 others | 3, 0 others |
| the canary answered 503 alone for a bake before the next edge | >= 600 ms | 1300 ms |
| the canary's gate counters hold its requests and no error | >= 20 requests, 0 errors | 378 requests, 0 errors (215 of the fleet's answers were not 2xx) |
| failed requests after the ordinary config, on every edge and zone | 0 | 0 of 60 |

- Change to complete: 2005 ms for the setting an edge may ignore, 2023 ms for the one it may not.
- 7320 requests in all; 380 were answered 503 `edge_too_old`.

**Verdict.** Both kinds of setting reach the whole fleet in stages while three of five edges do not know them. Only the zone with the requirement gets errors, and only on those three edges. The gate sees the canary's requests, so it can still judge the revision. Not shown here: a requirement for DNS (names that start with `dns:`, answered REFUSED), which `TestConfigOfLaterBuild` in `internal/e2e` covers, and edges built before this version, which refuse the whole config.

### R9: CPU-explosive rule (Jul 2 2019 class)

R9 was rewritten with F4's fix: it now checks the edge's evaluation budget and the per-zone CPU share as well as the API's cost bound.

**Admission.** The attacker's rule is chosen adaptively: the first rule of a family, ordered from the most regex work per request to the least, that the API admits in a dry run (`PUT ...?dry_run=true`). The family is n copies of `http.uri matches "(.*a){k}x"`, for n = 8 down to 1 with k = 30, then k = 16, 8, 4, 2, 1. These regexes have no selective literal, so W2's prefilter does not skip them. The rule's cost is taken from the API's `phase_cost`. If no rule of the family is admitted, the cost bound protects at the API and the scenario passes there without the isolation measurement.

- In all 4 runs the API refused the 8 rules with k = 30 (1 copy: `expression cost 1253533 exceeds the limit of 750000 per rule (the edge's evaluation budget)`) and admitted **1 copy of `(.*a){16}x` at cost 680,023**.
- A phase of 2 such rules is refused with **422** (`the enabled rules cost 1360046 and 21 are reserved for the rule security.bot may add`).
- The store was unchanged by the refused rules.
- The edge's default evaluation budget is the API's phase limit: `security.DefaultPhaseBudget == policy.MaxPhaseCost == 750,000`.

**Rules measured.**
- *Budget-sized rule*: the admitted `(.*a){16}x` (680,023 units). The budget pays for it on an 8 KiB URI, so it runs on every attack request; a matching URI of that length was blocked (403) in every run.
- *The priciest regex classes*, each in a rule that fills the budget over the 8 KiB URI: `(?i)a{88}x` (case-folded literals, 746,933 units, which includes its prefilter scan; the scan passes on a URI of `a`s, so the regex runs) and `\pL{29}x` (a Unicode class, 737,374 units).
- *Heaviest admitted phase*: 11 copies of `(.*a){1}x` (65,548 units each) and the cheap rule, phase cost 721,161 (96.15% of `MaxPhaseCost`). Every regex of the phase runs on every attack request; only the zone's CPU share holds it back.
- *Field-reference phase*: 200 rules of 85 references to `http.uri` each (51,200 units), on an 8 KiB URI with a query.

**Isolation.**
- **Setup:**
  - 4 attackers each send an 8,000-byte URI every 50 ms to the attack zone.
  - 8 concurrent clients poll a victim zone without the rule every 20 ms. Each window lasts at least 2 s and until the victim has **at least 500 samples** (at most 6 s): first with a cheap rule (baseline), then with the budget-sized rule, then with the heaviest admitted phase.
  - The check is `p99 <= max(2 x baseline, baseline + 5 ms)`. It is hard in every build under the heaviest phase. Under the budget-sized rule it is hard in the normal build and soft under `-race`, where each attack request is a CPU burst of 80-90 ms, longer than the slack.
- **Measured** (806-816 victim samples per window, 0 failed):

  | Build | Victim p99 baseline | budget-sized rule | heaviest admitted phase | Attack requests (mean): baseline / budget-sized / heaviest |
  |-------|---------------------|-------------------|-------------------------|-------------------------------------------------------------|
  | normal | 2.78 ms | 1.81 ms, **x0.7** | 1.76 ms, **x0.6** | 0.80 ms / 9.0 ms / 7.2 ms, all 200 |
  | `-race` | 5.65-6.05 ms | 4.35-5.25 ms, **x0.8-0.9** | 4.82-7.47 ms, **x0.8-1.3** | 2.0-2.6 ms / 265-292 ms / 231-292 ms |

  Victim p50 was 0.25-0.30 ms in the normal build and 1.3-2.1 ms under race. Under race, 2-7 of the 30-32 attack requests in the budget-sized window were answered 503 (`policy_limited`): the attack zone was over its CPU share. Every other attack request was answered 200.

  In the 15 flake runs (`-race`, not in the table) the hard check under the heaviest phase read x0.6-1.7, always within its bound. Once, the budget-sized window read FAIL (soft): x2.5, 4.28 -> 10 ms against a bound of 9.28 ms.

**CPU per cost unit and per phase.** Sequential probes, 9 per rule, one at a time and paced to stay under the zone's share, so every probe is evaluated (all answered 200):

| Rule | normal: median, ns per unit | `-race`: median, ns per unit |
|------|-----------------------------|------------------------------|
| cheap rule | 0.50 ms | 1.21-1.85 ms |
| `(.*a){16}x`, 680,023 units | 4.06 ms, **5.2 ns** | 83-87 ms, 121-127 ns |
| `(?i)a{88}x`, 746,933 units | 7.29 ms, **9.1 ns** | 122-167 ms, 162-223 ns |
| `\pL{29}x`, 737,374 units | 4.17 ms, **5.0 ns** | 50-56 ms, 66-75 ns |

- At the evaluation budget (750,000 units) at the priciest price measured, a phase costs **6.8 ms** in the normal build and 122-167 ms under race.
- Under the heaviest admitted phase, the attack requests took 6.3 ms more than the baseline in the normal build (229-290 ms under race).
- The field-reference phase cost 0.80 ms more than the cheap rule in the normal build (3.8-6.0 ms under race).
- The check "evaluation budget bounds an admitted phase's CPU" (each of the three at most 50 ms) is hard in the normal build, where it passed, and soft under `-race`, where it read FAIL (soft) in all 3 runs (the race detector makes the regex 15-30x slower).
- At `8e7dc82` a cost unit cost about 5.4 µs, and a phase at the old limit was extrapolated to 5.4 s of CPU. The re-priced units cost 5.0-9.1 ns: about 1,000 times less per unit, because a unit now stands for about one regex NFA step.

**Verdict.**
- **PASS; F4 is fixed.** The API's bound is priced in the units the edge charges, the edge charges them before a regex runs, and the zone's CPU share keeps an attacking zone from moving another zone's p99 (x0.6-1.3 in the 4 measured runs and at most x1.7 in the 15 flake runs, against x14-17 at `8e7dc82`).
- RE2 removes catastrophic backtracking; the cost bound refuses what it prices above the limit.
- H6 is supported in the sense "policy CPU stays within the static bound": at most 6.8 ms per phase at the budget in the normal build. H6's older figure, "250 µs for 1,000 rules", is not the bound: one phase at the budget costs 3.6-6.8 ms.

## Outside TestReplay

The package's other tests ran in every run (`go test ./internal/replay/...` runs them all):

- **`TestChallengeLaneUnderNormalBakes`** (W2, the ACME challenge lane). 3 edges on the normal lane, with the canary's bake raised to 10 minutes after a control-plane restart. A dns-01 challenge is presented through the control plane's solver.
  - The challenge-only revision was on every edge's DNS **43-83 ms** after it was presented, on the `challenge` lane, instead of waiting for a 10-minute bake.
  - A challenge presented while a record change rolls takes the normal lane with it: the rollout was at its canary stage, the non-canary edges did not answer the second challenge, and the solver kept waiting.
  - PASS in all 4 runs, 4.7-5.7 s.
- **Harness unit tests** (`TestWithDefaultLoggerRestoresStdLog`, `TestGapMessage`, `TestEdgeShare`, `TestHaltLayer`): PASS in all 4 runs.

## Hypotheses

| Hypothesis | Verdict | Evidence |
|------------|---------|----------|
| **O0**: every class reproducible deterministically in under 15 min of CI; flake rate at most 1% | **Supported, the flake rate at the bound's edge** | 9 of 9 classes covered (16 scenarios). The suite runs in 55-75 s (`TestReplay`), 61-83 s with compilation. 0 flakes in 304 scenario runs of this version: 95% upper bound 0.99%. R9 under `-race` reaches the brief's 20 s per scenario (over it in 1 of 18 runs). Outcomes are deterministic; one measured detail is not: which edge's rejection halts R8a (N1). |
| **H1**: bad revision on at most 1% of requests; LKG within 120 s | **Supported only with the canary cohort weighted to O1's 1%; the 1% bound is not testable on this harness's traffic** (R1, R1b) | Only the canary built the bad revision, and every edge was back on stable within 16-44 ms (watchdog, R1) or 231-281 ms (control-plane 5xx gate, R1b). Over the exposure the bad revision answered 1.1-5.0% (R1) and 14.7-20.0% (R1b) of the raw requests, because the canary carries 20% of this harness's traffic; weighted to a 1% canary cohort that is 0.06-0.25% and 0.74-1.00%. After a control-plane restart, a non-canary edge can take the canary's place (N1, R8a), which cohort weighting assumes away. The p50 time to 100% of the fleet was not measured at production stage lengths. |
| **H2**: 100% of doublings, empty selectors and topology shrinks held before any edge | **Supported for the replayed kinds** | A doubling is held at the default limits, small or large (R2b), and next to a larger list (R2c). Growth past the limits is held (R2). Empty selectors are refused (R3a). Topology is protected by floors (R5). Mass deletes are held, fast (R3b) and paced (R3c). Duplicate rows were not replayed. The false-hold rate was not measured. |
| **H3**: alarm at least half the validity window before expiry; 0 silent expired serving | **Supported with the share set to 0.5; the defaults alarm at a quarter** | 0 of 30 silent (R4b). With `CertExpiryWarningFraction` 0.5 the lead was 1 h 30 min of a 3 h validity (R4b). The default share is 0.25, capped at 30 days, by design (F7), and `platform edge` exposes no flag to change it. |
| **H6** (policy CPU within the static bound) and the 2019 class | **Supported** (R9), normal build | The edge charges the API's units before a regex runs: at the 750,000-unit budget a phase costs at most 6.8 ms at the priciest class measured (9.1 ns per unit), and another zone's p99 moved x0.6-1.3 (at most x1.7 in the 15 flake runs). H6's figure of 250 µs for 1,000 rules is not the bound: a phase at the budget costs 3.6-6.8 ms. Under `-race` the CPU figures are 15-30x higher (soft). |
| **H7**: 100% served with the CP down | **Supported for minutes** (R4, R6) | 100% of 513 requests (R6) and of 45-49 (R4); `stale` after MaxStale. The 7-day horizon and the CA, storage and queues dependencies were not replayed. |
| **H8**: writes within 5 min of losing a provider; full-fleet reconnect at 10x keeps CP p99 within SLO, no restart loop | **Not tested** | Neither the provider loss nor the CP's p99 was measured. R7 tests O8's approach: reconnects are jittered from the first retry, at most 3-5 of 20 edges per 100 ms bucket (F1 fixed). R7 shows no restart loop. |
| **H9**: empty selector (Feb 2026), over-broad disable (Feb 2025) and break-before-make (Mar 2025) blocked or budgeted | **Supported for 2 of 3 classes; the third not tested** | Empty selectors are blocked (R3a) and break-before-make is blocked (R8a). Adding a signature algorithm out of order is contained to the edge that did it, with a test algorithm (R8c) and with ML-DSA-65 (R8d, 2026-12-20). The over-broad disable was not replayed. O9's change budget now exists: a paced mass delete is held at 20% of the zones (R3c, F3 fixed). |
| **H10**: RTT, failover time and mis-mapping of steered DNS | **Not tested** | These need real geography. R5 supports O10's answer-set floors: never empty, never below 3 of 5, fail open when all are down or the feed is stale. |

## Findings

All eight findings of `8e7dc82` are fixed. Each fixed scenario passed in every run of this version.

- **F1: the reconnect herd (R7). Fixed in `5c874d1`.** `configsync.Backoff` (`internal/configsync/backoff.go:32`) draws every retry, the first included, uniformly from `[d/10, d]`, where `d = backoffMin x 2^(n-1)` capped at `backoffMax`. `Edge.backoff` (`internal/edge/run.go:760`) and the other retry paths (feed poll, enrollment, token rotation) use it, and the first periodic report comes at a random phase. R7: 3-5 of 20 edges per 100 ms bucket.
- **F2: the default limits missed doublings (R2b). Fixed in `32be8a7`.** `DefaultLimits` (`internal/rollout/guard.go:468`): `MaxGrowFactor` is 2.0, compared with `>=`. Sections keep the 1 MiB floor; generated artifacts (each list, each managed ruleset) are measured one by one with small floors (50 rows, 64 KiB).
- **F3: no change budget over time (R3c). Fixed in `32be8a7`.** `rollout.Budget` (`internal/rollout/budget.go`, the check at line 349) keeps each section's peak item count over the stable revisions of the last hour (`Limits.BudgetWindow`) and holds a candidate that takes a section more than 20% below it (`budget_shrink`) or empties it (`budget_emptied`). Keyed sections (zones, lists, tunnels, edge addresses) also count removals by name. The control plane calls it through `rollout.CheckWithBudget` (`internal/control/rollout.go:765`). A budget hold stays until it is approved or reverted, and the budget is saved in the rollout state file.
- **F4: CPU-explosive rules admitted and not isolated (R9). Fixed in `a15c656`.**
  - Cost model: a regex costs its instructions per input byte, with character classes weighted (`regexCost` and `regexWeight`, `internal/policy/compile.go:342-353`), calibrated so that one unit is about one NFA step (`BenchmarkCostModel`).
  - One limit: `MaxRuleCost = MaxPhaseCost = 750,000` (`internal/policy/catalog.go:497-498`) is also the edge's default evaluation budget (`security.DefaultPhaseBudget`, `internal/edge/security/runtime.go:255`), charged before a regex runs. The managed WAF is accounted separately (12M per rule, 100M per phase).
  - Isolation: a per-zone policy CPU share (`internal/edge/security/zonecpu.go`; `DefaultZoneCPUShare` 0.25 of the edge's CPUs with a 250 ms burst, `runtime.go:272-273`). A zone over its share has its mitigating phases answered 503 `policy_limited`, never skipped. Metrics `edge_security_zone_throttled_total`, `edge_security_limit_fail_closed_total`, `edge_security_zone_cpu_seconds_total`, `edge_security_zones_throttled` (`internal/edge/metrics.go:106-135`) and the alarm `zone_throttled:<zone>`.
  - W2's regex prefilter (`bbf3c74`, `internal/policy/prefilter.go`) skips a regex whose required literals are absent and adds the scan to the static cost. It does not change R9's rules (no selective literal) except `(?i)a{88}x`, whose cost now includes its scan.
  - Remaining limit, documented in `runtime.go`: the share is per zone, so several zones of one tenant get a share each. R9 does not replay that.
- **F5: rejections were not reported (R4). Fixed in `5c874d1`.** `HTTPSource`, `FileSource` and `RoundTrip` return `*configsync.RejectError` (`internal/configsync/source.go:134`) for a config they received but cannot decode; the edge reports it in `Status.Rejected`, with the version from the envelope or the `X-Config-Epoch`/`X-Config-Rev` headers. `8369e6a` added the rollout side: a canary that reports a new rejection naming no revision after it was offered the candidate halts the rollout.
- **F6: the file source was silent (R4). Fixed in `5c874d1`.** `configsync.NewFileSourceWith` (`internal/configsync/file.go:165`) takes a logger, logs skipped and loaded files, reports rejections, and reports contact, so `stale` fires when the file cannot be read.
- **F7: the expiry warning was a fixed duration (R4b). Fixed in `5c874d1`.** The lead is `max(CertExpiryWarning, min(CertExpiryWarningFraction x validity, CertExpiryWarningFractionMax))` (`certAlarms`, `internal/edge/generation.go:185`; options in `internal/edge/edge.go`), defaults 7 days, 0.25 and 30 days. H3's 50% needs the share set to 0.5, which `platform edge` cannot do (no flag).
- **F8: the guard measured lists per section, not per artifact (R2c). Fixed in `32be8a7`.** `checkArtifacts` (`internal/rollout/guard.go:335`) measures every generated artifact on its own, on rows and bytes, in addition to the sections.

## New observations

- **N1: after a control-plane restart, a non-canary edge can be offered the candidate first (R8a).** Open at `bbf3c74`; not a scenario failure. **Fixed 2026-12-20** (`docs/DECISIONS.md` D41): the control plane takes a fresh view of the live edges, under the rollout lock, before proposing or approving and in every run of the rollout loop. A canary that reconnects after the report round (`RolloutSeedWait`) can still have a stand-in until it reports (`docs/ARCHITECTURE.md` §11).
  - What was seen: in 4 of the 19 runs of this version (1 of the 4 measured runs, 3 of the 15 flake runs, all under `-race`), R8a's rollout halted on `rejected by edge-2`, not on the canary edge-0. The outcome checks passed every time, because the stand-in edge rejected the untrusted revision and the halt put every edge back on stable.
  - Evidence: a temporary overlay of `r8_test.go` that samples the rollout's targets every 5 ms (`go test -race -count=12 -overlay <ov> -run 'TestReplay/R8a$' ./internal/replay/`) saw edge-2 targeted at stage `canary`, 9-21 ms after the change, in 2 of 12 runs, while the hub's view at the moment of the change already listed edge-0 live with cohort `canary`. With a second overlay that adds one `r.ctrl.Observe(...)` of the hub's live edges just before `r.ctrl.Propose` in `proposeLocked`, 20 of 20 runs halted on edge-0 and edge-2 was never targeted.
  - Cause: `proposeLocked` (`internal/control/rollout.go:661-679`) proposes the candidate without a fresh `Observe`. The controller takes its cohorts from the last `Observe` (`internal/rollout/controller.go:384-388`), which the rollout loop calls once per `RolloutTick` (`internal/control/rollout.go:975`; 50 ms in the harness, 2 s by default). `startRollingLocked` orders the edges from those cohorts at once (`controller.go:466-472`, `recomputeOrderLocked` at line 503). If the canary reconnected after the last `Observe`, the controller sees no canary cohort, and `stageMembership` (`controller.go:724`) makes the first edge in hash order the canary. Here that is edge-2. It is offered the candidate until the next `Observe` recomputes the order from the real cohorts.
  - Why it shows now: after a restart the edges reconnect at jittered times (F1's fix), so the canary is sometimes not yet in the view the controller last observed. At `8e7dc82` they reconnected together.
  - Impact: for up to one `RolloutTick` after a restart, a revision proposed in that window can go first to an edge outside the canary cohort, which O1's 1% exposure assumes it cannot. In R8a the stand-in rejected the revision; a revision that loads but fails would run on that edge until the gates or its watchdog act, as in R1.
- **N2: three report lines of the harness say less than they seem to.** They do not change any outcome. **Fixed 2026-12-20:** R2b and R2c now count the edges that built the doubling before the approval (key metric "held; edges that built it before the approval: N of 5"; check "doubling held" requires 0); R2's check reads "edges targeted with the held revision after 1000 ms held (before approval)"; R3c's metric is "paced deletions made" (measured: 5 of up to 12); R8a, see its status note; R1 and R1b's check is renamed "edges other than the canary targeted with or running the bad revision after the halt" (same assertion).
  - R2b and R2c: the key metric "edges reached before any approval: 0 of 5" is not measured; the harness writes 0 when the change is held. The check's "5 of 5 edges applied it" is counted after the harness approved the change. R2 observes the held revision for 1 s; R2b and R2c could do the same.
  - R3c: "paced deletions: 12 in ... ms (held after deletion 5)" prints the number of planned deletions; 5 were made.
  - R8a: "non-canary edges targeted" reads the targets after the halt, which resets them (N1).

## Gaps: what this harness cannot show

- **A real multi-host fleet.**
  - All edges share one process, one loopback interface, one clock and 4 CPUs. Latencies are scheduling noise plus loopback, and R7's reconnects are one process's goroutines waking up.
  - Every edge gets the same traffic, so the canary carries 20% of the requests. O1's 1% canary cohort, and with it H1's request share, needs a fleet whose cohorts carry production-like traffic shares (R1 and R1b report a cohort-weighted share instead).
  - A real fleet adds independent processes, kernels and NICs. It also adds real connection setup over TLS and real load-balancer behaviour in front of the API. The control plane's own p99 under a 10x reconnect, which is H8's second half, needs that fleet.
- **Network partitions.**
  - R6 and R7 stop the control plane, which is a clean partition of everything.
  - The harness cannot partition a subset of edges, make links asymmetric, drop or delay packets, black-hole long-polls with half-open TCP, or change the DNS path to the API.
  - The edge-side behaviour under those conditions is untested: `stale` timing with half-open connections and reconnect storms that partially succeed.
- **CPU and p99 under load.**
  - R9 measures relative isolation on a shared 4-CPU machine with race instrumentation in 3 of 4 runs.
  - Absolute numbers need a dedicated host, production-like traffic mixes, GC pressure, and a real request rate of thousands of RPS per edge rather than 50-400.
  - R9 replays one attacking zone. Several zones of one tenant each get their own CPU share; that is not replayed.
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
  - 30-day false-hold and false-rollback rates (H1, H2), and the change budget's behaviour over a full hour's window (R3c uses seconds of it).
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
- Every measurement in this document comes from runs on 2026-12-13, on the tree described at the top:
  - three `REPLAY_REPORT=<file> go test -race -count=1 -p 2 -v ./internal/replay/...` runs;
  - one `REPLAY_REPORT=<file> go test -count=1 -v ./internal/replay/...` run;
  - 15 more `-race` runs with the same command, used only to count flakes.
- Before the runs, `go build ./...`, `go vet ./...` and `go test -count=1 ./internal/archtest` passed, and `gofmt -l` listed no file.
- The mutation checks quoted above used `go test -overlay` with temporary copies outside the tree; the tree was not changed. Each one made its scenario fail as expected:
  - under `-race`, R1 with the watchdog's revert disabled and R1b with the 5xx gate disabled (results in the R1 and R1b sections);
  - in the normal build, each fix reverted on its own: F1 (the first retry back to a fixed `backoffMin`) made R7 fail with 20 of 20 edges in one 100 ms bucket and a spread of 0.52 ms; F2 (`MaxGrowFactor` back to 3.0) made R2b fail with neither doubling held; F8 (`checkArtifacts` returning nothing) made R2c fail, not held; F3 (`budgetWindow` set to 0) made R3c fail, never held, with 12 of 20 zones (60%) removed.
  - F4, F5, F6 and F7 were not checked this way.
- The R9 noise check of the isolation threshold quoted at `8e7dc82` (ratios 0.41-1.35 between two identical cheap windows) was not repeated on this version.
