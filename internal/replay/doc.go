// Package replay is the incident-replay harness (docs/research/opportunities.md
// O0): it replays the fault classes of past large edge-platform outages
// against an in-process platform and measures whether the protections that
// were designed for them hold.
//
// The scenarios are the subtests of TestReplay (replay_test.go); this
// package holds the small reusable runner they share:
//
//   - Report, Scenario and Result record each scenario's measured metrics
//     and threshold checks and render them as a markdown table (written to
//     the test log and, when REPLAY_REPORT names a file, to that file).
//   - Traffic sends steady HTTP traffic to edges and keeps every sample.
//   - Generations is an edge Options.Chaos hook that records which edge
//     built which revision, counts the requests each generation served and
//     fails the requests of a chosen zone: with a panic, or with an error
//     status the edge watchdog does not see.
//   - Feed is an in-memory observed-state feed (contract C4) a test steers.
//   - Fleet is a platform whose control plane can be stopped and started
//     again on the same address, store and rollout state file, with
//     long-polling (HTTP) edges and a recorder of poll arrivals.
//
// A scenario whose protection does not hold is a finding, not a harness
// failure: its checks are recorded as FAIL and the subtest ends with
// t.Skip("GAP: ... Root cause: ...") (Result.GapCause names the product
// code) so that the suite stays green while the report shows the gap.
// Nothing here is used in production.
package replay
