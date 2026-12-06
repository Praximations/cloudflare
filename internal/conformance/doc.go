// Package conformance holds cross-component tests: what the control plane
// accepts, normalises and compiles must work the same way at the edge.
// The tests drive the real components through their public APIs (the
// control.Service over a memory store, compile, and the edge security,
// access and cache runtimes) and fail on any disagreement, such as a JWKS
// the control plane accepts but the edge cannot use, a purge value the
// edge parses differently, or a compiled zone the edge builds with
// warnings or broken phases.
//
// The package has no non-test code; like the other composition roots it
// may import any internal package (internal/archtest).
package conformance
