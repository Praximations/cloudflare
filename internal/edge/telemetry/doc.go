// Package telemetry is the edge's telemetry collection (contract C5):
// metrics, mergeable sketches, sampled request logs and decision traces.
//
// Telemetry never blocks or fails a request (D6: "drop records, never
// traffic"). Everything on the request path is bounded and non-blocking:
//
//   - Metrics live in a Registry and are exposed in the Prometheus text
//     format 0.0.4. Every labelled metric has a series limit (MaxSeries);
//     beyond it new label combinations fold into one series whose label
//     values are all "__other__", and the fold is counted in
//     telemetry_series_folded_total{metric}.
//   - Sketches (CountMin, HyperLogLog, TopK) are small, deterministic and
//     mergeable, with versioned binary encodings (and JSON wrappers) so
//     summaries from many edges can be combined by analytics aggregation.
//     Keys are hashed with FNV-1a (64-bit) finalised with the MurmurHash3
//     fmix64 mixer; that hash is part of encoding version 1.
//   - The Collector turns one finished request (reqctx.Info plus status,
//     bytes and duration) into metric updates, a per-interval Summary for
//     the edge status report, and — for a sample of requests plus every
//     request with a terminating policy decision or an edge error — a
//     Record handed to a LogSink through a bounded queue. A full queue drops
//     the record and counts it; it never waits.
//
// The data plane never calls anything remote from here: a LogSink that ships
// records elsewhere runs on the collector's own goroutine, decoupled from
// requests by the queue.
package telemetry
