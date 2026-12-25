// Package configsync distributes compiled edge configurations from the
// control plane to edges and carries edge status back.
//
// The protocol is pull-based and full-state: an edge asks "anything newer than
// the version I have?" and receives a whole edgeconfig.Config. It is
// idempotent, edges cannot drift, and catching up after any outage is
// trivial. The same Source interface is served in-process (Hub, for the
// all-in-one mode and tests), over HTTP long-poll (HTTPSource), and from a
// file (FileSource, for standalone/air-gapped edges).
package configsync

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Version identifies a config.
type Version struct {
	Epoch string `json:"epoch"`
	Rev   uint64 `json:"rev"`
}

// Of returns the Version of c.
func Of(c *edgeconfig.Config) Version { return Version{Epoch: c.Epoch, Rev: c.Rev} }

// OlderThan reports whether c should replace a config at version v:
// a different epoch (store reset) or a higher revision.
func (v Version) OlderThan(c *edgeconfig.Config) bool {
	return c.Epoch != v.Epoch || c.Rev > v.Rev
}

// AlarmWatchdogNoFallback is the alarm (Status.Alarms) of an edge whose
// watchdog refused the config that it runs, while there is none to go back to:
// that config stays Applied and is Rejected too.
const AlarmWatchdogNoFallback = "watchdog_no_fallback"

// Status is what an edge reports about itself (contract C2). It feeds the
// rollout gates, health aggregation and fleet views. All fields except
// EdgeID are optional so older edges stay compatible.
type Status struct {
	EdgeID  string  `json:"edge_id"`
	Applied Version `json:"applied"` // config currently serving
	// AppliedDigest is the digest of that config: the control plane sees by
	// it whether the edge runs what it means by that revision (a store that
	// was restored from a backup counts through the same numbers again).
	// Older edges omit it.
	AppliedDigest string    `json:"applied_digest,omitempty"`
	Rejected      *Version  `json:"rejected,omitempty"`  // last config that was refused, failed to load or was reverted by the watchdog
	Error         string    `json:"error,omitempty"`     // why Rejected failed
	Unhealthy     []string  `json:"unhealthy,omitempty"` // origin keys currently considered down
	Reported      time.Time `json:"reported"`

	// Cohort is the rollout cohort ("canary" or "" for default ordering).
	Cohort string `json:"cohort,omitempty"`
	// Labels describe placement: region, provider, cell, … (free-form).
	Labels map[string]string `json:"labels,omitempty"`

	// MaxSchema is the newest config schema this edge understands. An edge
	// that reports it also runs configs with settings it does not know; one
	// that omits it is of an earlier build and refuses such a config as a
	// whole (edgeconfig.Config.IgnoredSettings).
	MaxSchema int `json:"max_schema,omitempty"`
	// IgnoredSettings are settings of the Applied config that this edge
	// does not know and ignores, as paths ("zones[].settings.early_hints"):
	// the first MaxListedSettings of them.
	IgnoredSettings []string `json:"ignored_settings,omitempty"`
	// UnmetRequirements are the edgeconfig.Zone.Requires names of the
	// Applied config that this edge does not implement. For the zones that
	// need them it answers DNS queries REFUSED (names that start with
	// edgeconfig.RequiresDNS) or requests 503 edge_too_old (every other
	// name). The first MaxListedSettings of them.
	UnmetRequirements []string `json:"unmet_requirements,omitempty"`

	// Gate holds counters since Applied was installed; rollout gates
	// compare edges on a new revision with edges still on the old one.
	Gate GateMetrics `json:"gate"`
	// Alarms are active warning conditions, e.g. "stale", "cert_expiring:<id>",
	// "load_warnings". Alarms never stop serving.
	Alarms []string `json:"alarms,omitempty"`
	// Reverted is set when the local watchdog reverted to last-known-good.
	Reverted *Revert `json:"reverted,omitempty"`
	// Tunnels lists tunnel IDs with at least one live connector on this edge.
	Tunnels []string `json:"tunnels,omitempty"`
	// TunnelAuth says, for each of Tunnels, how many connections it has by
	// what their connectors authenticated with, sorted by ID. Edges that
	// predate tunnel keys report Tunnels alone, and control planes that do
	// ignore it.
	TunnelAuth []TunnelAuthCount `json:"tunnel_auth,omitempty"`
	// Summary is the edge's telemetry summary for the last reporting
	// interval (contract C5: mergeable sketches with sample rates). Opaque
	// here; bounded to 64 KiB by the edge. Analytics aggregation decodes it.
	Summary json.RawMessage `json:"summary,omitempty"`
	// SummaryDropped counts the telemetry summaries this edge dropped
	// since it started because their encoding exceeded the bound (each
	// such interval's status is reported without a summary). It only
	// grows, so a report that overwrites another loses nothing: a gap in
	// the summaries' intervals that this count does not account for was
	// lost in transit (C5: drops are counted, never silent). Omitted by
	// edges that never dropped one, and by older edges.
	SummaryDropped uint64 `json:"summary_dropped,omitempty"`
}

// GateMetrics are request-path health counters since a config was applied.
// Requests answered 503 edge_too_old (edgeconfig.Zone.Requires) count as
// requests and not as errors.
type GateMetrics struct {
	Since      time.Time `json:"since"`
	Requests   uint64    `json:"requests"`
	Errors5xx  uint64    `json:"errors_5xx"`  // responses with status >= 500 (origin or edge)
	EdgeErrors uint64    `json:"edge_errors"` // edge-internal failures (recovered panics, module faults)
	Panics     uint64    `json:"panics"`      // recovered panics in any stage
}

// Revert describes an automatic local revert to last-known-good.
type Revert struct {
	From   Version   `json:"from"`
	To     Version   `json:"to"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// Source is the edge's view of the control plane.
type Source interface {
	// Next blocks until the config this edge should run differs from have
	// (have = last FETCHED version, so a config that failed to load is not
	// refetched in a hot loop), or ctx ends. Normally the result is newer.
	// During a staged rollout the source serves each edge its *target*
	// revision, so after an aborted rollout the result can be an OLDER
	// revision of the same epoch; edges must apply it (revert is the only
	// fast global path, D3).
	//
	// A source that received a config it cannot decode (an unsupported
	// schema, a corrupt or truncated encoding, a digest mismatch) or, with
	// a TrustSetter's policy, one that is not trusted returns a
	// *RejectError naming it, so that the edge reports the rejection
	// (Status.Rejected and Status.Error) instead of only going stale. The
	// edge keeps serving what it runs, waits, and asks again with have
	// unchanged: what cannot be verified does not decide what it asks for.
	// have moves only to a version the edge needs no config for: the one it
	// runs, one its watchdog reverted, or its last good config, which it
	// goes back to.
	Next(ctx context.Context, have Version) (*edgeconfig.Config, error)
	// Report sends edge status. The Hub records it at once; HTTPSource
	// carries it on every following poll and sends a status with a new
	// telemetry summary at once in a report-only request (see Flusher).
	Report(ctx context.Context, st Status) error
}

// MaxRejectError bounds the text of a RejectError, in bytes: it travels
// in Status.Error, and decoder messages are not under the edge's control.
const MaxRejectError = 1 << 10

// RejectError is returned by Source.Next for a config the source received
// in full but cannot decode (an unsupported schema: version skew with a
// newer control plane; a corrupt or truncated encoding, a digest mismatch,
// one larger than the source takes) or did not decode because it is not
// trusted (TrustSetter). A failure to receive (transport errors, a body cut
// short, HTTP errors, a content type that is not a config) is not a
// RejectError: the edge retries those without reporting a rejection.
//
// Version is what the config claims to be (its envelope: "epoch" and "rev"
// at the start of the encoding) or, failing that, what the server said it
// served (HTTPSource: the X-Config-Epoch and X-Config-Rev headers); the
// zero Version when neither could be read. Its epoch is always valid
// UTF-8 within edgeconfig.MaxEpochLen (a longer or invalid one is replaced
// by a bounded stand-in), so reporting it never breaks the hub's limits.
// Nothing about it is verified: an edge uses it for reporting, never to
// decide what to ask for or to run something new.
//
// Digest is set when the config arrived whole and only its signatures were
// refused: the digest of the content that was received. Err is then the
// error of edgeconfig.TrustPolicy.Verify. The edge can tell by it that the
// config is one it verified earlier.
type RejectError struct {
	Version Version
	Digest  string
	Err     error
}

func (e *RejectError) Error() string {
	if e.Err == nil {
		return "configsync: config rejected"
	}
	return clipText(strings.ToValidUTF8(e.Err.Error(), "\uFFFD"), MaxRejectError)
}

func (e *RejectError) Unwrap() error { return e.Err }

// TrustSetter is implemented by sources that can refuse a config which the
// edge would not trust before they decode it, which takes far more memory
// than receiving it (HTTPSource). edge.New hands them the edge's policy.
//
// A source that wraps another and changes its configs must not pass
// SetTrust on: the policy would judge a config that the wrapper has not
// finished. Edge.Load checks the configs of every source, after decoding.
type TrustSetter interface {
	SetTrust(edgeconfig.TrustPolicy)
}

// AnswerError is returned by Source.Next for a config that is of no use to the
// edge without being a RejectError: one that did not arrive whole, or in time,
// and one of the version the edge has. Checking it can have cost much CPU time.
type AnswerError struct{ Err error }

func (e *AnswerError) Error() string { return e.Err.Error() }

func (e *AnswerError) Unwrap() error { return e.Err }

// Flusher is implemented by sources whose Report may leave a status to be
// delivered later (HTTPSource keeps it for its next poll unless it carries
// a new telemetry summary). Flush delivers the latest reported status now,
// bounded by ctx. Edges call it at shutdown, so that their final report,
// which no poll follows, reaches the control plane, and after they refused a
// config, because they wait before the next poll. Sources that deliver
// Report synchronously (Hub, SourceFor) do not implement it; RoundTrip
// forwards it to the source it wraps.
type Flusher interface {
	Flush(ctx context.Context) error
}

// ContactReporter is implemented by sources that can tell when they last
// confirmed the edge's config with the control plane; a config refused with
// a RejectError does not count. Edges use it for the "stale" alarm
// (MaxStale). Sources without it count as always in contact.
type ContactReporter interface {
	LastContact() time.Time
}

// FeedContactReporter is implemented by feed sources that can tell when
// their feed endpoint last answered (a feed, or an empty long-poll). Edges
// use it to restart the feed loop's failure count, and so its backoff,
// once the feed answers again. A source's ContactReporter says nothing
// about its feed, which can fail on its own (a control plane without the
// feed endpoint, a proxy that routes only polls and reports, a feed the
// edge cannot decode) while config polls succeed. Feed sources without it
// restart the count only when a feed is delivered.
type FeedContactReporter interface {
	LastFeedContact() time.Time
}

// Feed is a bounded observed-state feed (contract C4): fast-changing facts
// (which edges are down) that cannot wait for a staged config rollout.
// Consumers enforce floors and max-staleness, so a wrong or stale feed can
// never withdraw more than a bounded share of capacity (Jul 14 2025 lesson).
type Feed struct {
	Epoch     string    `json:"epoch"`
	Seq       uint64    `json:"seq"` // increases with every change within an epoch
	Generated time.Time `json:"generated"`
	// MaxStale: consumers ignore a feed older than this (fail open to the
	// full set). 0 means the consumer default (5m).
	MaxStale edgeconfig.Duration `json:"max_stale,omitempty"`
	// Down lists edge node IDs (EdgeAddr.NodeID) that should not be handed
	// out in steering answers, sorted. Bounded by MaxEdges.
	Down []string `json:"down,omitempty"`
}

// FeedSource delivers feeds. Implemented by Hub and HTTPSource.
type FeedSource interface {
	// NextFeed blocks until a feed with (Epoch, Seq) different from have
	// exists, or ctx ends.
	NextFeed(ctx context.Context, have FeedVersion) (*Feed, error)
}

// FeedVersion identifies a feed.
type FeedVersion struct {
	Epoch string `json:"epoch"`
	Seq   uint64 `json:"seq"`
}
