package edge

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/security"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const (
	// maxAlarms bounds Status.Alarms (the hub's limit).
	maxAlarms = configsync.MaxAlarms
	// maxAlarmIDLen bounds the certificate or zone ID inside an alarm.
	maxAlarmIDLen = 128
	// maxTunnels bounds Status.Tunnels (the hub's limit).
	maxTunnels = configsync.MaxTunnels
	// maxStatusEntryLen bounds each entry of Status.Unhealthy and
	// Status.Tunnels (the hub's limit); longer ones are clipped.
	maxStatusEntryLen = configsync.MaxStatusEntryLen
	// maxUnhealthyBytes and maxTunnelsBytes bound the lists' encodings, so
	// a whole status (with the 64 KiB summary, the bounded identity, error
	// and alarms) stays well within configsync.MaxRequestBody (1 MiB), the
	// hub's limit on a poll that carries it.
	maxUnhealthyBytes = 256 << 10
	maxTunnelsBytes   = 128 << 10
	// reportTimeout bounds one Source.Report call.
	reportTimeout = 5 * time.Second
	// finalReportTimeout bounds the report sent at shutdown, its delivery
	// (configsync.Flusher) and the retries of its delivery included.
	finalReportTimeout = 3 * time.Second
	// finalRetryMin and finalRetryMax bound the wait between two
	// delivery attempts of the final report (doubling).
	finalRetryMin = 50 * time.Millisecond
	finalRetryMax = 500 * time.Millisecond
	// inFlightReportGrace bounds how long a report in flight when the
	// report loop stops (shutdown) may still take (reportContext), before
	// the servers drain; at most finalReportTimeout. It is a constant of
	// its own so that the final report's longer bound does not lengthen
	// every stop.
	inFlightReportGrace = 2 * time.Second
)

// Alarm names (Status.Alarms). Alarms never stop serving.
const (
	AlarmStale              = "stale"
	AlarmLoadWarnings       = "load_warnings"
	AlarmWatchdogNoFallback = configsync.AlarmWatchdogNoFallback
	AlarmLKGWriteFailed     = "lkg_write_failed"
	// AlarmRevertedWriteFailed: the reverted revisions could not be
	// persisted, so a restart could re-apply one.
	AlarmRevertedWriteFailed = "reverted_write_failed"
	// AlarmCertExpiringPrefix: a name stops being covered by a valid
	// certificate within the expiry lead, max(CertExpiryWarning,
	// CertExpiryWarningFraction of that certificate's validity, at most
	// CertExpiryWarningFractionMax) (the one a
	// handshake serves now expires, and so does every certificate that
	// would take over without a gap); the alarm names the certificate
	// whose expiry ends the coverage.
	AlarmCertExpiringPrefix = "cert_expiring:"
	// AlarmCertExpiredPrefix: no certificate of a name is valid now, and a
	// handshake serves this one, outside its validity window (expired, or
	// not valid yet), as a last resort.
	AlarmCertExpiredPrefix = "cert_expired:"
	// AlarmZoneThrottledPrefix: the policy CPU share of the zone named
	// (security.Options.ZoneCPUShare) has been failing its phases for
	// ZoneThrottledAlarmAfter or longer, without a pause of
	// security.ThrottleStreakGap: its traffic (an attack on it, or its own
	// growth) costs more policy CPU than the share pays for, and its
	// mitigating phases answer 503 policy_limited meanwhile. It clears
	// once the zone goes ThrottleStreakGap without a throttled phase. At
	// most maxZoneThrottledAlarms zones are named (by zone ID, sorted).
	AlarmZoneThrottledPrefix = "zone_throttled:"
)

// ZoneThrottledAlarmAfter is how long a zone must be throttled before
// AlarmZoneThrottledPrefix names it: far longer than the burst the share
// allows (security.DefaultZoneCPUBurst, 250 ms) and than a short spike,
// so that only a zone held back persistently is named, and short enough
// to be reported within a report interval or two of it starting.
const ZoneThrottledAlarmAfter = time.Minute

// maxZoneThrottledAlarms bounds the zone alarms, so that the certificate
// alarms keep room.
const maxZoneThrottledAlarms = 16

// Status returns what the edge would report now: identity, the applied and
// last rejected revisions, gate counters since the applied revision was
// installed, alarms, the last watchdog revert, connected tunnels, unhealthy
// origins and the telemetry summary of the current interval (without
// ending the interval; omitted if its encoding exceeds 64 KiB).
func (e *Edge) Status() configsync.Status {
	st := e.baseStatus(e.now())
	if b, ok := e.encodeSummary(e.collector.Summary()); ok {
		st.Summary = b
	}
	return st
}

// baseStatus is Status without the telemetry summary.
func (e *Edge) baseStatus(now time.Time) configsync.Status {
	st, _ := e.buildStatus(now)
	return st
}

// buildStatus is baseStatus; truncated reports that Unhealthy, Tunnels or
// TunnelAuth were cut to their bounds.
func (e *Edge) buildStatus(now time.Time) (configsync.Status, bool) {
	e.mu.Lock()
	st := e.baseStatusLocked(now)
	e.mu.Unlock()
	st.SummaryDropped = e.summaryDrops.Value()
	return st, e.addRuntimeLists(&st)
}

// baseStatusLocked is the part of the status the edge's own state makes:
// one consistent snapshot. e.mu held.
func (e *Edge) baseStatusLocked(now time.Time) configsync.Status {
	st := configsync.Status{
		EdgeID:   e.o.EdgeID,
		Reported: now,
		Cohort:   e.o.Cohort,
		Labels:   maps.Clone(e.o.Labels),

		MaxSchema: edgeconfig.SchemaVersion,
	}
	if e.cur != nil {
		st.Applied, st.AppliedDigest = e.cur.gen.ver, e.cur.gen.cfg.Digest
		st.IgnoredSettings, st.UnmetRequirements = e.cur.gen.ignored, e.cur.gen.unmet
		st.Gate = e.gateLocked()
	}
	if e.rejected != nil {
		r := *e.rejected
		st.Rejected = &r
	}
	st.Error = e.errMsg
	if e.reverted != nil {
		r := *e.reverted
		st.Reverted = &r
	}
	st.Alarms = e.alarmsLocked(now)
	return st
}

// addRuntimeLists adds what the long-lived runtimes know (unhealthy origins,
// connected tunnels), bounded; it reports whether a list was truncated.
func (e *Edge) addRuntimeLists(st *configsync.Status) (truncated bool) {
	var t1, t2, t3 bool
	st.Unhealthy, t1 = boundList(e.checker.Unhealthy(), maxUnhealthy, maxUnhealthyBytes)
	st.Tunnels, t2 = boundList(e.tunnels.Connected(), maxTunnels, maxTunnelsBytes)
	st.TunnelAuth, t3 = e.tunnelAuthStatus() // tunnel_auth_wiring.go
	return t1 || t2 || t3
}

// boundList returns the longest prefix of l with at most n entries whose
// JSON encoding fits budget bytes, each entry made valid UTF-8 and clipped
// to maxStatusEntryLen, and whether anything was cut. nil for an empty
// list. An entry is measured as the hub will: JSON decoding turns each
// invalid byte into a 3-byte U+FFFD, so an invalid entry is replaced by its
// valid form (each invalid run as one U+FFFD) before it is measured.
func boundList(l []string, n, budget int) ([]string, bool) {
	if len(l) == 0 {
		return nil, false
	}
	out := make([]string, 0, min(len(l), n))
	truncated := false
	budget -= 2 // brackets
	for _, x := range l {
		if !utf8.ValidString(x) {
			x = strings.ToValidUTF8(x, "\uFFFD")
		}
		if len(x) > maxStatusEntryLen {
			x, truncated = clip(x, maxStatusEntryLen), true
		}
		budget -= jsonStringLen(x) + 1 // and a comma
		if len(out) == n || budget < 0 {
			return out, true
		}
		out = append(out, x)
	}
	return out, truncated
}

// jsonStringLen returns the length of s encoded as a JSON string by
// encoding/json (quotes and escapes included).
func jsonStringLen(s string) int {
	n := 2
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
				n += 2
			case c < 0x20 || c == '<' || c == '>' || c == '&':
				n += 6 // \u00XX
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1, r == '\u2028', r == '\u2029':
			n += 6 // \ufffd, \u2028, \u2029
		default:
			n += size
		}
		i += size
	}
	return n
}

// encodeSummary JSON-encodes a telemetry summary; ok is false if it cannot
// be encoded within the bound.
func (e *Edge) encodeSummary(s telemetry.Summary) (json.RawMessage, bool) {
	b, err := json.Marshal(s)
	if err != nil || len(b) > e.maxSummary {
		return nil, false
	}
	return b, true
}

// ---- alarms -----------------------------------------------------------------------

// alarmsLocked returns the active alarms, sorted and bounded: the edge-wide
// alarms always fit; certificate alarms fill the remaining room. e.mu held.
func (e *Edge) alarmsLocked(now time.Time) []string {
	var g *generation
	if e.cur != nil {
		g = e.cur.gen
	}
	var out []string
	if e.staleLocked(now, g) {
		out = append(out, AlarmStale)
	}
	if g != nil && g.nWarnings > 0 {
		out = append(out, AlarmLoadWarnings)
	}
	if e.noFallback {
		out = append(out, AlarmWatchdogNoFallback)
	}
	if e.lkgFailed {
		out = append(out, AlarmLKGWriteFailed)
	}
	if e.revertFailed {
		out = append(out, AlarmRevertedWriteFailed)
	}
	out = append(out, e.dnsDefenseAlarms()...)
	out = append(out, e.trustAlarms()...) // trust_alarms.go: unsigned_config, lkg_untrusted
	out = append(out, e.connGuardAlarms(now, maxAlarms-len(out))...)
	out = append(out, e.kexAlarms(maxAlarms-len(out))...) // tlskex_wiring.go
	if e.rts.sec != nil {
		out = append(out, zoneThrottledAlarms(e.rts.sec.ThrottledZones(ZoneThrottledAlarmAfter), min(maxZoneThrottledAlarms, maxAlarms-len(out)))...)
	}
	if g != nil {
		certs := certAlarms(g.certs, now, e.o.CertExpiryWarning, e.o.CertExpiryWarningFraction, e.o.CertExpiryWarningFractionMax)
		out = append(out, certs[:min(len(certs), maxAlarms-len(out))]...)
	}
	slices.Sort(out)
	return out
}

// zoneThrottledAlarms returns the AlarmZoneThrottledPrefix alarms of
// zones (sorted by zone ID), at most room of them.
func zoneThrottledAlarms(zones []security.ThrottledZone, room int) []string {
	out := make([]string, 0, min(len(zones), max(room, 0)))
	for _, z := range zones {
		if len(out) >= room {
			break
		}
		out = append(out, AlarmZoneThrottledPrefix+clip(z.ZoneID, maxAlarmIDLen))
	}
	return out
}

// staleLocked reports the "stale" alarm: the source has not confirmed the
// config for longer than the config's MaxStale (or Options.MaxStale).
// Sources without a ContactReporter count as always in contact; before the
// first contact, the age counts from when Run started.
func (e *Edge) staleLocked(now time.Time, g *generation) bool {
	age, ok := e.contactAgeLocked(now)
	if !ok {
		return false
	}
	maxStale := e.o.MaxStale
	if g != nil && g.cfg.MaxStale > 0 {
		maxStale = g.cfg.MaxStale.D()
	}
	return age > maxStale
}

// contactAgeLocked returns how long ago the source last confirmed the
// config; ok is false for sources that cannot tell (always in contact).
func (e *Edge) contactAgeLocked(now time.Time) (time.Duration, bool) {
	if e.contact == nil {
		return 0, false
	}
	last := e.contact.LastContact()
	if last.IsZero() {
		last = e.started
	}
	if last.IsZero() {
		return 0, false
	}
	return max(now.Sub(last), 0), true
}

// ---- reporter -----------------------------------------------------------------------

// reportLoop reports every ReportInterval (ending a telemetry interval) and
// whenever poked (after swaps, reverts and rejections: a state report).
// The first periodic report comes after reportPhase, then one every
// ReportInterval.
func (e *Edge) reportLoop(ctx context.Context) {
	t := time.NewTicker(e.reportPhase())
	defer t.Stop()
	phased := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if ctx.Err() != nil {
				return // shutdown: the final report follows
			}
			if !phased {
				t.Reset(e.o.ReportInterval)
				phased = true
			}
			e.reportOnce(ctx, reportTimeout)
		case <-e.reportCh:
			if ctx.Err() != nil {
				return
			}
			e.reportState(ctx)
		}
	}
}

// reportPhase returns when the first periodic report is due: a random part
// of ReportInterval, in (0, ReportInterval]. Every periodic report sends a
// new telemetry summary, which HTTPSource delivers at once in a
// report-only POST, so edges started in the same instant (a PoP back from
// a power loss, an orchestrated upgrade) would otherwise POST in lockstep
// for the life of the process. A nil jitter, or one that returns 0, gives
// a whole interval.
func (e *Edge) reportPhase() time.Duration {
	iv := e.o.ReportInterval
	if e.jitter == nil || iv <= 1 {
		return max(iv, 1)
	}
	j := min(max(e.jitter(int64(iv)), 0), int64(iv)-1)
	return iv - time.Duration(j)
}

// reportContext bounds one Source.Report call by timeout. When ctx ends
// (shutdown stops the report loop) the call is not aborted at once: it gets
// grace more to finish, within timeout. Aborting it lost its telemetry
// summary: the final report that follows at shutdown replaced the unsent
// status (configsync.HTTPSource keeps only the newest status still to be
// sent), so the summary of the next-to-last interval never reached the
// control plane (TestEveryIntervalSummaryReachesTheHub failed so under
// load). The final report is bounded by its own timeout as before.
func reportContext(ctx context.Context, timeout, grace time.Duration) (context.Context, context.CancelFunc) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	stop := context.AfterFunc(ctx, func() {
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-rctx.Done():
		case <-t.C:
			cancel()
		}
	})
	return rctx, func() {
		stop()
		cancel()
	}
}

// reportOnce sends a periodic status report with the summary of the
// telemetry interval it ends. A summary whose encoding exceeds the bound is
// dropped and counted (Status.SummaryDropped, so the control plane can
// tell a dropped summary from a lost one); the status is sent without it.
// Errors are logged at debug: the next interval reports again.
func (e *Edge) reportOnce(ctx context.Context, timeout time.Duration) {
	e.report(ctx, timeout, true)
}

// reportState sends the current state at once (after a swap, revert or
// rejection) without ending the telemetry interval: it carries the summary
// of the last ended interval again. A source that keeps the latest report
// for its next poll (HTTPSource, which also sends each new summary at once
// in a report-only request) then loses no summary to a state report; a
// summary may thus reach the control plane more than once, as it does on
// every poll of such a source, and is identified by its interval (Start,
// End).
func (e *Edge) reportState(ctx context.Context) {
	e.report(ctx, reportTimeout, false)
}

func (e *Edge) report(ctx context.Context, timeout time.Duration, rotate bool) {
	if _, _, err := e.send(ctx, timeout, rotate, false); err != nil {
		e.reportErrors.Inc()
		e.log.Debug("status report failed; retrying at the next interval", "err", err)
	}
}

// send builds a status and hands it to the source (Source.Report, bounded
// by timeout as reportContext describes). With rotate it ends the
// telemetry interval and carries its summary, marked final
// (telemetry.Summary.Final) with final; otherwise it carries the summary
// of the last interval ended again. It returns the status, the summary of
// the interval it ended (zero without rotate) and Report's error.
func (e *Edge) send(ctx context.Context, timeout time.Duration, rotate, final bool) (configsync.Status, telemetry.Summary, error) {
	e.reportMu.Lock()
	defer e.reportMu.Unlock()
	// This report carries every change poked so far.
	select {
	case <-e.reportCh:
	default:
	}
	st, truncated := e.buildStatus(e.now())
	if truncated {
		e.statusTruncations.Inc()
	}
	var sum telemetry.Summary
	if rotate {
		sum = e.collector.Rotate()
		sum.Final = final
		b, ok := e.encodeSummary(sum)
		if !ok {
			e.summaryDrops.Inc()
			st.SummaryDropped = e.summaryDrops.Value()
			e.log.Warn("telemetry summary too large for the status report; dropped", "limit_bytes", e.maxSummary)
		}
		e.lastSummary = b
	}
	st.Summary = e.lastSummary
	rctx, cancel := reportContext(ctx, timeout, min(e.finalReportTimeout, inFlightReportGrace))
	defer cancel()
	return st, sum, e.o.Source.Report(rctx, st)
}

// finalReport sends the last report at shutdown, with the summary of the
// last telemetry interval marked final (telemetry.Summary.Final: the
// control plane then knows this boot ended cleanly), and delivers it:
// for a source that is a configsync.Flusher (HTTPSource, which otherwise
// sends a status with its next poll, and no poll follows) by Flush, for
// any other by Report. A delivery that fails is retried, after
// finalRetryMin doubling up to finalRetryMax, until it succeeds or
// finalReportTimeout has passed since the final report began; shutdown
// never waits longer. If it cannot be delivered, a Warn names the
// interval and its request count: that traffic is missing from the
// control plane's analytics (which shows it as a gap once the edge
// reports again under a new boot, or once the control plane no longer
// counts the edge as live).
func (e *Edge) finalReport() {
	ctx, cancel := context.WithTimeout(context.Background(), e.finalReportTimeout)
	defer cancel()
	st, sum, err := e.send(ctx, e.finalReportTimeout, true, true)
	f, flusher := e.o.Source.(configsync.Flusher)
	deliver := func() error {
		if flusher {
			return f.Flush(ctx)
		}
		return e.o.Source.Report(ctx, st)
	}
	attempts := 1
	if flusher {
		err = f.Flush(ctx) // Report may have left it to the next poll
	}
	for wait := finalRetryMin; err != nil && sleepCtx(ctx, wait); wait = min(2*wait, finalRetryMax) {
		attempts++
		err = deliver()
	}
	if err == nil {
		return
	}
	e.reportErrors.Inc()
	e.log.Warn("final status report not delivered; the traffic of the last telemetry interval is missing from the control plane's analytics",
		"err", err, "attempts", attempts, "within", e.finalReportTimeout,
		"interval_start", sum.Start, "interval_end", sum.End, "requests", sum.Requests, "dns_queries", sum.DNS.Queries,
		"boot", sum.Boot, "seq", sum.Seq)
}
