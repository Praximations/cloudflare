package edge

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
)

const (
	// maxAlarms bounds Status.Alarms.
	maxAlarms = 64
	// maxAlarmIDLen bounds the certificate ID inside an alarm.
	maxAlarmIDLen = 128
	// maxTunnels bounds Status.Tunnels.
	maxTunnels = 4096
	// reportTimeout bounds one Source.Report call.
	reportTimeout = 5 * time.Second
	// finalReportTimeout bounds the report sent at shutdown.
	finalReportTimeout = 2 * time.Second
)

// Alarm names (Status.Alarms). Alarms never stop serving.
const (
	AlarmStale              = "stale"
	AlarmLoadWarnings       = "load_warnings"
	AlarmWatchdogNoFallback = "watchdog_no_fallback"
	AlarmLKGWriteFailed     = "lkg_write_failed"
	AlarmCertExpiringPrefix = "cert_expiring:"
	AlarmCertExpiredPrefix  = "cert_expired:"
)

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
	st := configsync.Status{
		EdgeID:   e.o.EdgeID,
		Reported: now,
		Cohort:   e.o.Cohort,
		Labels:   maps.Clone(e.o.Labels),
	}
	e.mu.Lock()
	if e.cur != nil {
		st.Applied = e.cur.gen.ver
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
	e.mu.Unlock()

	if u := e.checker.Unhealthy(); len(u) > 0 {
		st.Unhealthy = u[:min(len(u), maxUnhealthy)]
	}
	if t := e.tunnels.Connected(); len(t) > 0 {
		st.Tunnels = t[:min(len(t), maxTunnels)]
	}
	return st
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
	if g != nil {
		var certs []string
		for _, c := range g.certs {
			id := clip(c.id, maxAlarmIDLen)
			switch {
			case !now.Before(c.notAfter):
				certs = append(certs, AlarmCertExpiredPrefix+id)
			case c.notAfter.Sub(now) < e.o.CertExpiryWarning:
				certs = append(certs, AlarmCertExpiringPrefix+id)
			}
		}
		slices.Sort(certs)
		certs = slices.Compact(certs)
		out = append(out, certs[:min(len(certs), maxAlarms-len(out))]...)
	}
	slices.Sort(out)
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

// reportLoop reports every ReportInterval and whenever poked (after swaps,
// reverts and rejections).
func (e *Edge) reportLoop(ctx context.Context) {
	t := time.NewTicker(e.o.ReportInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.reportCh:
		}
		e.reportOnce(ctx, reportTimeout)
	}
}

// reportOnce sends one status report with the summary of the telemetry
// interval it ends. A summary whose encoding exceeds the bound is dropped
// (and counted); the status is sent without it. Errors are logged at debug:
// the next interval reports again.
func (e *Edge) reportOnce(ctx context.Context, timeout time.Duration) {
	st := e.baseStatus(e.now())
	if b, ok := e.encodeSummary(e.collector.Rotate()); ok {
		st.Summary = b
	} else {
		e.summaryDrops.Inc()
		e.log.Warn("telemetry summary too large for the status report; dropped", "limit_bytes", e.maxSummary)
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := e.o.Source.Report(rctx, st); err != nil {
		e.reportErrors.Inc()
		e.log.Debug("status report failed; retrying at the next interval", "err", err)
	}
}
