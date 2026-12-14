package edge

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/dnsserver"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
)

// DNSDefenseOptions configures the defenses of the edge's authoritative DNS
// server against reflection, amplification and random-subdomain floods:
// response rate limiting (RRL) of UDP answers, DNS cookies and a bound on
// the UDP queries being answered at once. The zero value is the
// production default. See package dnsserver (RRLOptions, CookieOptions).
type DNSDefenseOptions struct {
	// RRLRate is the number of UDP responses per second each client
	// prefix (IPv4 /24, IPv6 /56) may receive per response class (name and
	// type for answers, zone for NXDOMAIN, delegation for referrals, one
	// for errors), with a burst of the same size; each prefix may receive
	// at most 10x this over all classes. Default DefaultDNSRRLRate (20);
	// negative disables RRL; at most MaxDNSRRLRate. TCP is never limited.
	RRLRate int
	// RRLSlip: every RRLSlip-th limited response is sent as a minimal
	// truncated reply (TC=1, so that a real resolver retries over TCP)
	// instead of being dropped. Default DefaultDNSRRLSlip (2); negative
	// never slips (every limited response is dropped).
	RRLSlip int
	// RRLExempt lists client prefixes never limited (known resolvers), at
	// most MaxDNSRRLExempt.
	RRLExempt []netip.Prefix
	// RRLLimitLoopback also limits loopback clients (127.0.0.0/8, ::1),
	// which are exempt by default: a response to a loopback source goes to
	// the edge host itself, so it cannot reflect onto a third party, and
	// local monitoring and tests query one name far above the rate.
	RRLLimitLoopback bool
	// CookiesOff disables DNS cookies (RFC 7873; on by default). A client
	// that returns a valid server cookie has proven its address and is
	// exempt from RRL.
	CookiesOff bool
	// UDPInFlight bounds the UDP queries answered at once; a query beyond
	// it is dropped unanswered (edge_dns_udp_shed_total). Default
	// DefaultDNSUDPInFlight (4096); negative is unlimited.
	UDPInFlight int
	// Now is the clock of the RRL buckets, the cookie timestamps and the
	// dns_rrl_active alarm. Default Options.Now (tests inject their own).
	Now func() time.Time
}

// DNS defense defaults and bounds.
const (
	DefaultDNSRRLRate     = 20
	DefaultDNSRRLSlip     = 2
	DefaultDNSUDPInFlight = 4096
	// MaxDNSRRLRate bounds DNSDefenseOptions.RRLRate.
	MaxDNSRRLRate = dnsserver.MaxRRLRate
	// MaxDNSRRLExempt bounds DNSDefenseOptions.RRLExempt.
	MaxDNSRRLExempt = 1000
)

// AlarmDNSRRLActive: the DNS server's RRL has been limiting responses for
// at least dnsserver.RRLActiveAfter (1m) without a pause longer than
// dnsserver.RRLActiveGap (10s): a reflection attack through this edge, a
// random-subdomain flood, or a large resolver over its budget (it is
// slipped to TCP, not blackholed; exempt it with -dns-rrl-exempt). It
// clears after dnsserver.RRLActiveClear (1m) without a limited response.
const AlarmDNSRRLActive = "dns_rrl_active"

// loopbackPrefixes are exempt from RRL unless RRLLimitLoopback.
var loopbackPrefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// check validates the options New is given.
func (d DNSDefenseOptions) check() error {
	if d.RRLRate > MaxDNSRRLRate {
		return fmt.Errorf("edge: DNSDefense.RRLRate %d above the maximum %d", d.RRLRate, MaxDNSRRLRate)
	}
	if len(d.RRLExempt) > MaxDNSRRLExempt {
		return fmt.Errorf("edge: DNSDefense.RRLExempt has %d prefixes, at most %d", len(d.RRLExempt), MaxDNSRRLExempt)
	}
	for _, p := range d.RRLExempt {
		if !p.IsValid() {
			return errors.New("edge: DNSDefense.RRLExempt holds an invalid prefix")
		}
	}
	return nil
}

// dnsDefense is the dnsserver configuration DNSDefenseOptions describe.
type dnsDefense struct {
	rrl         dnsserver.RRLOptions
	cookies     dnsserver.CookieOptions
	udpInFlight int
}

// dnsDefense applies the defaults to o.DNSDefense, registers the labelled
// cookie counter (edge_dns_cookies_total{result}) and returns the DNS
// server's defense options. now is Options.Now.
func (e *Edge) dnsDefense(d DNSDefenseOptions, now func() time.Time) dnsDefense {
	if d.Now == nil {
		d.Now = now
	}
	var out dnsDefense
	switch {
	case d.RRLRate == 0:
		out.rrl.Rate = DefaultDNSRRLRate
	case d.RRLRate > 0:
		out.rrl.Rate = d.RRLRate
	}
	switch {
	case d.RRLSlip == 0:
		out.rrl.Slip = DefaultDNSRRLSlip
	case d.RRLSlip > 0:
		out.rrl.Slip = d.RRLSlip
	}
	if !d.RRLLimitLoopback {
		out.rrl.Exempt = append(out.rrl.Exempt, loopbackPrefixes...)
	}
	out.rrl.Exempt = append(out.rrl.Exempt, d.RRLExempt...)
	out.rrl.Now = d.Now
	switch {
	case d.UDPInFlight == 0:
		out.udpInFlight = DefaultDNSUDPInFlight
	case d.UDPInFlight > 0:
		out.udpInFlight = d.UDPInFlight
	}
	out.cookies = dnsserver.CookieOptions{Enabled: !d.CookiesOff, Now: d.Now}
	if out.cookies.Enabled {
		vec := e.reg.Counter("edge_dns_cookies_total", "Authoritative DNS queries carrying a COOKIE option, by result: valid (exempt from RRL), invalid (answered as without a cookie), new (client cookie only), malformed (answered FORMERR).", "result")
		var ctrs [dnsserver.CookieMalformed + 1]*telemetry.Counter
		for _, r := range []dnsserver.CookieResult{dnsserver.CookieValid, dnsserver.CookieInvalid, dnsserver.CookieNew, dnsserver.CookieMalformed} {
			ctrs[r] = vec.With(r.String())
		}
		out.cookies.OnResult = func(r dnsserver.CookieResult) {
			if int(r) < len(ctrs) {
				ctrs[r].Inc()
			}
		}
	}
	return out
}

// registerDNSDefenseMetrics registers the DNS defense counters.
func (e *Edge) registerDNSDefenseMetrics() {
	r := e.reg
	stat := func(f func(dnsserver.Stats) uint64) func() float64 {
		return func() float64 { return float64(f(e.dns.Stats())) }
	}
	r.CounterFunc("edge_dns_rrl_dropped_total", "UDP DNS responses dropped by response rate limiting (nothing sent).", stat(func(s dnsserver.Stats) uint64 { return s.RRLDropped }))
	r.CounterFunc("edge_dns_rrl_slipped_total", "UDP DNS responses replaced by a minimal truncated (TC=1) reply by response rate limiting.", stat(func(s dnsserver.Stats) uint64 { return s.RRLSlipped }))
	r.CounterFunc("edge_dns_udp_shed_total", "UDP DNS queries dropped unanswered because the in-flight bound was reached.", stat(func(s dnsserver.Stats) uint64 { return s.UDPShed }))
}

// dnsDefenseAlarms returns AlarmDNSRRLActive while it is raised. The DNS
// defenses' own clock (DNSDefenseOptions.Now) decides.
func (e *Edge) dnsDefenseAlarms() []string {
	if e.dns != nil && e.dns.RRLActive() {
		return []string{AlarmDNSRRLActive}
	}
	return nil
}
