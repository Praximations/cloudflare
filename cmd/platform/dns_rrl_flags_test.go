package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edge"
)

// TestDNSDefenseFlags: the DNS defense flags of platform edge and the
// edge.DNSDefenseOptions they become (the edge reads 0 as its default and
// a negative value as off, so a flag's 0 is passed as -1).
func TestDNSDefenseFlags(t *testing.T) {
	exempt := func(n int) []string {
		var args []string
		for i := range n {
			args = append(args, "-dns-rrl-exempt", fmt.Sprintf("10.%d.%d.0/24", i>>8, i&0xff))
		}
		return args
	}
	for _, tc := range []struct {
		name    string
		args    []string
		want    edge.DNSDefenseOptions
		wantErr string
	}{
		{name: "defaults", want: edge.DNSDefenseOptions{RRLRate: 20, RRLSlip: 2, UDPInFlight: 4096}},
		{name: "everything off", args: []string{"-dns-rrl-rate", "0", "-dns-rrl-slip", "0", "-dns-udp-inflight", "0", "-dns-cookies=false"},
			want: edge.DNSDefenseOptions{RRLRate: -1, RRLSlip: -1, UDPInFlight: -1, CookiesOff: true}},
		{name: "explicit values", args: []string{"-dns-rrl-rate", "10000", "-dns-rrl-slip", "5", "-dns-udp-inflight", "64",
			"-dns-rrl-exempt", "192.0.2.0/24", "-dns-rrl-exempt", "2001:db8::/48"},
			want: edge.DNSDefenseOptions{RRLRate: 10000, RRLSlip: 5, UDPInFlight: 64,
				RRLExempt: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/48")}}},
		{name: "1000 exemptions", args: exempt(1000), want: edge.DNSDefenseOptions{RRLRate: 20, RRLSlip: 2, UDPInFlight: 4096}},
		{name: "1001 exemptions", args: exempt(1001), wantErr: "at most 1000 -dns-rrl-exempt prefixes, got 1001"},
		{name: "negative rate", args: []string{"-dns-rrl-rate", "-1"}, wantErr: "-dns-rrl-rate must be 0 (off) to 10000, got -1"},
		{name: "rate too high", args: []string{"-dns-rrl-rate", "10001"}, wantErr: "-dns-rrl-rate must be 0 (off) to 10000, got 10001"},
		{name: "negative slip", args: []string{"-dns-rrl-slip", "-2"}, wantErr: "-dns-rrl-slip must be 0 (never) or more, got -2"},
		{name: "negative in-flight", args: []string{"-dns-udp-inflight", "-1"}, wantErr: "-dns-udp-inflight must be 0 (unlimited) or more, got -1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("edge", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			f := &edgeFlags{}
			f.define(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			got, err := f.dnsDefense()
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "1000 exemptions" {
				if len(got.RRLExempt) != 1000 {
					t.Fatalf("%d exemptions", len(got.RRLExempt))
				}
				got.RRLExempt = nil
			}
			if got.RRLRate != tc.want.RRLRate || got.RRLSlip != tc.want.RRLSlip || got.UDPInFlight != tc.want.UDPInFlight ||
				got.CookiesOff != tc.want.CookiesOff || got.RRLLimitLoopback || got.Now != nil || !slices.Equal(got.RRLExempt, tc.want.RRLExempt) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestDNSDefenseFlagErrorsAreUsageErrors: platform edge refuses bad DNS
// defense flags with exit code 2 before starting anything.
func TestDNSDefenseFlagErrorsAreUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		inErr string
	}{
		{[]string{"-dns-rrl-rate", "-5"}, "-dns-rrl-rate must be 0 (off) to 10000"},
		{[]string{"-dns-rrl-rate", "20000"}, "-dns-rrl-rate must be 0 (off) to 10000"},
		{[]string{"-dns-rrl-slip", "-1"}, "-dns-rrl-slip must be 0 (never) or more"},
		{[]string{"-dns-udp-inflight", "-1"}, "-dns-udp-inflight must be 0 (unlimited) or more"},
		{[]string{"-dns-rrl-exempt", "10.0.0.0/33"}, "dns-rrl-exempt"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append([]string{"edge", "-config-file", "x", "-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", ""}, tc.args...)
			if code := run(context.Background(), args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitUsage, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.inErr) {
				t.Fatalf("stderr lacks %q:\n%s", tc.inErr, stderr.String())
			}
		})
	}
}

// TestDNSCookiesFlagReachesTheEdge: a running platform edge answers a
// client cookie with a server cookie, and with -dns-cookies=false ignores
// it (the flags reach the DNS server through assemble.EdgeConfig).
func TestDNSCookiesFlagReachesTheEdge(t *testing.T) {
	cfgFile := publishedConfig(t, nil)
	reDNS := regexp.MustCompile(`msg="edge starting" .*dns=(\S+)`)
	client := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, tc := range []struct {
		name       string
		flags      []string
		wantCookie bool
	}{
		{"default", nil, true},
		{"off", []string{"-dns-cookies=false"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"edge", "-config-file", cfgFile, "-state-dir", filepath.Join(t.TempDir(), "state"), "-edge-id", "edge-dns",
				"-http", "", "-https", "", "-dns", "127.0.0.1:0", "-tunnel", "", "-admin", "", "-log-level", "info"}, tc.flags...)
			ed := start(t, args...)
			dnsAddr := ed.waitFor(ed.err, reDNS)[1]
			q := new(dns.Msg)
			q.SetQuestion("check.test.", dns.TypeSOA)
			q.SetEdns0(1232, false)
			q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(client)})
			var in *dns.Msg
			deadline := time.Now().Add(8 * time.Second)
			for {
				var err error
				in, _, err = new(dns.Client).Exchange(q, dnsAddr)
				if err == nil && in.Rcode == dns.RcodeSuccess && len(in.Answer) == 1 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("edge DNS: %v %v\n%s", in, err, ed.err.String())
				}
				time.Sleep(50 * time.Millisecond)
			}
			var got []byte
			if opt := in.IsEdns0(); opt != nil {
				for _, o := range opt.Option {
					if c, ok := o.(*dns.EDNS0_COOKIE); ok {
						got, _ = hex.DecodeString(c.Cookie)
					}
				}
			}
			if tc.wantCookie != (len(got) == 24 && bytes.Equal(got[:8], client)) {
				t.Fatalf("cookie %x in the reply, want one: %v", got, tc.wantCookie)
			}
		})
	}
}
