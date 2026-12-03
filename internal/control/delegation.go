package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Delegation lookup limits.
const (
	// maxParentServers bounds the parent nameserver hosts asked.
	maxParentServers = 8
	// maxAddrsPerServer bounds the addresses tried per nameserver host.
	maxAddrsPerServer = 4
	// defaultDNSTimeout is the per-query timeout when none is given.
	defaultDNSTimeout = 5 * time.Second
)

// NewDNSDelegationChecker returns a DelegationChecker that reads a zone's
// delegation from its parent zone: it finds the parent zone's nameservers
// through the recursive resolver at resolverAddr ("host:port"), walking up
// the labels and querying NS, resolves their addresses (A) through the same
// resolver, and asks each parent nameserver on port 53, without recursion,
// for NS <zone>. The NS set of the referral (authority section, or answer
// if the server is authoritative for the zone too) from the first server
// that answers is the result. timeout bounds each query.
func NewDNSDelegationChecker(resolverAddr string, timeout time.Duration) DelegationChecker {
	return newDNSChecker(resolverAddr, timeout, "53").check
}

// dnsChecker implements NewDNSDelegationChecker. parentPort is a field so
// tests can run the parent nameserver on an unprivileged port.
type dnsChecker struct {
	resolver   string
	parentPort string
	timeout    time.Duration
}

func newDNSChecker(resolverAddr string, timeout time.Duration, parentPort string) *dnsChecker {
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	return &dnsChecker{resolver: resolverAddr, parentPort: parentPort, timeout: timeout}
}

// check implements DelegationChecker.
func (c *dnsChecker) check(ctx context.Context, zone string) ([]string, error) {
	zone = canonName(zone)
	parent, servers, err := c.parentServers(ctx, zone)
	if err != nil {
		return nil, err
	}
	lastErr := fmt.Errorf("no nameserver of %s has an address", parent)
	for _, host := range servers {
		addrs, err := c.resolveA(ctx, host)
		if err != nil {
			lastErr = err
			continue
		}
		for _, a := range addrs {
			ns, err := c.askParent(ctx, net.JoinHostPort(a, c.parentPort), zone)
			if err == nil {
				return ns, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	return nil, fmt.Errorf("no nameserver of parent zone %s answered for %s: %w", parent, zone, lastErr)
}

// parentServers walks up from zone's parent until a name with NS records is
// found and returns it with its nameserver hosts (sorted, bounded).
func (c *dnsChecker) parentServers(ctx context.Context, zone string) (string, []string, error) {
	for p := parentName(zone); p != ""; p = parentName(p) {
		resp, err := c.exchange(ctx, query(p, dns.TypeNS, true), c.resolver)
		if err != nil {
			return "", nil, fmt.Errorf("looking up the nameservers of %s: %w", p, err)
		}
		switch resp.Rcode {
		case dns.RcodeSuccess, dns.RcodeNameError:
		default:
			return "", nil, fmt.Errorf("looking up the nameservers of %s: %s", p, dns.RcodeToString[resp.Rcode])
		}
		if hosts := nsTargets(resp.Answer, p); len(hosts) > 0 {
			return p, hosts[:min(len(hosts), maxParentServers)], nil
		}
	}
	return "", nil, fmt.Errorf("no parent zone found for %s", zone)
}

// resolveA returns up to maxAddrsPerServer IPv4 addresses of host.
func (c *dnsChecker) resolveA(ctx context.Context, host string) ([]string, error) {
	resp, err := c.exchange(ctx, query(host, dns.TypeA, true), c.resolver)
	if err != nil {
		return nil, fmt.Errorf("resolving %s: %w", host, err)
	}
	var out []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A.String())
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("resolving %s: no A records", host)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxAddrsPerServer)], nil
}

// askParent asks the parent nameserver at addr for NS zone without
// recursion and returns the delegated nameservers. NXDOMAIN, or an
// authoritative answer without NS records, means no delegation (an empty
// set); any other non-answer is an error so the next server is tried.
func (c *dnsChecker) askParent(ctx context.Context, addr, zone string) ([]string, error) {
	resp, err := c.exchange(ctx, query(zone, dns.TypeNS, false), addr)
	if err != nil {
		return nil, fmt.Errorf("asking %s: %w", addr, err)
	}
	switch resp.Rcode {
	case dns.RcodeSuccess:
	case dns.RcodeNameError:
		return []string{}, nil
	default:
		return nil, fmt.Errorf("asking %s: %s", addr, dns.RcodeToString[resp.Rcode])
	}
	if ns := nsTargets(resp.Ns, zone); len(ns) > 0 {
		return ns, nil
	}
	if ns := nsTargets(resp.Answer, zone); len(ns) > 0 {
		return ns, nil
	}
	if resp.Authoritative {
		return []string{}, nil
	}
	return nil, fmt.Errorf("asking %s: not authoritative for the parent zone", addr)
}

// exchange sends m to addr over UDP, retrying over TCP if the answer was
// truncated.
func (c *dnsChecker) exchange(ctx context.Context, m *dns.Msg, addr string) (*dns.Msg, error) {
	udp := &dns.Client{Net: "udp", Timeout: c.timeout}
	resp, _, err := udp.ExchangeContext(ctx, m, addr)
	if err == nil && resp.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: c.timeout}
		resp, _, err = tcp.ExchangeContext(ctx, m, addr)
	}
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("empty response")
	}
	return resp, nil
}

// query builds a query for name and type t.
func query(name string, t uint16, recursive bool) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), t)
	m.RecursionDesired = recursive
	return m
}

// nsTargets returns the targets of the NS records in rrs owned by name,
// canonical, sorted and de-duplicated.
func nsTargets(rrs []dns.RR, name string) []string {
	var out []string
	for _, rr := range rrs {
		ns, ok := rr.(*dns.NS)
		if ok && canonName(ns.Hdr.Name) == name {
			out = append(out, canonName(ns.Ns))
		}
	}
	return nameSet(out)
}

// parentName returns name without its first label, or "" for a single
// label.
func parentName(name string) string {
	_, rest, ok := strings.Cut(name, ".")
	if !ok {
		return ""
	}
	return rest
}
