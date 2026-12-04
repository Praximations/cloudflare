package model

import (
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Fleet kinds and ID prefixes.
const (
	KindNode      = "nodes"
	KindJoinToken = "join_tokens"

	PrefixNode      = "nd"
	PrefixJoinToken = "jt"
)

// Limits on node and join-token fields.
const (
	MaxNodeLabels        = 32
	MaxNodeLabelKeyLen   = 63
	MaxNodeLabelValueLen = 255
	MaxNodeAddrs         = 16
	MaxNodeWeight        = 1000
	MaxNodeAgentVersion  = 64
	MaxJoinTokenUses     = 1000
	maxJoinTokenDescLen  = 1024
)

// CohortCanary is the rollout cohort that receives new revisions first.
const CohortCanary = "canary"

// NodeState is the desired serving state of an edge node.
type NodeState string

const (
	// NodeActive: the node's addresses are handed out for proxied names.
	NodeActive NodeState = "active"
	// NodeDraining: the node keeps serving and fetching config, but its
	// addresses are withdrawn from steering answers (make-before-break).
	NodeDraining NodeState = "draining"
	// NodeDisabled: the node is out of service. Its addresses are never
	// handed out and its token is invalid.
	NodeDisabled NodeState = "disabled"
)

// Valid reports whether s is a known state.
func (s NodeState) Valid() bool {
	return s == NodeActive || s == NodeDraining || s == NodeDisabled
}

// Node is an enrolled edge node (capability 12). Its ID is the edge ID it
// uses with configsync. Placement fields (region, provider, cell) are
// lowercase DNS-label-like strings; Labels are free-form.
type Node struct {
	Meta
	Name     string            `json:"name"` // [a-z0-9-], <= 63; unique (enforced by control)
	Region   string            `json:"region,omitempty"`
	Provider string            `json:"provider,omitempty"`
	Cell     string            `json:"cell,omitempty"`
	Cohort   string            `json:"cohort,omitempty"` // "canary" or ""
	Labels   map[string]string `json:"labels,omitempty"`
	// Addrs are the public IPs handed out for proxied names while the node
	// is active: canonical, sorted, unique, at most MaxNodeAddrs, and never
	// unspecified, loopback, link-local, multicast or broadcast. Empty
	// means the node serves no steered traffic (e.g. a tunnel-only node).
	Addrs  []string  `json:"addrs,omitempty"`
	State  NodeState `json:"state"`
	Weight int       `json:"weight"` // 1..MaxNodeWeight; 0 normalises to 1
	// AgentVersion is the edge software version reported at enrollment.
	AgentVersion string `json:"agent_version,omitempty"`

	// TokenSHA256 is the hex SHA-256 of the node's bearer token. The token
	// itself is never stored. "" means the node has no valid token.
	TokenSHA256    string    `json:"token_sha256,omitempty"`
	TokenExpiresAt time.Time `json:"token_expires_at"`
	EnrolledAt     time.Time `json:"enrolled_at"`
}

func (n *Node) ScopeID() string { return "" }

// Redacted returns a deep copy without the token digest, for API responses.
func (n *Node) Redacted() *Node {
	cp := *n
	cp.Labels = maps.Clone(n.Labels)
	cp.Addrs = slices.Clone(n.Addrs)
	cp.TokenSHA256 = ""
	return &cp
}

// Normalize canonicalises names and addresses and applies defaults: an
// empty State is active and a zero Weight is 1. Addresses that do not parse
// are kept as given so Validate can report them.
func (n *Node) Normalize() {
	n.Name = strings.ToLower(strings.TrimSpace(n.Name))
	n.Region = normPlacement(n.Region)
	n.Provider = normPlacement(n.Provider)
	n.Cell = normPlacement(n.Cell)
	n.Cohort = strings.ToLower(strings.TrimSpace(n.Cohort))
	if n.State == "" {
		n.State = NodeActive
	}
	if n.Weight == 0 {
		n.Weight = 1
	}
	n.Addrs = NormalizeAddrs(n.Addrs)
	if len(n.Labels) == 0 {
		n.Labels = nil
	}
}

// Validate checks per-object invariants.
func (n *Node) Validate() error {
	ve := &ValidationError{}
	if err := checkNodeName(n.Name); err != nil {
		ve.Add("name", "%s", err.Error())
	}
	validatePlacement(ve, "", n.Region, n.Provider, n.Cell, n.Cohort, n.Labels)
	validateAddrs(ve, "addrs", n.Addrs)
	if !n.State.Valid() {
		ve.Add("state", "must be active, draining or disabled")
	}
	if n.Weight < 1 || n.Weight > MaxNodeWeight {
		ve.Add("weight", "must be between 1 and %d", MaxNodeWeight)
	}
	if len(n.AgentVersion) > MaxNodeAgentVersion || !printable(n.AgentVersion) {
		ve.Add("agent_version", "must be at most %d printable bytes", MaxNodeAgentVersion)
	}
	if n.TokenSHA256 != "" && !isSHA256Hex(n.TokenSHA256) {
		ve.Add("token_sha256", "must be 64 lowercase hex characters")
	}
	return ve.Err()
}

// NodeDefaults are the placement values a join token gives the nodes that
// enroll with it, where the enrollment request leaves them empty.
type NodeDefaults struct {
	Region   string            `json:"region,omitempty"`
	Provider string            `json:"provider,omitempty"`
	Cell     string            `json:"cell,omitempty"`
	Cohort   string            `json:"cohort,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
}

// Normalize canonicalises the defaults.
func (d *NodeDefaults) Normalize() {
	d.Region = normPlacement(d.Region)
	d.Provider = normPlacement(d.Provider)
	d.Cell = normPlacement(d.Cell)
	d.Cohort = strings.ToLower(strings.TrimSpace(d.Cohort))
	if len(d.Labels) == 0 {
		d.Labels = nil
	}
}

// Validate checks the defaults with the same rules as Node fields.
func (d NodeDefaults) Validate() error {
	ve := &ValidationError{}
	validatePlacement(ve, "", d.Region, d.Provider, d.Cell, d.Cohort, d.Labels)
	return ve.Err()
}

// JoinToken is a one-time (or few-times) credential that lets a new edge
// enroll as a node (contract C3). Only the SHA-256 of its secret is stored;
// the plaintext "<id>.<secret>" is shown once, at creation.
type JoinToken struct {
	Meta
	Description  string       `json:"description,omitempty"`
	SecretSHA256 string       `json:"secret_sha256,omitempty"`
	ExpiresAt    time.Time    `json:"expires_at"`
	MaxUses      int          `json:"max_uses"`
	Uses         int          `json:"uses"`
	Defaults     NodeDefaults `json:"defaults"`
}

func (j *JoinToken) ScopeID() string { return "" }

// Redacted returns a deep copy without the secret digest.
func (j *JoinToken) Redacted() *JoinToken {
	cp := *j
	cp.Defaults.Labels = maps.Clone(j.Defaults.Labels)
	cp.SecretSHA256 = ""
	return &cp
}

// Usable reports whether the token can still enroll a node at now.
func (j *JoinToken) Usable(now time.Time) bool {
	return now.Before(j.ExpiresAt) && j.Uses < j.MaxUses
}

// Validate checks per-object invariants.
func (j *JoinToken) Validate() error {
	ve := &ValidationError{}
	if len(j.Description) > maxJoinTokenDescLen || !utf8.ValidString(j.Description) {
		ve.Add("description", "must be valid UTF-8 of at most %d bytes", maxJoinTokenDescLen)
	}
	if !isSHA256Hex(j.SecretSHA256) {
		ve.Add("secret_sha256", "must be 64 lowercase hex characters")
	}
	if j.ExpiresAt.IsZero() {
		ve.Add("expires_at", "required")
	}
	if j.MaxUses < 1 || j.MaxUses > MaxJoinTokenUses {
		ve.Add("max_uses", "must be between 1 and %d", MaxJoinTokenUses)
	}
	if j.Uses < 0 || j.Uses > j.MaxUses {
		ve.Add("uses", "must be between 0 and max_uses")
	}
	ve.Merge("defaults", j.Defaults.Validate())
	return ve.Err()
}

// NormalizeAddrs canonicalises IP address strings (trimmed, IPv4-mapped
// IPv6 unmapped, canonical text form), then sorts them and removes
// duplicates. Strings that do not parse are kept, trimmed, so validation
// can report them. The input slice is not modified.
func NormalizeAddrs(addrs []string) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if ip, err := netip.ParseAddr(a); err == nil && ip.Zone() == "" {
			a = ip.Unmap().String()
		}
		out = append(out, a)
	}
	slices.SortFunc(out, compareAddrStrings)
	return slices.Compact(out)
}

// compareAddrStrings orders parseable IPs by address, before anything else.
func compareAddrStrings(a, b string) int {
	ia, ea := netip.ParseAddr(a)
	ib, eb := netip.ParseAddr(b)
	switch {
	case ea == nil && eb == nil:
		return ia.Compare(ib)
	case ea == nil:
		return -1
	case eb == nil:
		return 1
	}
	return strings.Compare(a, b)
}

func validateAddrs(ve *ValidationError, field string, addrs []string) {
	if len(addrs) > MaxNodeAddrs {
		ve.Add(field, "at most %d addresses", MaxNodeAddrs)
		return
	}
	seen := make(map[string]bool, len(addrs))
	for i, a := range addrs {
		f := fmt.Sprintf("%s[%d]", field, i)
		ip, err := netip.ParseAddr(a)
		switch {
		case err != nil || ip.Zone() != "":
			ve.Add(f, "%q is not an IP address", clipString(a, 64))
			continue
		case ip.Unmap().String() != a:
			ve.Add(f, "must be canonical (%q)", ip.Unmap().String())
		case !servable(ip):
			ve.Add(f, "%s cannot be handed out to clients", a)
		}
		if seen[a] {
			ve.Add(f, "duplicate address %s", a)
		}
		seen[a] = true
	}
}

// broadcast4 is the IPv4 limited broadcast address.
var broadcast4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// servable reports whether ip may be handed out in DNS answers to clients:
// not unspecified, loopback, link-local (169.254/16, fe80::/10, which holds
// cloud metadata endpoints), multicast or broadcast. Private ranges are
// allowed, for private-network deployments.
func servable(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!ip.IsMulticast() && ip != broadcast4
}

// validatePlacement checks region, provider, cell, cohort and labels.
func validatePlacement(ve *ValidationError, prefix, region, provider, cell, cohort string, labels map[string]string) {
	for _, f := range []struct{ name, v string }{{"region", region}, {"provider", provider}, {"cell", cell}} {
		if f.v == "" {
			continue
		}
		if err := checkLabel(f.v, false); err != nil {
			ve.Add(prefix+f.name, "%s", err.Error())
		}
	}
	if cohort != "" && cohort != CohortCanary {
		ve.Add(prefix+"cohort", "must be %q or empty", CohortCanary)
	}
	if len(labels) > MaxNodeLabels {
		ve.Add(prefix+"labels", "at most %d labels", MaxNodeLabels)
		return
	}
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		if err := checkLabelKey(k); err != nil {
			ve.Add(prefix+"labels", "key %q: %s", clipString(k, 64), err.Error())
			continue
		}
		if v := labels[k]; len(v) > MaxNodeLabelValueLen || !printable(v) {
			ve.Add(prefix+"labels."+k, "must be at most %d printable bytes", MaxNodeLabelValueLen)
		}
	}
}

// checkNodeName enforces a single lowercase DNS label.
func checkNodeName(s string) error {
	if s == "" {
		return fmt.Errorf("required")
	}
	return checkLabel(s, false)
}

// checkLabelKey allows [A-Za-z0-9._/-], starting with a letter or digit.
func checkLabelKey(k string) error {
	if k == "" || len(k) > MaxNodeLabelKeyLen {
		return fmt.Errorf("must be 1-%d bytes", MaxNodeLabelKeyLen)
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if i == 0 && !alnum {
			return fmt.Errorf("must start with a letter or digit")
		}
		if !alnum && c != '.' && c != '_' && c != '-' && c != '/' {
			return fmt.Errorf("only letters, digits, '.', '_', '-' and '/' are allowed")
		}
	}
	return nil
}

func normPlacement(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// printable reports whether s is valid UTF-8 without control characters.
func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// clipString shortens s for inclusion in an error message.
func clipString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
