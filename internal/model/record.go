package model

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// RecordType is a DNS RR type supported by the API.
type RecordType string

const (
	TypeA     RecordType = "A"
	TypeAAAA  RecordType = "AAAA"
	TypeCNAME RecordType = "CNAME"
	TypeTXT   RecordType = "TXT"
	TypeMX    RecordType = "MX"
	TypeNS    RecordType = "NS"
	TypeSRV   RecordType = "SRV"
	TypeCAA   RecordType = "CAA"
)

// SupportedRecordTypes lists the types accepted by the API.
var SupportedRecordTypes = []RecordType{TypeA, TypeAAAA, TypeCNAME, TypeTXT, TypeMX, TypeNS, TypeSRV, TypeCAA}

func (t RecordType) supported() bool {
	for _, s := range SupportedRecordTypes {
		if s == t {
			return true
		}
	}
	return false
}

// Proxiable reports whether records of this type may be proxied.
func (t RecordType) Proxiable() bool { return t == TypeA || t == TypeAAAA || t == TypeCNAME }

const (
	// DefaultTTL is used when TTL is 0 ("auto").
	DefaultTTL     uint32 = 300
	MinTTL         uint32 = 30
	MaxTTL         uint32 = 86400
	maxCommentLen         = 255
	maxContentLen         = 4096
	maxTXTChunkLen        = 255
)

// Record is a DNS resource record in a zone.
type Record struct {
	Meta
	ZoneID  string     `json:"zone_id"`
	Name    string     `json:"name"`    // canonical absolute name (no trailing dot); API accepts "@" and relative names
	Type    RecordType `json:"type"`    // see SupportedRecordTypes
	Content string     `json:"content"` // RDATA in presentation format, canonicalised by Normalize
	TTL     uint32     `json:"ttl"`     // 0 = auto (DefaultTTL); else MinTTL..MaxTTL. Ignored when proxied.
	Proxied bool       `json:"proxied"` // answer with edge addresses and serve HTTP(S) through the edge
	Comment string     `json:"comment,omitempty"`
}

func (r *Record) ScopeID() string { return r.ZoneID }

// EffectiveTTL returns the TTL to publish for an unproxied record.
func (r *Record) EffectiveTTL() uint32 {
	if r.TTL == 0 {
		return DefaultTTL
	}
	return r.TTL
}

// Normalize resolves Name against the zone apex and canonicalises Type and
// Content. It must be called (by the control plane) before Validate.
func (r *Record) Normalize(apex string) error {
	r.Type = RecordType(strings.ToUpper(strings.TrimSpace(string(r.Type))))
	name, err := NormalizeName(RelativeToAbsolute(r.Name, apex), NameOptions{AllowWildcard: true, AllowUnderscore: true})
	if err != nil {
		return Invalid("name", "%s", err.Error())
	}
	r.Name = name
	if !r.Type.supported() {
		return Invalid("type", "unsupported record type %q", r.Type)
	}
	c, err := CanonicalContent(r.Type, r.Content)
	if err != nil {
		return Invalid("content", "%s", err.Error())
	}
	r.Content = c
	return nil
}

// Validate checks per-record invariants. Zone-relative rules (name inside the
// zone, CNAME exclusivity, apex NS, …) are enforced by the control plane.
func (r *Record) Validate() error {
	ve := &ValidationError{}
	if r.ZoneID == "" {
		ve.Add("zone_id", "required")
	}
	if n, err := NormalizeName(r.Name, NameOptions{AllowWildcard: true, AllowUnderscore: true}); err != nil {
		ve.Add("name", "%s", err.Error())
	} else if n != r.Name {
		ve.Add("name", "must be canonical (%q)", n)
	}
	if !r.Type.supported() {
		ve.Add("type", "unsupported record type %q", r.Type)
	} else if c, err := CanonicalContent(r.Type, r.Content); err != nil {
		ve.Add("content", "%s", err.Error())
	} else if c != r.Content {
		ve.Add("content", "must be canonical (%q)", c)
	}
	if r.TTL != 0 && (r.TTL < MinTTL || r.TTL > MaxTTL) {
		ve.Add("ttl", "must be 0 (auto) or between %d and %d", MinTTL, MaxTTL)
	}
	if r.Proxied && !r.Type.Proxiable() {
		ve.Add("proxied", "only A, AAAA and CNAME records can be proxied")
	}
	if len(r.Comment) > maxCommentLen {
		ve.Add("comment", "longer than %d bytes", maxCommentLen)
	}
	return ve.Err()
}

// CanonicalContent parses content as RDATA of type t and returns its
// canonical presentation form (as printed by miekg/dns, without the header).
// Unquoted TXT content is treated as one literal string (split into 255-byte
// chunks); quoted TXT content is parsed as presentation format. Domain names
// in RDATA (CNAME, NS, MX, SRV targets) and CAA tags are lowercased, since
// DNS compares them case-insensitively. Both the input and the canonical
// output must fit in maxContentLen, so the result is always accepted again.
func CanonicalContent(t RecordType, content string) (string, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return "", fmt.Errorf("content is empty")
	}
	if len(content) > maxContentLen {
		return "", fmt.Errorf("content longer than %d bytes", maxContentLen)
	}
	if t == TypeTXT && !strings.HasPrefix(content, "\"") {
		content = quoteTXT(content)
	}
	rr, err := dns.NewRR("x.invalid. 300 IN " + string(t) + " " + content)
	if err != nil {
		return "", fmt.Errorf("invalid %s content: %v", t, trimDNSErr(err))
	}
	if rr == nil {
		return "", fmt.Errorf("invalid %s content", t)
	}
	if string(t) != dns.TypeToString[rr.Header().Rrtype] {
		return "", fmt.Errorf("content does not parse as %s", t)
	}
	switch v := rr.(type) {
	case *dns.A:
		if v.A == nil || v.A.To4() == nil {
			return "", fmt.Errorf("A record content must be an IPv4 address")
		}
	case *dns.AAAA:
		if v.AAAA == nil || v.AAAA.To4() != nil {
			return "", fmt.Errorf("AAAA record content must be an IPv6 address")
		}
	case *dns.CNAME:
		v.Target = strings.ToLower(v.Target)
	case *dns.NS:
		v.Ns = strings.ToLower(v.Ns)
	case *dns.MX:
		v.Mx = strings.ToLower(v.Mx)
	case *dns.SRV:
		v.Target = strings.ToLower(v.Target)
	case *dns.CAA:
		v.Tag = strings.ToLower(v.Tag)
	}
	full := rr.String()
	hdr := rr.Header().String()
	out := strings.TrimSpace(strings.TrimPrefix(full, hdr))
	if len(out) > maxContentLen {
		return "", fmt.Errorf("content longer than %d bytes in canonical form", maxContentLen)
	}
	return out, nil
}

func quoteTXT(s string) string {
	var parts []string
	for len(s) > 0 {
		n := len(s)
		if n > maxTXTChunkLen {
			n = maxTXTChunkLen
		}
		chunk := s[:n]
		s = s[n:]
		chunk = strings.ReplaceAll(chunk, `\`, `\\`)
		chunk = strings.ReplaceAll(chunk, `"`, `\"`)
		parts = append(parts, `"`+chunk+`"`)
	}
	return strings.Join(parts, " ")
}

func trimDNSErr(err error) string {
	s := err.Error()
	if i := strings.Index(s, "dns: "); i >= 0 {
		s = s[i+5:]
	}
	return s
}
