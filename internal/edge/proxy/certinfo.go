package proxy

import "time"

// CertCandidate is a certificate the view accepted for a server name: its
// chain and key parsed and match, and its names are within the limits.
// Certificates the view skipped (see Warnings) are never candidates.
type CertCandidate struct {
	ID        string
	NotBefore time.Time // from the parsed leaf
	NotAfter  time.Time // from the parsed leaf
}

// CertCandidates returns, for every server name the view holds certificates
// for, the accepted certificates in the order a handshake for that name
// tries them (see GetConfigForClient): for an exact name ("a.example.com")
// its own certificates, then those of its parent's wildcard; for a wildcard
// key ("*.example.com", standing for the names only the wildcard covers)
// the wildcard's certificates. Each group is sorted by priority, then
// NotAfter, both descending. A handshake serves the first candidate valid
// at that moment (and supported by the client); failing that, the first one
// outside its validity window, as a last resort. Composition roots use it
// to raise expiry alarms for what is actually served. The result is built
// on each call and owned by the caller.
func (v *View) CertCandidates() map[string][]CertCandidate {
	if v == nil {
		return nil
	}
	out := make(map[string][]CertCandidate, len(v.certExact)+len(v.certWild))
	add := func(dst []CertCandidate, list []*certEntry) []CertCandidate {
		for _, e := range list {
			dst = append(dst, CertCandidate{ID: e.id, NotBefore: e.notBefore, NotAfter: e.notAfter})
		}
		return dst
	}
	for name, list := range v.certExact {
		var wild []*certEntry
		if p := parentName(name); p != "" {
			wild = v.certWild[p]
		}
		out[name] = add(make([]CertCandidate, 0, len(list)+len(wild)), list)
		out[name] = add(out[name], wild)
	}
	for parent, list := range v.certWild {
		out["*."+parent] = add(make([]CertCandidate, 0, len(list)), list)
	}
	return out
}
