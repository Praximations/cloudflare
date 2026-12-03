package compile

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/model"
)

// maxCNAMEChase bounds how many CNAME hops are followed from a proxied name
// (the same limit edge DNS uses).
const maxCNAMEChase = 8

// addrIndex maps owner names to their A, AAAA and CNAME records (proxied or
// not). Proxied CNAMEs are followed through it.
type addrIndex map[string][]*model.Record

func newAddrIndex(recs []*model.Record) addrIndex {
	ix := make(addrIndex)
	for _, r := range recs {
		if r != nil && r.Type.Proxiable() {
			ix[r.Name] = append(ix[r.Name], r)
		}
	}
	return ix
}

// originAddrs returns the sorted, de-duplicated origin addresses of the
// proxied name whose proxied records are recs: A/AAAA give their IP, a CNAME
// gives whatever its target resolves to (see follow).
func (ix addrIndex) originAddrs(name string, recs []*model.Record) ([]string, error) {
	var out []string
	for _, r := range recs {
		switch r.Type {
		case model.TypeA, model.TypeAAAA:
			out = append(out, r.Content)
		case model.TypeCNAME:
			addrs, err := ix.follow(name, canonName(r.Content))
			if err != nil {
				return nil, err
			}
			out = append(out, addrs...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// follow resolves the CNAME target of proxied name start through the index.
// A target with A/AAAA records (proxied or not) yields those IPs; a target
// with only a CNAME is followed further; a target without such records
// (outside the platform, or missing) is kept as a hostname. Revisiting a name
// is a loop and more than maxCNAMEChase hops is too long; both are errors.
func (ix addrIndex) follow(start, target string) ([]string, error) {
	chain := []string{start}
	for {
		if slices.Contains(chain, target) {
			return nil, fmt.Errorf("proxied CNAME loop at %s (%s -> %s)", start, strings.Join(chain, " -> "), target)
		}
		if len(chain) > maxCNAMEChase {
			return nil, fmt.Errorf("proxied CNAME chain at %s exceeds %d hops", start, maxCNAMEChase)
		}
		addrs, next := ix.lookup(target)
		switch {
		case len(addrs) > 0:
			return addrs, nil
		case next == "":
			return []string{target}, nil
		}
		chain = append(chain, target)
		target = next
	}
}

// lookup returns the IPs at name, or, if there are none, the CNAME target
// at name ("" if none). With several CNAMEs (invalid DNS) the smallest
// target is used, so the result is deterministic and chains stay linear.
func (ix addrIndex) lookup(name string) (addrs []string, next string) {
	for _, r := range ix[name] {
		switch r.Type {
		case model.TypeA, model.TypeAAAA:
			addrs = append(addrs, r.Content)
		case model.TypeCNAME:
			if t := canonName(r.Content); next == "" || t < next {
				next = t
			}
		}
	}
	return addrs, next
}
