package control

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Decoding mirror of the edge telemetry summary (contract C5): the JSON
// encoding of internal/edge/telemetry.Summary, schema 1, which every edge
// sends in configsync.Status.Summary. The control plane may not import the
// edge (internal/archtest), so this file mirrors only the fields analytics
// uses; unknown fields are ignored and any other schema is rejected (and
// counted). internal/archtest/contracts_test.go builds a summary with the
// real telemetry.Collector and checks that analytics reports the same
// totals, so the test breaks when either side changes the format.
//
// Decoding is bounded by construction: at most maxSummaryBytes of input,
// fixed struct types (encoding/json allocates in proportion to the input),
// at most as many zones, error codes and rcodes as an edge lists (more is
// malformed), every key clipped to maxAnalyticsKey bytes, unknown status,
// cache, action and rcode names folded into "other", and a HyperLogLog
// decoder that checks every length and index before using it and keeps a
// sparse sketch sparse. A decoded summary is therefore at most a few tens of
// KB, whatever its input.
//
// Sampling: summary counters count every request and query the edge served
// (telemetry.Collector observes each one); Summary.SampleRate is the
// request-log sampling rate, which applies only to the sampled log records
// (each carries its own rate). Analytics therefore never scales summary
// counts by it.

const (
	// summarySchema is the only telemetry summary schema analytics decodes.
	summarySchema = 1
	// maxSummaryBytes bounds an accepted summary (the edge bounds its
	// encoding to the same 64 KiB, telemetry.MaxSummaryBytes).
	maxSummaryBytes = 64 << 10
	// otherZoneID is the summary entry aggregating zones an edge (or this
	// aggregator) did not list individually.
	otherZoneID = "__other__"
	// maxAnalyticsKey bounds zone IDs, zone names and top-list keys; longer
	// ones are clipped (the edge clips them to the same length).
	maxAnalyticsKey = 256
	// maxErrorCodeLen bounds an edge error code.
	maxErrorCodeLen = 64
	// maxBootLen bounds a summary's boot ID (the edge sends 16 hex
	// digits); a longer one is clipped.
	maxBootLen = 64
	// maxSummaryTopItems bounds the entries read from each top list of one
	// summary (the edge sends at most 10).
	maxSummaryTopItems = 64
	// What one summary may list at most (telemetry summary.go: 100 zones
	// plus "__other__", 32 error codes plus "__other__", one entry per
	// rcode name). A summary listing more was not produced by a conforming
	// edge and is rejected as malformed: one summary can then neither fill a
	// bucket's zone table nor decode to many times its size.
	maxWireZones  = 101
	maxWireErrors = 33

	// HyperLogLog wire format (telemetry hll.go, encoding version 1):
	// precision 14, 64-bit hashes, registers 0..51.
	hllP    = 14
	hllM    = 1 << hllP
	hllQ    = 64 - hllP
	hllMaxR = hllQ + 1
)

// Label values of the summary's count maps (telemetry collector.go). Any
// other key is counted under "other".
var (
	statusClassNames = [...]string{"1xx", "2xx", "3xx", "4xx", "5xx", "other"}
	cacheStatusNames = [...]string{"hit", "miss", "expired", "stale", "revalidated", "bypass", "none", "other"}
	actionNames      = [...]string{"allow", "block", "challenge", "log", "skip", "rate_limit", "execute", "cache", "other"}
	rcodeNames       = [...]string{
		"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
		"YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "BADVERS", "other",
	}
)

const (
	nStatusClasses = len(statusClassNames)
	nCacheStatuses = len(cacheStatusNames)
	nActions       = len(actionNames)
	nRcodes        = len(rcodeNames)
)

// Cache statuses that count as hits and as lookups for the hit ratio:
// hit, stale and revalidated were served from the cache; miss and expired
// went to the origin. bypass, none and other were not cache lookups.
var (
	cacheHitStatuses  = [...]int{0, 3, 4}
	cacheMissStatuses = [...]int{1, 2}
)

// wireSummary mirrors telemetry.Summary (schema 1).
type wireSummary struct {
	Schema         int               `json:"schema"`
	Start          time.Time         `json:"start"`
	End            time.Time         `json:"end"`
	Boot           string            `json:"boot"`  // telemetry.Summary.Boot ("" from older edges)
	Seq            uint64            `json:"seq"`   // telemetry.Summary.Seq (0 from older edges)
	Final          bool              `json:"final"` // telemetry.Summary.Final
	Requests       uint64            `json:"requests"`
	Bytes          uint64            `json:"bytes"`
	Dropped        uint64            `json:"dropped"`
	Errors         map[string]uint64 `json:"errors"`
	Zones          []wireZone        `json:"zones"`
	ZonesOmitted   int64             `json:"zones_omitted"`
	TopHosts       []wireItem        `json:"top_hosts"`
	TopPaths       []wireItem        `json:"top_paths"`
	TopClientIPs   []wireItem        `json:"top_client_ips"`
	UniqueVisitors uint64            `json:"unique_visitors"`
	Visitors       *string           `json:"visitors"` // base64 of the HyperLogLog binary encoding
	DNS            wireDNS           `json:"dns"`
	Truncated      bool              `json:"truncated"`
}

// wireZone mirrors telemetry.ZoneSummary.
type wireZone struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Requests  uint64            `json:"requests"`
	Bytes     uint64            `json:"bytes"`
	Status    map[string]uint64 `json:"status"`
	Cache     map[string]uint64 `json:"cache"`
	Decisions map[string]uint64 `json:"decisions"`
	Simulated map[string]uint64 `json:"simulated"`
}

// wireItem mirrors telemetry.Item (Count is an upper bound; Err is not used).
type wireItem struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

// wireDNS mirrors telemetry.DNSSummary.
type wireDNS struct {
	Queries uint64            `json:"queries"`
	RCodes  map[string]uint64 `json:"rcodes"`
}

// summaryData is a decoded, validated and normalised summary.
type summaryData struct {
	start, end     time.Time
	boot           string // with seq > 0: the edge numbers its summaries (telemetry Summary.Boot, Seq)
	seq            uint64 // with boot != "": the summary's number in its boot
	final          bool   // the last summary of its boot (telemetry Summary.Final)
	requests       uint64
	bytes          uint64
	dropped        uint64 // telemetry records the edge dropped (not traffic)
	errors         map[string]uint64
	zones          []zoneCounts
	zonesOmitted   uint64
	hosts          []wireItem
	paths          []wireItem
	ips            []wireItem
	uniqueVisitors uint64
	visitors       *hllSketch // nil without a valid sketch
	sketchErr      bool       // the summary carried a sketch that did not decode
	dnsQueries     uint64
	rcodes         [nRcodes]uint64
	truncated      bool
}

// zoneCounts is one zone's counters in a summary.
type zoneCounts struct {
	id, name string
	counters
}

// decodeFailure classifies a summary that was not ingested.
type decodeFailure int

const (
	decodeOK        decodeFailure = iota
	decodeOversize                // larger than maxSummaryBytes
	decodeMalformed               // not a valid schema-1 summary
	decodeSchema                  // a schema this build does not understand
	decodePanic                   // decoding panicked (recovered)
)

// decodeSummary decodes and validates one summary. It never panics on any
// input (callers still recover, D6).
func decodeSummary(raw []byte) (*summaryData, decodeFailure) {
	if len(raw) > maxSummaryBytes {
		return nil, decodeOversize
	}
	var hdr struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return nil, decodeMalformed
	}
	if hdr.Schema != summarySchema {
		return nil, decodeSchema
	}
	var w wireSummary
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, decodeMalformed
	}
	if w.Start.IsZero() || w.End.IsZero() || w.End.Before(w.Start) || w.ZonesOmitted < 0 ||
		len(w.Zones) > maxWireZones || len(w.Errors) > maxWireErrors || len(w.DNS.RCodes) > nRcodes {
		return nil, decodeMalformed
	}
	sd := &summaryData{
		start:          w.Start,
		end:            w.End,
		final:          w.Final,
		requests:       w.Requests,
		bytes:          w.Bytes,
		dropped:        w.Dropped,
		zonesOmitted:   uint64(w.ZonesOmitted),
		uniqueVisitors: w.UniqueVisitors,
		dnsQueries:     w.DNS.Queries,
		truncated:      w.Truncated,
		hosts:          normItems(w.TopHosts),
		paths:          normItems(w.TopPaths),
		ips:            normItems(w.TopClientIPs),
	}
	if w.Boot != "" && w.Seq > 0 { // otherwise unnumbered, as from older edges
		sd.boot, sd.seq = clipKey(w.Boot, maxBootLen), w.Seq
	}
	if len(w.Errors) > 0 {
		sd.errors = make(map[string]uint64, len(w.Errors))
		for k, v := range w.Errors {
			if v > 0 {
				k = clipKey(k, maxErrorCodeLen)
				sd.errors[k] = satAdd(sd.errors[k], v)
			}
		}
	}
	for k, v := range w.DNS.RCodes {
		i := indexOf(rcodeNames[:], k)
		sd.rcodes[i] = satAdd(sd.rcodes[i], v)
	}
	sd.zones = make([]zoneCounts, 0, len(w.Zones))
	for i := range w.Zones {
		z := &w.Zones[i]
		zc := zoneCounts{id: clipKey(z.ID, maxAnalyticsKey), name: clipKey(z.Name, maxAnalyticsKey)}
		zc.requests, zc.bytes = z.Requests, z.Bytes
		addNamed(zc.status[:], statusClassNames[:], z.Status)
		addNamed(zc.cache[:], cacheStatusNames[:], z.Cache)
		addNamed(zc.decisions[:], actionNames[:], z.Decisions)
		addNamed(zc.simulated[:], actionNames[:], z.Simulated)
		sd.zones = append(sd.zones, zc)
	}
	if w.Visitors != nil {
		b, err := base64.StdEncoding.DecodeString(*w.Visitors)
		if sk, ok := decodeHLL(b); err == nil && ok {
			sd.visitors = sk
		} else {
			sd.sketchErr = true
		}
	}
	return sd, decodeOK
}

// normItems clips keys, drops empty keys and zero counts, and keeps at most
// maxSummaryTopItems entries.
func normItems(in []wireItem) []wireItem {
	out := make([]wireItem, 0, min(len(in), maxSummaryTopItems))
	for _, it := range in {
		if len(out) == maxSummaryTopItems {
			break
		}
		if it.Key == "" || it.Count == 0 {
			continue
		}
		out = append(out, wireItem{Key: clipKey(it.Key, maxAnalyticsKey), Count: it.Count})
	}
	return out
}

// addNamed adds the counts of m to dst, indexed by name; unknown names
// count as the last name ("other").
func addNamed(dst []uint64, names []string, m map[string]uint64) {
	for k, v := range m {
		i := indexOf(names, k)
		dst[i] = satAdd(dst[i], v)
	}
}

// indexOf returns the index of name in names, or the last index ("other").
func indexOf(names []string, name string) int {
	for i, n := range names[:len(names)-1] {
		if n == name {
			return i
		}
	}
	return len(names) - 1
}

// clipKey shortens s to at most n bytes without splitting a UTF-8 sequence.
// (encoding/json already replaced invalid UTF-8.) A clipped key is copied so
// it does not keep the long original alive.
func clipKey(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1] // at most the 3 bytes of a split sequence
	}
	return strings.Clone(s)
}

// hllSketch is a decoded visitor sketch: the registers of a dense
// encoding, or only the non-zero registers of a sparse one (an edge with a
// few visitors costs a few bytes instead of 16 KiB).
type hllSketch struct {
	dense  []uint8  // hllM registers; nil for a sparse sketch
	sparse []hllReg // non-zero registers by increasing index
}

// hllReg is one non-zero register of a sparse sketch.
type hllReg struct {
	idx uint16 // < hllM
	r   uint8
}

// mergeInto folds s into the dense registers dst (len hllM): register-wise
// maximum, so dst becomes the sketch of the union of both inputs.
func (s *hllSketch) mergeInto(dst []uint8) {
	if s.dense != nil {
		mergeHLL(dst, s.dense)
		return
	}
	for _, e := range s.sparse {
		if e.r > dst[e.idx] {
			dst[e.idx] = e.r
		}
	}
}

// decodeHLL decodes the telemetry HyperLogLog binary encoding (version 1):
//
//	"HL" 0x01 | precision | 0x00 | 2^p register bytes                         (dense)
//	"HL" 0x01 | precision | 0x01 | uvarint n | n × (uvarint index delta, register)   (sparse)
//
// Any other precision, a register above hllMaxR, an index out of range or
// not strictly increasing, or trailing bytes reject the sketch. A sparse
// sketch stays sparse (its size is bounded by its encoding).
func decodeHLL(b []byte) (*hllSketch, bool) {
	if len(b) < 5 || b[0] != 'H' || b[1] != 'L' || b[2] != 1 || b[3] != hllP {
		return nil, false
	}
	enc := b[4]
	b = b[5:]
	switch enc {
	case 0:
		if len(b) != hllM {
			return nil, false
		}
		for _, r := range b {
			if r > hllMaxR {
				return nil, false
			}
		}
		return &hllSketch{dense: slices.Clone(b)}, true
	case 1:
		n, k := binary.Uvarint(b)
		if k <= 0 {
			return nil, false
		}
		b = b[k:]
		if n > hllM || n > uint64(len(b))/2 {
			return nil, false
		}
		sk := &hllSketch{sparse: make([]hllReg, 0, n)}
		idx := uint64(0)
		for i := uint64(0); i < n; i++ {
			d, k := binary.Uvarint(b)
			if k <= 0 || d >= hllM || (i > 0 && d == 0) {
				return nil, false
			}
			b = b[k:]
			idx += d
			if len(b) < 1 || idx >= hllM {
				return nil, false
			}
			r := b[0]
			b = b[1:]
			if r == 0 || r > hllMaxR {
				return nil, false
			}
			sk.sparse = append(sk.sparse, hllReg{idx: uint16(idx), r: r})
		}
		if len(b) != 0 {
			return nil, false
		}
		return sk, true
	}
	return nil, false
}

// mergeHLL folds src into dst register-wise (maximum): the merged sketch is
// the sketch of the union of both inputs.
func mergeHLL(dst, src []uint8) {
	for i, r := range src[:len(dst)] {
		if r > dst[i] {
			dst[i] = r
		}
	}
}

// estimateHLL is the telemetry HyperLogLog estimator (Ertl, "New
// cardinality estimation algorithms for HyperLogLog sketches", 2017,
// Algorithm 6) over dense registers, so a merged sketch estimates exactly
// as the edge would.
func estimateHLL(reg []uint8) uint64 {
	if len(reg) != hllM {
		return 0
	}
	var c [hllMaxR + 1]int
	for _, r := range reg {
		c[min(int(r), hllMaxR)]++
	}
	if c[0] == hllM {
		return 0
	}
	const m = float64(hllM)
	z := m * hllTau(1-float64(c[hllMaxR])/m)
	for k := hllQ; k >= 1; k-- {
		z = 0.5 * (z + float64(c[k]))
	}
	z += m * hllSigma(float64(c[0])/m)
	est := m * m / (2 * math.Ln2 * z)
	if math.IsNaN(est) || est < 0 {
		return 0
	}
	if est >= math.MaxUint64 {
		return math.MaxUint64
	}
	return uint64(math.Round(est))
}

func hllSigma(x float64) float64 {
	if x == 1 {
		return math.Inf(1)
	}
	y, z := 1.0, x
	for i := 0; i < 1000; i++ {
		x *= x
		zPrev := z
		z += x * y
		y += y
		if z == zPrev {
			break
		}
	}
	return z
}

func hllTau(x float64) float64 {
	if x == 0 || x == 1 {
		return 0
	}
	y, z := 1.0, 1-x
	for i := 0; i < 1000; i++ {
		x = math.Sqrt(x)
		zPrev := z
		y *= 0.5
		z -= (1 - x) * (1 - x) * y
		if z == zPrev {
			break
		}
	}
	return z / 3
}

// satAdd adds without wrapping around.
func satAdd(a, b uint64) uint64 {
	if s := a + b; s >= a {
		return s
	}
	return math.MaxUint64
}
