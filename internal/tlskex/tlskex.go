// Package tlskex measures and enforces the key exchange of the platform's
// TLS connections: which group each handshake negotiated, per path, so a
// silent loss of the post-quantum hybrid (GODEBUG tlsmlkem=0, a classical
// TLS proxy inserted on a link) is seen instead of passing unnoticed.
//
// Every TLS endpoint of the platform leaves tls.Config.CurvePreferences
// nil, so with the Go 1.27 defaults it offers and prefers the hybrid
// groups X25519MLKEM768 (TLS codepoint 4588), then SecP256r1MLKEM768 and
// SecP384r1MLKEM1024. Nothing in crypto/tls logs or counts a handshake
// that ends classical. This package:
//
//   - records the negotiated group of every handshake of a path in a
//     Monitor with fixed-size counters, only once the handshake completed
//     (ConnectionState.CurveID): on clients TraceHandshakes (net/http's
//     TLSHandshakeDone with no error) and ObservedTransport for an
//     http.Transport (through an https:// proxy, the handshake with the
//     target only); on servers ObserveServer for an http.Server; on
//     either RecordConn after tls.Conn.Handshake; PlaintextDial for links
//     that have no TLS at all;
//   - runs a start-up self-test (SelfTest) that turns a silent downgrade
//     of the process's defaults into an error;
//   - offers Require, which restricts a tls.Config to TLS 1.3 and the
//     hybrid groups, for links where both ends are the platform's code: a
//     peer without the hybrid fails the handshake, before any request (and
//     its bearer token) crosses the link.
//
// Observation never changes a handshake: TraceHandshakes, ObserveServer
// and RecordConn only read the state of a completed one, so a handshake
// that fails at any point (a bad server signature after an accepted
// certificate chain included) is never counted. Require does change it,
// which is why it is opt-in.
//
// The package uses the standard library only; it is a leaf (archtest).
package tlskex

import (
	"crypto/tls"
	"sync"
	"time"
)

// Path names the TLS (or plaintext) link a handshake belongs to. The set is
// fixed (Paths); a Record for any other path is dropped.
type Path string

// The paths of the platform.
const (
	PathVisitor       Path = "visitor"        // visitor -> edge (HTTPS listener)
	PathTunnel        Path = "tunnel"         // connector -> edge tunnel listener
	PathOrigin        Path = "origin"         // edge -> origin (proxy transports)
	PathProbe         Path = "probe"          // edge -> origin (active health checks)
	PathControlClient Path = "control_client" // edge -> control plane
	PathControlServer Path = "control_server" // control plane API listener (edges and admin clients)
	PathACME          Path = "acme"           // control plane -> ACME CA
	PathConnector     Path = "connector"      // connector -> edge, seen by the connector
)

// Paths lists every path, in a fixed order.
func Paths() []Path {
	return []Path{PathVisitor, PathTunnel, PathOrigin, PathProbe, PathControlClient, PathControlServer, PathACME, PathConnector}
}

// Group labels: the only values a Result's Label (and the metric label
// built from it) ever takes, so a label set stays within len(Paths()) x
// len(Labels()) = 8 x 11 series.
const (
	LabelX25519MLKEM768     = "X25519MLKEM768"
	LabelSecP256r1MLKEM768  = "SecP256r1MLKEM768"
	LabelSecP384r1MLKEM1024 = "SecP384r1MLKEM1024"
	LabelX25519             = "X25519"
	LabelP256               = "P256"
	LabelP384               = "P384"
	LabelP521               = "P521"
	// LabelTLS12: a TLS 1.2 (or older) handshake. Classical by definition:
	// the hybrid groups exist in TLS 1.3 only.
	LabelTLS12 = "tls12"
	// LabelOther: a TLS 1.3 group outside this list (MLKEM1024, a future
	// one). Never hybrid by this package's definition.
	LabelOther = "other"
	// LabelPlaintext: a link without TLS (an http:// origin or control
	// plane).
	LabelPlaintext = "plaintext"
	// LabelUnknown: the group could not be determined.
	LabelUnknown = "unknown"
)

// Labels lists every label, in a fixed order.
func Labels() []string {
	return []string{
		LabelX25519MLKEM768, LabelSecP256r1MLKEM768, LabelSecP384r1MLKEM1024,
		LabelX25519, LabelP256, LabelP384, LabelP521,
		LabelTLS12, LabelOther, LabelPlaintext, LabelUnknown,
	}
}

// The hybrid groups Go 1.26 added to the defaults (also tls.SecP256r1MLKEM768
// and tls.SecP384r1MLKEM1024; named here for the documentation of the
// codepoints).
const (
	CurveSecP256r1MLKEM768  tls.CurveID = 4587
	CurveSecP384r1MLKEM1024 tls.CurveID = 4589
)

// GroupName returns the label of a TLS 1.3 group: one of the hybrid or
// classical labels, LabelUnknown for 0 (no group), LabelOther for any
// other.
func GroupName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return LabelX25519MLKEM768
	case CurveSecP256r1MLKEM768:
		return LabelSecP256r1MLKEM768
	case CurveSecP384r1MLKEM1024:
		return LabelSecP384r1MLKEM1024
	case tls.X25519:
		return LabelX25519
	case tls.CurveP256:
		return LabelP256
	case tls.CurveP384:
		return LabelP384
	case tls.CurveP521:
		return LabelP521
	case 0:
		return LabelUnknown
	default:
		return LabelOther
	}
}

// IsHybrid reports whether id is one of the post-quantum hybrid groups
// (4587, 4588, 4589): an ML-KEM key exchange combined with a classical one,
// secure if either is.
func IsHybrid(id tls.CurveID) bool {
	switch id {
	case CurveSecP256r1MLKEM768, tls.X25519MLKEM768, CurveSecP384r1MLKEM1024:
		return true
	}
	return false
}

// HybridGroups returns the hybrid groups in Go's preference order: the
// CurvePreferences Require installs.
func HybridGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, CurveSecP256r1MLKEM768, CurveSecP384r1MLKEM1024}
}

// Result is what one handshake negotiated.
type Result struct {
	// Version is tls.VersionTLS12, tls.VersionTLS13, ...; 0 if unknown
	// (and for plaintext).
	Version uint16 `json:"version"`
	// Group is the negotiated key exchange group; 0 if unknown.
	Group tls.CurveID `json:"group"`
	// Label is GroupName(Group) for TLS 1.3, LabelTLS12 below it,
	// LabelPlaintext without TLS, LabelUnknown when unknown.
	Label string `json:"label"`
}

// Hybrid reports whether the handshake used a hybrid post-quantum group.
func (r Result) Hybrid() bool { return r.Version >= tls.VersionTLS13 && IsHybrid(r.Group) }

// Classical reports whether the handshake completed with a classical key
// exchange only: TLS without a hybrid group. Plaintext and unknown results
// are neither hybrid nor classical.
func (r Result) Classical() bool {
	switch r.Label {
	case LabelPlaintext, LabelUnknown, "":
		return false
	}
	return !r.Hybrid()
}

// ResultOf returns the Result of a completed handshake (cs.CurveID, the
// group of Go 1.25 and later).
func ResultOf(cs tls.ConnectionState) Result {
	r := Result{Version: cs.Version, Group: cs.CurveID}
	switch {
	case cs.Version == 0:
		r.Label = LabelUnknown
	case cs.Version < tls.VersionTLS13:
		r.Label = LabelTLS12
	default:
		r.Label = GroupName(cs.CurveID)
	}
	return r
}

// plaintext is the Result of a link without TLS.
var plaintext = Result{Label: LabelPlaintext}

// labelIndex returns the index of l in Labels(), or -1.
func labelIndex(l string) int {
	switch l {
	case LabelX25519MLKEM768:
		return 0
	case LabelSecP256r1MLKEM768:
		return 1
	case LabelSecP384r1MLKEM1024:
		return 2
	case LabelX25519:
		return 3
	case LabelP256:
		return 4
	case LabelP384:
		return 5
	case LabelP521:
		return 6
	case LabelTLS12:
		return 7
	case LabelOther:
		return 8
	case LabelPlaintext:
		return 9
	case LabelUnknown:
		return 10
	}
	return -1
}

// pathIndex returns the index of p in Paths(), or -1.
func pathIndex(p Path) int {
	switch p {
	case PathVisitor:
		return 0
	case PathTunnel:
		return 1
	case PathOrigin:
		return 2
	case PathProbe:
		return 3
	case PathControlClient:
		return 4
	case PathControlServer:
		return 5
	case PathACME:
		return 6
	case PathConnector:
		return 7
	}
	return -1
}

const (
	numPaths  = 8
	numLabels = 11
	// maxSubscribers bounds Monitor.Subscribe.
	maxSubscribers = 8
	// maxSelfTestError bounds the self-test error kept in a Monitor.
	maxSelfTestError = 512
)

// Monitor counts the handshakes of a process per path and label, and keeps
// the last Result of each path and the self-test result. Its memory is
// fixed: 8 x 11 counters. Create it with NewMonitor; the zero value is not
// usable. A nil *Monitor ignores every call (its readers return zero
// values). It is safe for concurrent use.
type Monitor struct {
	hook func(p Path, label string)
	now  func() time.Time

	mu     sync.Mutex
	subs   []func(p Path, label string, n uint64)
	counts [numPaths][numLabels]uint64
	last   [numPaths]Result
	lastAt [numPaths]time.Time
	st     SelfTestReport
}

// NewMonitor returns a Monitor. hook, if set, is called with the path and
// label of every recorded handshake; it runs on the handshake's goroutine
// with the Monitor's lock held, so it must be fast, must not block and
// must not call the Monitor. A panic in it is recovered.
func NewMonitor(hook func(p Path, label string)) *Monitor {
	return &Monitor{hook: hook, now: time.Now}
}

// Subscribe calls fn(p, label, n) once for every non-zero counter (n is its
// value), then fn(p, label, 1) for every later Record, under the Monitor's
// lock: fn sees every handshake exactly once, those recorded before it
// subscribed included (a metric registered after the first handshakes).
// The rules of NewMonitor's hook apply to fn. At most 8 subscribers are
// kept; Subscribe reports false (and drops fn) beyond.
func (m *Monitor) Subscribe(fn func(p Path, label string, n uint64)) bool {
	if m == nil || fn == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.subs) >= maxSubscribers {
		return false
	}
	paths, labels := Paths(), Labels()
	for i := range m.counts {
		for j, n := range m.counts[i] {
			if n > 0 {
				call(func() { fn(paths[i], labels[j], n) })
			}
		}
	}
	m.subs = append(m.subs, fn)
	return true
}

// Record counts one handshake of path p. A path outside Paths() is
// ignored; a Label outside Labels() is recomputed from Version and Group.
func (m *Monitor) Record(p Path, r Result) {
	if m == nil {
		return
	}
	i := pathIndex(p)
	if i < 0 {
		return
	}
	j := labelIndex(r.Label)
	if j < 0 {
		r = ResultOf(tls.ConnectionState{Version: r.Version, CurveID: r.Group})
		j = labelIndex(r.Label)
	}
	at := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counts[i][j]++
	m.last[i], m.lastAt[i] = r, at
	if m.hook != nil {
		call(func() { m.hook(p, r.Label) })
	}
	for _, fn := range m.subs {
		call(func() { fn(p, r.Label, 1) })
	}
}

// RecordPlaintext counts one connection of path p without TLS.
func (m *Monitor) RecordPlaintext(p Path) { m.Record(p, plaintext) }

// SetSelfTest records the result of SelfTest (nil: passed).
func (m *Monitor) SetSelfTest(err error) {
	if m == nil {
		return
	}
	st := SelfTestReport{Ran: true, OK: err == nil, At: m.now()}
	if err != nil {
		st.Error = clip(err.Error(), maxSelfTestError)
	}
	m.mu.Lock()
	m.st = st
	m.mu.Unlock()
}

// SelfTest returns the recorded self-test result.
func (m *Monitor) SelfTest() SelfTestReport {
	if m == nil {
		return SelfTestReport{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st
}

// Last returns the most recent Result of path p; ok is false before the
// first one.
func (m *Monitor) Last(p Path) (r Result, ok bool) {
	i := pathIndex(p)
	if m == nil || i < 0 {
		return Result{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last[i], !m.lastAt[i].IsZero()
}

// Count returns how many handshakes of path p were recorded with label.
func (m *Monitor) Count(p Path, label string) uint64 {
	i, j := pathIndex(p), labelIndex(label)
	if m == nil || i < 0 || j < 0 {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[i][j]
}

// Report is a Monitor's state in a JSON-friendly form (GET /api/v1/tls).
type Report struct {
	SelfTest SelfTestReport `json:"self_test"`
	// Paths holds the paths with at least one recorded connection.
	Paths map[Path]PathReport `json:"paths"`
}

// SelfTestReport is the result of the start-up self-test.
type SelfTestReport struct {
	Ran   bool      `json:"ran"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
	At    time.Time `json:"at,omitzero"`
}

// PathReport is one path's counters and its last Result.
type PathReport struct {
	// Counts holds the non-zero counters by label.
	Counts map[string]uint64 `json:"counts"`
	// Total counts every recorded connection, Hybrid those with a hybrid
	// group.
	Total  uint64    `json:"total"`
	Hybrid uint64    `json:"hybrid"`
	Last   Result    `json:"last"`
	LastAt time.Time `json:"last_at"`
}

// Snapshot returns the Monitor's state.
func (m *Monitor) Snapshot() Report {
	rep := Report{Paths: map[Path]PathReport{}}
	if m == nil {
		return rep
	}
	paths, labels := Paths(), Labels()
	m.mu.Lock()
	defer m.mu.Unlock()
	rep.SelfTest = m.st
	for i := range m.counts {
		if m.lastAt[i].IsZero() {
			continue
		}
		pr := PathReport{Counts: map[string]uint64{}, Last: m.last[i], LastAt: m.lastAt[i]}
		for j, n := range m.counts[i] {
			if n == 0 {
				continue
			}
			pr.Counts[labels[j]] = n
			pr.Total += n
			if j <= 2 { // the hybrid labels come first in Labels()
				pr.Hybrid += n
			}
		}
		rep.Paths[paths[i]] = pr
	}
	return rep
}

// call runs f, recovering a panic: a metrics hook must never fail a
// handshake.
func call(f func()) {
	defer func() { _ = recover() }()
	f()
}

// clip cuts s to at most n bytes.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
