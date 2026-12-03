package control

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/fleet"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Fleet: node registry, enrollment and identity (contract C3), steering
// inputs, the health feed (C4) and scaling plan dry runs (C11). See
// docs/ARCHITECTURE.md §6f.
//
// Wiring per-node authentication: the Hub is constructed before the
// Service, so the Hub's Authorize hook closes over a variable assigned
// afterwards. Authorize is nil-safe, so a poll that arrives before the
// assignment is simply refused:
//
//	var svc *control.Service
//	hub := configsync.NewHub(configsync.HubOptions{
//		Authorize: func(token, edgeID string) bool { return svc.Authorize(token, edgeID) },
//	})
//	var err error
//	svc, err = control.New(control.Options{Store: st, Hub: hub, ...}) // "=", not ":=", or the hook sees nil forever
//
// Assign svc before the Hub's handler starts serving (starting the server
// goroutine afterwards also orders the write before every read). Then
// mount api.New(api.Options{Service: svc, Hub: hub, ...}): it serves the
// Hub's poll and feed endpoints and the enrollment endpoints. Without
// Authorize the Hub keeps its shared-token mode (HubOptions.EdgeToken), for
// dev and simple deployments.

// Errors of the fleet operations, besides the common ones.
var (
	// ErrUnauthorized means a join token or node token was refused. The
	// message is the same whatever the reason (unknown, wrong, expired,
	// used up, disabled), so it is no oracle (HTTP 401).
	ErrUnauthorized = errors.New("unauthorized")
	// ErrRateLimited means too many attempts from one source (HTTP 429).
	ErrRateLimited = errors.New("rate limited")
	// ErrNotConfigured means an optional feature is not set up (HTTP 404).
	ErrNotConfigured = errors.New("not configured")
)

var (
	errEnrollDenied = fmt.Errorf("%w: the join token is invalid, expired or used up", ErrUnauthorized)
	errTokenDenied  = fmt.Errorf("%w: the node token is invalid or expired, or the node is disabled", ErrUnauthorized)
)

// Fleet defaults and limits.
const (
	defaultNodeTokenTTL  = 30 * 24 * time.Hour
	defaultFeedInterval  = 5 * time.Second
	defaultJoinTokenTTL  = time.Hour
	maxJoinTokenTTL      = 7 * 24 * time.Hour
	defaultJoinTokenUses = 1
	// MaxNodes bounds the node registry (the Hub tracks as many edges).
	MaxNodes = configsync.MaxEdges
	// MaxJoinTokens bounds stored join tokens; expired and used-up tokens
	// are pruned to make room.
	MaxJoinTokens = 1000

	// Enrollment attempts per source address (IPv6: per /64), and token
	// rotations per node, per minute; and the most sources tracked.
	attemptsPerMinute = 10
	maxRateTable      = 10000

	// Feed parameters (contract C4).
	feedMaxStale  = 5 * time.Minute
	feedHeartbeat = 60 * time.Second
	downAddWindow = time.Minute
	// downAddPercent of the nodes with addresses may be added to the down
	// list per downAddWindow (at least one).
	downAddPercent = 34

	// authLoadTimeout bounds the lazy first load of the auth index.
	authLoadTimeout = 5 * time.Second
)

// fleetState is the Service's in-memory fleet state.
type fleetState struct {
	tokenTTL     time.Duration
	feedInterval time.Duration
	planner      *fleet.PlannerConfig
	rand         io.Reader // token entropy; replaceable in tests
	// maxJoinTokens bounds stored join tokens (MaxJoinTokens; replaceable
	// in tests).
	maxJoinTokens int

	enrollLimit *rateLimiter
	rotateLimit *rateLimiter

	// writeMu serialises node writes with their auth-index updates, so the
	// index sees node changes in commit order.
	writeMu sync.Mutex

	authMu     sync.RWMutex
	authLoaded bool
	authRev    model.Rev
	auth       map[string]authEntry // node ID -> credential

	mu           sync.Mutex
	started      time.Time       // fleet loop start (feed grace period)
	down         map[string]bool // current feed's down set
	adds         []time.Time     // additions to down within downAddWindow
	seq          uint64          // last published feed Seq
	lastFeed     time.Time       // when the last feed was published
	steerWarning string          // ConfigStatus warning from the last steering computation
}

// authEntry is what Authorize needs to know about one node.
type authEntry struct {
	sum     [sha256.Size]byte
	expires time.Time
	ok      bool // has a token and is not disabled
}

func newFleetState(o Options) (*fleetState, error) {
	if o.NodeTokenTTL < 0 || o.FeedInterval < 0 {
		return nil, errors.New("control: NodeTokenTTL and FeedInterval must not be negative")
	}
	if o.Planner != nil {
		if err := o.Planner.Validate(); err != nil {
			return nil, fmt.Errorf("control: planner: %w", err)
		}
	}
	f := &fleetState{
		tokenTTL:      o.NodeTokenTTL,
		feedInterval:  o.FeedInterval,
		planner:       o.Planner,
		rand:          rand.Reader,
		maxJoinTokens: MaxJoinTokens,
		enrollLimit:   newRateLimiter(attemptsPerMinute, maxRateTable),
		rotateLimit:   newRateLimiter(attemptsPerMinute, maxRateTable),
		auth:          make(map[string]authEntry),
		down:          make(map[string]bool),
	}
	if f.tokenTTL == 0 {
		f.tokenTTL = defaultNodeTokenTTL
	}
	if f.feedInterval == 0 {
		f.feedInterval = defaultFeedInterval
	}
	return f, nil
}

// ---- node authentication ----------------------------------------------------

// Authorize reports whether token is the current, unexpired token of node
// edgeID and the node is not disabled. It is meant for
// configsync.HubOptions.Authorize (see the wiring note above) and is safe
// on a nil Service, which authorizes nothing. Tokens are compared as
// SHA-256 digests in constant time.
func (s *Service) Authorize(token, edgeID string) bool {
	if s == nil || token == "" || len(token) > configsync.MaxTokenLen {
		return false
	}
	f := s.fleet
	if !f.authReady() {
		ctx, cancel := context.WithTimeout(context.Background(), authLoadTimeout)
		err := s.refreshAuth(ctx)
		cancel()
		if err != nil {
			s.log.Error("node auth index unavailable; refusing edge", "err", err)
			return false
		}
	}
	sum := sha256.Sum256([]byte(token))
	f.authMu.RLock()
	e, found := f.auth[edgeID]
	f.authMu.RUnlock()
	match := subtle.ConstantTimeCompare(sum[:], e.sum[:]) == 1
	return found && match && e.ok && s.now().Before(e.expires)
}

func (f *fleetState) authReady() bool {
	f.authMu.RLock()
	defer f.authMu.RUnlock()
	return f.authLoaded
}

// refreshAuth rebuilds the auth index from the store.
func (s *Service) refreshAuth(ctx context.Context) error {
	var (
		nodes []*model.Node
		rev   model.Rev
	)
	err := s.store.View(ctx, func(tx store.Tx) error {
		rev = tx.Rev()
		var err error
		nodes, err = store.List[*model.Node](tx, model.KindNode, "")
		return err
	})
	if err != nil {
		return err
	}
	s.fleet.installAuth(rev, nodes)
	return nil
}

// installAuth replaces the auth index with nodes as of rev, unless the
// index already reflects a later revision.
func (f *fleetState) installAuth(rev model.Rev, nodes []*model.Node) {
	idx := make(map[string]authEntry, len(nodes))
	for _, n := range nodes {
		if n != nil {
			idx[n.ID] = authEntryOf(n)
		}
	}
	f.authMu.Lock()
	defer f.authMu.Unlock()
	if f.authLoaded && rev < f.authRev {
		return
	}
	f.auth, f.authRev, f.authLoaded = idx, rev, true
}

// patchAuth applies one node write committed at rev (n nil: node id was
// deleted). Callers hold writeMu, so patches arrive in commit order. A
// patch already covered by a full rebuild at or after rev is skipped, as
// is one before the first load (which will include it).
func (f *fleetState) patchAuth(rev model.Rev, id string, n *model.Node) {
	f.authMu.Lock()
	defer f.authMu.Unlock()
	if !f.authLoaded || rev <= f.authRev {
		return
	}
	if n == nil {
		delete(f.auth, id)
	} else {
		f.auth[id] = authEntryOf(n)
	}
	f.authRev = rev
}

func authEntryOf(n *model.Node) authEntry {
	e := authEntry{expires: n.TokenExpiresAt}
	b, err := hex.DecodeString(n.TokenSHA256)
	if err == nil && len(b) == sha256.Size {
		copy(e.sum[:], b)
		e.ok = n.State != model.NodeDisabled
	}
	return e
}

// ---- secrets ----------------------------------------------------------------

// newSecret returns 32 random bytes, base64url-encoded without padding.
func (f *fleetState) newSecret() (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(f.rand, b[:]); err != nil {
		return "", fmt.Errorf("control: generate secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// secretMatches reports whether sha256(presented) equals the stored hex
// digest, in constant time. A malformed stored digest never matches, after
// the same amount of work.
func secretMatches(storedHex, presented string) bool {
	var want [sha256.Size]byte
	b, err := hex.DecodeString(storedHex)
	valid := err == nil && len(b) == sha256.Size
	if valid {
		copy(want[:], b)
	}
	got := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1 && valid
}

// ---- rate limiting ----------------------------------------------------------

// rateLimiter is a token bucket per key: perMinute attempts per minute,
// bursting to perMinute, for at most maxKeys keys. When the table is full,
// keys whose bucket has refilled are forgotten; if none has, new keys are
// refused (fail closed: these guard credentials, not traffic).
type rateLimiter struct {
	perMinute float64
	maxKeys   int

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(perMinute, maxKeys int) *rateLimiter {
	return &rateLimiter{perMinute: float64(perMinute), maxKeys: maxKeys, buckets: make(map[string]*bucket)}
}

// allow takes one attempt for key at now and reports whether it is
// permitted.
func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= l.maxKeys {
			l.pruneLocked(now)
			if len(l.buckets) >= l.maxKeys {
				return false
			}
		}
		b = &bucket{tokens: l.perMinute, last: now}
		l.buckets[key] = b
	}
	l.refill(b, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *rateLimiter) refill(b *bucket, now time.Time) {
	if el := now.Sub(b.last); el > 0 {
		b.tokens = min(l.perMinute, b.tokens+el.Minutes()*l.perMinute)
		b.last = now
	}
}

// pruneLocked forgets keys whose bucket is full again.
func (l *rateLimiter) pruneLocked(now time.Time) {
	for k, b := range l.buckets {
		l.refill(b, now)
		if b.tokens >= l.perMinute {
			delete(l.buckets, k)
		}
	}
}

// sourceKey is the rate-limit key of a client address: the IPv4 address,
// or the /64 of an IPv6 address (one host usually holds a whole /64).
func sourceKey(remoteIP string) string {
	ip, err := netip.ParseAddr(remoteIP)
	if err != nil {
		return "unparsed"
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}
