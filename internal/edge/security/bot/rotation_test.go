package bot

import (
	"errors"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

var (
	keyOld = []byte("old zone key: sixteen bytes or more")
	keyNew = []byte("new zone key: sixteen bytes or more")
)

// The edges of a rotation: in phase accept they sign with the old key and
// accept the new one; in phase sign the reverse. A clearance made by
// either edge clears on the other, and nothing else does.
func TestChallengerAcceptKeysClearance(t *testing.T) {
	plain := NewChallenger("zone1", keyOld, 8)
	accept := NewChallengerKeys("zone1", keyOld, [][]byte{keyNew}, 8) // phase accept
	sign := NewChallengerKeys("zone1", keyNew, [][]byte{keyOld}, 8)   // phase sign
	retired := NewChallenger("zone1", keyNew, 8)                      // after retirement
	before := plain.Clearance(ip4, t0)                                // issued before the rotation
	inAccept := accept.Clearance(ip4, t0)
	inSign := sign.Clearance(ip4, t0)
	now := t0.Add(time.Minute)
	for _, c := range []struct {
		name  string
		c     *Challenger
		value string
		want  bool
	}{
		{"pre-rotation cookie, phase accept", accept, before, true},
		{"pre-rotation cookie, phase sign", sign, before, true},
		{"phase-accept cookie, phase sign", sign, inAccept, true},
		{"phase-sign cookie, phase accept", accept, inSign, true},
		{"pre-rotation cookie after retirement", retired, before, false},
		{"phase-sign cookie after retirement", retired, inSign, true},
		{"phase-sign cookie on an old edge (sign key only)", plain, inSign, false},
		{"other zone", NewChallengerKeys("zone2", keyNew, [][]byte{keyOld}, 8), before, false},
	} {
		if got := c.c.Cleared(c.value, ip4, now); got != c.want {
			t.Errorf("%s: Cleared = %v, want %v", c.name, got, c.want)
		}
	}
	// Accept keys do not weaken the other checks.
	if sign.Cleared(before, netipOther(), now) {
		t.Error("accept-key cookie cleared from another prefix")
	}
	if sign.Cleared(before, ip4, t0.Add(ClearanceTTL)) {
		t.Error("expired accept-key cookie cleared")
	}
}

// A challenge issued by an edge that signs with the other key of the
// rotation is solved on this one.
func TestChallengerAcceptKeysVerify(t *testing.T) {
	accept := NewChallengerKeys("zone1", keyOld, [][]byte{keyNew}, 8)
	sign := NewChallengerKeys("zone1", keyNew, [][]byte{keyOld}, 8)
	salt := [16]byte{1, 2, 3}
	ch := accept.Issue(ip4, t0, salt) // issued in phase accept (old key)
	nonce := solve(t, ch)
	exp := strconv.FormatInt(ch.Expires, 10)
	if err := sign.Verify(ip4, t0.Add(time.Minute), exp, ch.Salt, nonce); err != nil {
		t.Fatalf("phase-accept challenge solved on a phase-sign edge: %v", err)
	}
	if err := accept.Verify(ip4, t0.Add(time.Minute), exp, ch.Salt, nonce); err != nil {
		t.Fatalf("own challenge: %v", err)
	}
	// After retirement (new key only) the old-key challenge needs new work.
	retired := NewChallenger("zone1", keyNew, 8)
	if err := retired.Verify(ip4, t0.Add(time.Minute), exp, ch.Salt, nonce); !errors.Is(err, ErrInsufficientWork) {
		t.Fatalf("retired key: Verify = %v, want ErrInsufficientWork", err)
	}
	unrelated := NewChallengerKeys("zone1", []byte("unrelated key, sixteen bytes+"), [][]byte{[]byte("another unrelated key 16+")}, 8)
	if err := unrelated.Verify(ip4, t0.Add(time.Minute), exp, ch.Salt, nonce); !errors.Is(err, ErrInsufficientWork) {
		t.Fatalf("unrelated keys: Verify = %v, want ErrInsufficientWork", err)
	}
}

// Challenges and clearances are always made with the sign key.
func TestChallengerIssuesWithSignKeyOnly(t *testing.T) {
	both := NewChallengerKeys("zone1", keyNew, [][]byte{keyOld}, 8)
	onlySign := NewChallenger("zone1", keyNew, 8)
	onlyAccept := NewChallenger("zone1", keyOld, 8)
	salt := [16]byte{9}
	if both.Issue(ip4, t0, salt) != onlySign.Issue(ip4, t0, salt) {
		t.Error("Issue does not use the sign key")
	}
	v := both.Clearance(ip4, t0)
	if v != onlySign.Clearance(ip4, t0) {
		t.Error("Clearance does not use the sign key")
	}
	if onlyAccept.Cleared(v, ip4, t0) {
		t.Error("a clearance verifies under the accept key alone")
	}
	if both.ClearanceCookie(ip4, t0, true).Value != v {
		t.Error("ClearanceCookie does not use the sign key")
	}
}

func TestChallengerMaxAcceptKeys(t *testing.T) {
	if n := MaxAcceptKeys; n != 1 {
		t.Fatalf("MaxAcceptKeys = %d", n)
	}
	third := []byte("a third key, sixteen bytes or more")
	c := NewChallengerKeys("zone1", keyNew, [][]byte{nil, keyOld, third}, 8)
	if c.AcceptKeys() != 1 {
		t.Fatalf("AcceptKeys = %d, want 1 (empty skipped, extra dropped)", c.AcceptKeys())
	}
	if !c.Cleared(NewChallenger("zone1", keyOld, 8).Clearance(ip4, t0), ip4, t0) {
		t.Error("the first non-empty accept key is not used")
	}
	if c.Cleared(NewChallenger("zone1", third, 8).Clearance(ip4, t0), ip4, t0) {
		t.Error("a key beyond MaxAcceptKeys is accepted")
	}
	// The keys are copied.
	k := append([]byte(nil), keyOld...)
	c = NewChallengerKeys("zone1", keyNew, [][]byte{k}, 8)
	k[0] ^= 1
	if !c.Cleared(NewChallenger("zone1", keyOld, 8).Clearance(ip4, t0), ip4, t0) {
		t.Error("accept key not copied")
	}
}

// The TTLs are those of the release before rotation support; the control
// plane's retire grace is derived from the same constants.
func TestChallengeTTLsShared(t *testing.T) {
	if c, s := ClearanceTTL, ChallengeTTL; c != 30*time.Minute || s != 5*time.Minute {
		t.Fatalf("TTLs %v %v", c, s)
	}
}

// The cookie and challenge formats are those of the release before
// rotation support (values computed by that code).
func TestChallengeFormatsUnchanged(t *testing.T) {
	c := NewChallengerKeys("zone1", key, [][]byte{keyOld}, 8)
	if got := c.Clearance(ip4, t0); got != goldenClearance {
		t.Errorf("Clearance = %q, want %q", got, goldenClearance)
	}
	if got := c.Issue(ip4, t0, [16]byte{0xab, 0xcd, 0xef}).Value; got != goldenChallengeValue {
		t.Errorf("challenge value = %q, want %q", got, goldenChallengeValue)
	}
}

func TestScorerVersionStripsExtension(t *testing.T) {
	cfg := &edgeconfig.BotConfig{Version: "1", BadUserAgents: []string{"curl/"}}
	if err := cfg.SetChallengeAccept([]string{"q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k="}); err != nil {
		t.Fatal(err)
	}
	s, _ := NewScorer(cfg)
	if s.Version() != "1" {
		t.Fatalf("Version = %q, want the name without extension lines", s.Version())
	}
}

// Computed by the challenge code at 80e418e (before rotation support) for
// key, ip4 and t0.
const (
	goldenClearance      = "AQAAAABlU_gIGAAAAAAAAAAAAAD__8YzZACw-eEuK6ycgbQ4-yqFP_fSw17ckGA32FKvVaGgjxAbtg"
	goldenChallengeValue = "8af6b6d9447537bfb2bbb4a75a28f821db01e305973d7786c65bb83f6d6d928a"
)

func netipOther() netip.Addr { return netip.MustParseAddr("198.51.99.7") }
