package assemble

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// rotationProxy stands between an edge and the control plane. It passes
// everything through; the first rotation request it sees is forwarded but
// its answer is lost (the connection is closed without one), as when the
// edge crashes between sending and receiving.
type rotationProxy struct {
	t      *testing.T
	target string
	idFile string
	rp     *httputil.ReverseProxy

	mu        sync.Mutex
	requests  []configsync.RotateRequest // rotation request bodies, in order
	savedRIDs []string                   // the identity file's RotateRequestID when each was sent
	answers   []configsync.Identity      // the control plane's answers, in order
	dropped   chan struct{}              // closed once the first answer was dropped
	dropOnce  sync.Once
	n         atomic.Int32
}

func newRotationProxy(t *testing.T, target, idFile string) (*rotationProxy, string) {
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	p := &rotationProxy{t: t, target: target, idFile: idFile, rp: httputil.NewSingleHostReverseProxy(u), dropped: make(chan struct{})}
	p.rp.ErrorLog = log.New(io.Discard, "", 0)
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, srv.URL
}

func (p *rotationProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != configsync.RotatePath {
		p.rp.ServeHTTP(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, configsync.MaxEnrollBody))
	var req configsync.RotateRequest
	_ = json.Unmarshal(body, &req)
	saved := ""
	if id, err := configsync.LoadIdentity(p.idFile); err == nil {
		saved = id.RotateRequestID
	}
	fwd, err := http.NewRequestWithContext(r.Context(), http.MethodPost, p.target+r.URL.Path, bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	fwd.Header = r.Header.Clone()
	resp, err := http.DefaultClient.Do(fwd)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	answer, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var id configsync.Identity
	_ = json.Unmarshal(answer, &id)
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.savedRIDs = append(p.savedRIDs, saved)
	p.answers = append(p.answers, id)
	p.mu.Unlock()
	if p.n.Add(1) == 1 && resp.StatusCode == http.StatusOK {
		// The control plane rotated; the edge never hears of it.
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
		p.dropOnce.Do(func() { close(p.dropped) })
		return
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(answer)
}

func (p *rotationProxy) snapshot() ([]configsync.RotateRequest, []string, []configsync.Identity) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]configsync.RotateRequest(nil), p.requests...), append([]string(nil), p.savedRIDs...), append([]configsync.Identity(nil), p.answers...)
}

// TestRotationRestartBetweenSendAndAnswer: the edge saves its rotation's
// request ID with its identity before sending it; the control plane
// rotates but the answer is lost and the edge restarts. Restarted, the
// edge retries at once with the saved request ID and gets the same
// identity, which it saves and uses. Meanwhile, the previous token without
// the request ID (a thief) gets 401 and does not disturb the window.
func TestRotationRestartBetweenSendAndAnswer(t *testing.T) {
	s := startControl(t, ControlConfig{Options: control.Options{DevMode: true, NodeTokenTTL: time.Hour}})
	ctx := context.Background()
	join, _, _, err := s.ctl.Service.CreateJoinToken(ctx, "test", time.Hour, 1, model.NodeDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	idPath := filepath.Join(dir, IdentityFileName)
	proxy, proxyURL := newRotationProxy(t, s.url, idPath)
	cfg := EdgeConfig{EdgeID: "edge-r", ControlURL: proxyURL, JoinToken: join, StateDir: dir, Logger: quiet(), PollWait: time.Second}

	first, err := NewEdge(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	old := *first.Identity()
	// Past the half-life: the first edge rotates at once.
	first.now = func() time.Time { return time.Now().Add(31 * time.Minute) }
	ctx1, crash := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- first.Run(ctx1) }()
	select {
	case <-proxy.dropped:
	case <-time.After(10 * time.Second):
		crash()
		t.Fatal("the edge did not rotate")
	}
	crash() // the edge dies before it hears the answer
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}

	reqs, saved, answers := proxy.snapshot()
	rid := reqs[0].RequestID
	if rid == "" || len(rid) > configsync.MaxRequestIDLen {
		t.Fatalf("rotation sent with request ID %q", rid)
	}
	if saved[0] != rid {
		t.Fatalf("when the rotation was sent the identity file held request ID %q, want %q (saved before sending)", saved[0], rid)
	}
	lost := answers[0]
	if lost.Token == "" || lost.Token == old.Token {
		t.Fatalf("the control plane's answer %+v is not a rotation", lost)
	}
	onDisk, err := configsync.LoadIdentity(idPath)
	if err != nil || onDisk.Token != old.Token || onDisk.RotateRequestID != rid {
		t.Fatalf("identity after the crash = %+v, %v; want the previous token with request ID %q", onDisk, err, rid)
	}

	// Whoever else holds the previous token gets nothing, and the node's
	// window is untouched.
	thief := old
	thief.RotateRequestID = ""
	var se *configsync.StatusError
	if _, err := configsync.Rotate(ctx, nil, s.url, thief); !errors.As(err, &se) || se.StatusCode != http.StatusUnauthorized {
		t.Fatalf("rotation with the previous token and no request ID = %v, want 401", err)
	}
	thief.RotateRequestID = "not-the-request-id"
	if _, err := configsync.Rotate(ctx, nil, s.url, thief); !errors.As(err, &se) || se.StatusCode != http.StatusUnauthorized {
		t.Fatalf("rotation with the previous token and a wrong request ID = %v, want 401", err)
	}
	if !s.ctl.Service.Authorize(old.Token, old.NodeID) {
		t.Fatal("the previous token stopped working before the new one was used")
	}

	// The restarted edge finishes the rotation with the saved request ID.
	cfg.JoinToken = ""
	second, err := NewEdge(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	runEdge(t, second)
	deadline := time.Now().Add(10 * time.Second)
	for id := second.Identity(); id.Token != lost.Token || id.RotateRequestID != ""; id = second.Identity() {
		if time.Now().After(deadline) {
			t.Fatalf("the restarted edge holds %+v, want the lost identity %+v", id, lost)
		}
		time.Sleep(20 * time.Millisecond)
	}
	reqs, _, answers = proxy.snapshot()
	if len(reqs) != 2 || reqs[1].RequestID != rid {
		t.Fatalf("rotation requests %+v: want one retry with request ID %q", reqs, rid)
	}
	if answers[1].Token != lost.Token || !answers[1].ExpiresAt.Equal(lost.ExpiresAt) {
		t.Fatalf("retry answered %+v, want %+v", answers[1], lost)
	}
	onDisk, err = configsync.LoadIdentity(idPath)
	if err != nil || onDisk.Token != lost.Token || onDisk.RotateRequestID != "" {
		t.Fatalf("saved identity %+v, %v; want the rotated token without a pending request ID", onDisk, err)
	}
	// The edge polls with the new token, which ends the window.
	_, rev := s.createZone(t, "rotated-after-restart.test")
	waitEdgeApplied(t, second, rev)
	if s.ctl.Service.Authorize(old.Token, old.NodeID) {
		t.Fatal("the previous token still works after the new one was used")
	}
}

// TestRotateLoopKeepsPreviousTokenUntilSaved: if the rotated identity
// cannot be saved, the edge keeps its previous token and the rotation's
// request ID, and retries with them; the retry's answer (the same
// identity) is saved once the file can be written, and only then is the
// new token used. The request ID is drawn once.
func TestRotateLoopKeepsPreviousTokenUntilSaved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(dir, IdentityFileName)
	var (
		mu      sync.Mutex
		rids    []string
		inGap   *configsync.Identity // the edge's identity when the retry arrived
		e       *Edge
		edgeSet = make(chan struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-edgeSet
		var req configsync.RotateRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		rids = append(rids, req.RequestID)
		n := len(rids)
		if n == 2 {
			inGap = e.Identity()
		}
		mu.Unlock()
		switch n {
		case 1: // the identity cannot be saved after this answer
			if err := os.RemoveAll(dir); err != nil {
				t.Error(err)
			}
		case 2:
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Error(err)
			}
		}
		if r.Header.Get("Authorization") != "Bearer old-token" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(configsync.Identity{NodeID: "nd_rotate", Token: "new-token", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
	}))
	defer srv.Close()
	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "nd_rotate", Token: "old-token"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	start := &configsync.Identity{NodeID: "nd_rotate", Token: "old-token", IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(time.Hour)}
	if err := configsync.SaveIdentity(idFile, start); err != nil {
		t.Fatal(err)
	}
	var draws atomic.Int32
	e = &Edge{
		log: quiet(), now: time.Now, rotateMin: 10 * time.Millisecond, rotateMax: 20 * time.Millisecond,
		idFile: idFile, baseURL: srv.URL, HTTPSource: src, identity: start,
		newRequestID: func() (string, error) { draws.Add(1); return "request-1", nil },
	}
	close(edgeSet)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.rotateLoop(ctx)
	}()
	defer func() { cancel(); <-done }()

	deadline := time.Now().Add(5 * time.Second)
	for e.Identity().Token != "new-token" {
		if time.Now().After(deadline) {
			t.Fatalf("not rotated; identity %+v", e.Identity())
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(rids) != 2 || rids[0] != "request-1" || rids[1] != "request-1" || draws.Load() != 1 {
		t.Fatalf("request IDs sent %q, %d drawn; want the same one twice, drawn once", rids, draws.Load())
	}
	if inGap == nil || inGap.Token != "old-token" || inGap.RotateRequestID != "request-1" {
		t.Fatalf("between the unsaved answer and the retry the edge held %+v; want the previous token and its request ID", inGap)
	}
	saved, err := configsync.LoadIdentity(idFile)
	if err != nil || saved.Token != "new-token" || saved.RotateRequestID != "" {
		t.Fatalf("saved identity %+v, %v", saved, err)
	}
	if id := e.Identity(); id.RotateRequestID != "" {
		t.Fatalf("identity in use %+v still has a pending request ID", id)
	}
}

// TestRotateLoopDoesNotSendUnsavedRequestID: a rotation whose request ID
// cannot be saved first is not sent (a restart could not retry it).
func TestRotateLoopDoesNotSendUnsavedRequestID(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "no", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "nd_rotate", Token: "old-token"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var draws atomic.Int32
	e := &Edge{
		log: quiet(), now: time.Now, rotateMin: time.Millisecond, rotateMax: 2 * time.Millisecond,
		// The directory does not exist: nothing can be saved.
		idFile: filepath.Join(t.TempDir(), "missing", IdentityFileName), baseURL: srv.URL, HTTPSource: src,
		identity:     &configsync.Identity{NodeID: "nd_rotate", Token: "old-token", IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(time.Hour)},
		newRequestID: func() (string, error) { draws.Add(1); return "request-x", nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.rotateLoop(ctx)
	}()
	// Three attempts, each refused before sending (or, were the ID sent
	// unsaved, a request at the server).
	deadline := time.Now().Add(10 * time.Second)
	for draws.Load() < 3 && calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if n := calls.Load(); n != 0 {
		t.Fatalf("%d rotation requests sent without their request ID saved", n)
	}
	if id := e.Identity(); id.RotateRequestID != "" || id.Token != "old-token" {
		t.Fatalf("identity %+v", id)
	}
}
