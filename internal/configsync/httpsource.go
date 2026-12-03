package configsync

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const (
	defaultPollWait = 30 * time.Second
	// pollGrace is added to the long-poll wait to form the per-request
	// timeout, so a hung control plane cannot block an edge forever.
	pollGrace = 15 * time.Second
	// maxErrorBody bounds how much of an error response is quoted.
	maxErrorBody = 512
)

// HTTPSourceOptions configures an HTTPSource.
type HTTPSourceOptions struct {
	// BaseURL is the control plane's URL, e.g. "https://cp.example.net".
	// Plain http:// is refused for non-loopback hosts unless AllowInsecure
	// is set, because configs carry private keys.
	BaseURL string
	// EdgeID identifies this edge to the control plane. Required.
	EdgeID string
	// Token is the edge bearer token; "" sends none.
	Token string
	// Client defaults to a client with no overall timeout (each poll gets
	// its own deadline of Wait plus a grace period). A custom Client's
	// Timeout, if set, must exceed Wait. Redirects are never followed.
	Client *http.Client
	// Wait is the long-poll wait requested from the server. Default 30s.
	Wait time.Duration
	// AllowInsecure permits http:// to non-loopback hosts.
	AllowInsecure bool
}

// HTTPSource is a Source (and FeedSource) that long-polls a Hub's Handler
// over HTTP.
type HTTPSource struct {
	pollURL string
	feedURL string
	edgeID  string
	client  *http.Client
	wait    time.Duration
	minGap  time.Duration // minimum interval between empty polls

	contact atomic.Int64 // unix nanos of the last successful poll (200 or 204)

	mu     sync.Mutex
	token  string  // bearer token; replaced by SetToken after a rotation
	status *Status // latest reported status, sent with every poll
}

// NewHTTPSource validates o and returns an HTTPSource.
func NewHTTPSource(o HTTPSourceOptions) (*HTTPSource, error) {
	if err := checkEdgeID(o.EdgeID); err != nil {
		return nil, err
	}
	base, err := url.Parse(o.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("configsync: invalid base URL: %w", err)
	}
	if err := checkBaseURL(base, o.AllowInsecure); err != nil {
		return nil, err
	}
	if o.Wait <= 0 {
		o.Wait = defaultPollWait
	}
	client := http.Client{}
	if o.Client != nil {
		client = *o.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPSource{
		pollURL: base.JoinPath(PollPath).String(),
		feedURL: base.JoinPath(FeedPath).String(),
		edgeID:  o.EdgeID,
		token:   o.Token,
		client:  &client,
		wait:    o.Wait,
		minGap:  min(o.Wait, time.Second),
	}, nil
}

// checkBaseURL enforces https, except for loopback hosts or AllowInsecure.
func checkBaseURL(u *url.URL, allowInsecure bool) error {
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("configsync: base URL %q has no host", u.Redacted())
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowInsecure || isLoopback(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("configsync: refusing plain http to non-loopback host %q (configs carry private keys); use https or AllowInsecure", u.Hostname())
	default:
		return fmt.Errorf("configsync: unsupported base URL scheme %q", u.Scheme)
	}
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SetToken replaces the bearer token sent with every following request,
// e.g. after the edge rotated its node token. "" sends none.
func (s *HTTPSource) SetToken(token string) {
	s.mu.Lock()
	s.token = token
	s.mu.Unlock()
}

func (s *HTTPSource) currentToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token
}

// Report stores st to be sent with every following poll. An empty
// st.EdgeID is filled in; it fails only if st names a different edge, which
// the server would reject on every poll.
func (s *HTTPSource) Report(_ context.Context, st Status) error {
	if st.EdgeID == "" {
		st.EdgeID = s.edgeID
	}
	if st.EdgeID != s.edgeID {
		return fmt.Errorf("configsync: status for edge %q reported through source of edge %q", st.EdgeID, s.edgeID)
	}
	st = cloneStatus(st)
	s.mu.Lock()
	s.status = &st
	s.mu.Unlock()
	return nil
}

// LastContact returns when a poll last succeeded (a config or an empty
// 204), or the zero time if none has. Implements ContactReporter.
func (s *HTTPSource) LastContact() time.Time {
	n := s.contact.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// Next long-polls until the server returns a config other than have, or ctx
// ends. Transport and HTTP errors are returned at once so the caller can back
// off; empty polls are spaced at least min(Wait, 1s) apart.
func (s *HTTPSource) Next(ctx context.Context, have Version) (*edgeconfig.Config, error) {
	for {
		start := time.Now()
		cfg, err := s.poll(ctx, have)
		if err != nil || cfg != nil {
			return cfg, err
		}
		if err := sleep(ctx, s.minGap-time.Since(start)); err != nil {
			return nil, err
		}
	}
}

// poll performs one long-poll. It returns (nil, nil) when nothing newer
// arrived in time.
func (s *HTTPSource) poll(ctx context.Context, have Version) (*edgeconfig.Config, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, cancel, err := s.newRequest(ctx, have)
	if err != nil {
		return nil, err
	}
	defer cancel()
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("configsync: poll: %w", err)
	}
	defer drainClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusNoContent:
		s.contact.Store(time.Now().UnixNano())
		return nil, nil
	case http.StatusOK:
		cfg, err := decodeResponse(resp)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		if Of(cfg) == have {
			return nil, fmt.Errorf("configsync: poll: server returned config %s/%d, the version the edge already has",
				cfg.Epoch, cfg.Rev)
		}
		s.contact.Store(time.Now().UnixNano())
		return cfg, nil
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, fmt.Errorf("configsync: poll: unexpected status %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
}

// newRequest builds a poll request whose context also bounds the whole
// exchange; the returned cancel func releases it.
func (s *HTTPSource) newRequest(ctx context.Context, have Version) (*http.Request, context.CancelFunc, error) {
	s.mu.Lock()
	body, err := json.Marshal(pollRequest{
		EdgeID: s.edgeID,
		Have:   have,
		Status: s.status,
		WaitMS: s.wait.Milliseconds(),
	})
	token := s.token
	s.mu.Unlock()
	if err != nil {
		return nil, nil, fmt.Errorf("configsync: encode poll: %w", err)
	}
	rctx, cancel := context.WithTimeout(ctx, s.wait+pollGrace)
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, s.pollURL, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("configsync: build poll: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", edgeconfig.ContentType)
	// Setting Accept-Encoding ourselves turns off the transport's
	// transparent decompression; decodeResponse gunzips explicitly.
	req.Header.Set("Accept-Encoding", "gzip")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, cancel, nil
}

// decodeResponse decodes a 200 poll response body.
func decodeResponse(resp *http.Response) (*edgeconfig.Config, error) {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != edgeconfig.ContentType {
		return nil, fmt.Errorf("configsync: poll: unexpected content type %q", resp.Header.Get("Content-Type"))
	}
	var body io.Reader = resp.Body
	switch enc := strings.ToLower(resp.Header.Get("Content-Encoding")); enc {
	case "gzip":
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("configsync: poll: gunzip: %w", err)
		}
		defer zr.Close()
		body = zr
	case "", "identity":
	default:
		return nil, fmt.Errorf("configsync: poll: unsupported content encoding %q", enc)
	}
	cfg, err := edgeconfig.Decode(body)
	if err != nil {
		return nil, fmt.Errorf("configsync: poll: %w", err)
	}
	return cfg, nil
}

// drainClose reads a little of what is left of body, so the connection can
// be reused, and closes it.
func drainClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4<<10))
	_ = body.Close()
}

// sleep waits for d or until ctx ends, whichever is first.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
