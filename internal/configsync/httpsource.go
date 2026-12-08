package configsync

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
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
	// noReportRetry is how long a source does without report-only requests
	// after the server answered one 404 (no report endpoint): polls carry
	// every status meanwhile. Then it tries again, so that a transient 404
	// (a control-plane replica not upgraded yet, a misrouting proxy) does
	// not turn prompt reports off for the life of the process.
	noReportRetry = 5 * time.Minute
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

// HTTPSource is a Source (and FeedSource and Flusher) that long-polls a
// Hub's Handler over HTTP.
//
// Every poll carries the latest reported status. A status that carries a
// telemetry summary not sent yet is also sent at once in a report-only
// request (ReportPath), so that no interval's summary is overwritten before
// a poll carries it and the control plane hears of it without waiting for
// the long poll in flight. At most one report-only request is in flight;
// see Report and Flush. Against a server that answers a report-only request
// 404 (no report endpoint) the source relies on polls alone for
// noReportRetry (5 minutes), then tries again.
type HTTPSource struct {
	pollURL   string
	reportURL string
	feedURL   string
	edgeID    string
	client    *http.Client
	wait      time.Duration
	minGap    time.Duration // minimum interval between empty polls

	contact atomic.Int64 // unix nanos of the last successful poll (200 or 204)
	// noReportUntil is when report-only requests resume (unix nanos; 0 =
	// not suspended) after the server answered one 404: until then polls
	// carry every status.
	noReportUntil atomic.Int64
	now           func() time.Time // clock of noReportUntil (tests replace it)

	mu     sync.Mutex
	token  string  // bearer token; replaced by SetToken after a rotation
	status *Status // latest reported status, sent with every poll

	// Report-only requests; guarded by mu.
	pending   *Status       // newest status still to be sent by a report request
	sending   bool          // a report request is in flight (at most one)
	idle      chan struct{} // closed when sending ends; replaced when it starts
	inflight  []byte        // summary of the status in flight
	delivered []byte        // summary of the last status a report request delivered
	lastSent  *Status       // the last status a report request delivered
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
		pollURL:   base.JoinPath(PollPath).String(),
		reportURL: base.JoinPath(ReportPath).String(),
		feedURL:   base.JoinPath(FeedPath).String(),
		edgeID:    o.EdgeID,
		token:     o.Token,
		client:    &client,
		wait:      o.Wait,
		minGap:    min(o.Wait, time.Second),
		now:       time.Now,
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
// st.EdgeID is filled in; it fails if st names a different edge, which the
// server would reject on every poll.
//
// When st carries a telemetry summary (Status.Summary) that no report
// request has delivered or is delivering, st is also sent at once in a
// report-only request, within ctx: Report returns that request's error. If
// another report request is in flight, st is queued instead (only the
// newest such status is kept) and Report returns at once; the request in
// flight sends it when it ends. A status that failed to be sent is retried
// by the next Report of an unsent summary or by Flush, unless a newer one
// replaced it; polls carry the latest status in any case. After a server
// answered a report request 404 (no report endpoint), Report relies on the
// polls alone for noReportRetry, then sends report requests again.
func (s *HTTPSource) Report(ctx context.Context, st Status) error {
	if st.EdgeID == "" {
		st.EdgeID = s.edgeID
	}
	if st.EdgeID != s.edgeID {
		return fmt.Errorf("configsync: status for edge %q reported through source of edge %q", st.EdgeID, s.edgeID)
	}
	st = cloneStatus(st)
	s.mu.Lock()
	s.status = &st
	if len(st.Summary) == 0 || s.reportSuspended() ||
		bytes.Equal(st.Summary, s.delivered) || bytes.Equal(st.Summary, s.inflight) {
		s.mu.Unlock()
		return nil
	}
	s.pending = &st
	return s.sendLocked(ctx)
}

// Flush sends the latest reported status now in a report-only request,
// unless a report request has already delivered it, and returns once it
// is delivered, the request failed or ctx ended. A report request in
// flight is waited for first. Edges call it at shutdown so that their final
// report, which no poll follows, reaches the control plane; it tries even
// while a 404 suspends Report's report requests (and a success ends the
// suspension). Implements Flusher.
func (s *HTTPSource) Flush(ctx context.Context) error {
	s.mu.Lock()
	for s.sending {
		idle := s.idle
		s.mu.Unlock()
		select {
		case <-idle:
		case <-ctx.Done():
			return ctx.Err()
		}
		s.mu.Lock()
	}
	if s.status == nil || s.status == s.lastSent {
		s.mu.Unlock()
		return nil
	}
	s.pending = s.status
	return s.sendLocked(ctx)
}

var errNoReportEndpoint = errors.New("configsync: report: the control plane has no report endpoint; status is sent with polls only for now")

// reportSuspended reports whether a recent 404 suspends report-only
// requests (see noReportRetry).
func (s *HTTPSource) reportSuspended() bool {
	until := s.noReportUntil.Load()
	return until != 0 && s.now().UnixNano() < until
}

// sendLocked sends s.pending, and whatever is queued while it does, in
// report-only requests within ctx, unless a report request is already in
// flight (that one sends it). s.mu is held on entry and released on return.
func (s *HTTPSource) sendLocked(ctx context.Context) error {
	if s.sending {
		s.mu.Unlock()
		return nil
	}
	s.sending = true
	s.idle = make(chan struct{})
	defer func() {
		s.sending = false
		close(s.idle)
		s.mu.Unlock()
	}()
	for s.pending != nil {
		st := s.pending
		s.pending = nil
		s.inflight = st.Summary
		s.mu.Unlock()
		err := s.postReport(ctx, st)
		s.mu.Lock()
		s.inflight = nil
		if err != nil {
			if s.pending == nil {
				s.pending = st // retried by the next Report of an unsent summary, or Flush
			}
			return err
		}
		s.lastSent = st
		if len(st.Summary) > 0 {
			s.delivered = st.Summary
		}
	}
	return nil
}

// postReport sends st in one report-only request, bounded by ctx (and by
// pollGrace, should ctx have no deadline).
func (s *HTTPSource) postReport(ctx context.Context, st *Status) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	body, err := json.Marshal(reportRequest{EdgeID: s.edgeID, Status: st})
	if err != nil {
		return fmt.Errorf("configsync: encode report: %w", err)
	}
	rctx, cancel := context.WithTimeout(ctx, pollGrace)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, s.reportURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("configsync: build report: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token := s.currentToken(); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("configsync: report: %w", err)
	}
	defer drainClose(resp.Body)
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		s.noReportUntil.Store(0)
		return nil
	case http.StatusNotFound:
		s.noReportUntil.Store(s.now().Add(noReportRetry).UnixNano())
		return errNoReportEndpoint
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return fmt.Errorf("configsync: report: unexpected status %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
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
