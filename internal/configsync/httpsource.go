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
	// maxAnswerSize bounds the bytes of an answer that are kept until its
	// signatures are checked. What a control plane publishes by default is
	// at most this before compression. With a higher -max-config-bytes it
	// can publish more than an edge with trusted keys takes, because a
	// config full of certificates keeps up to 70 % of its size. A higher
	// limit would let every hostile answer take twice the memory.
	maxAnswerSize = edgeconfig.MaxEncodedSize / 2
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
	// its own deadline of Wait plus a grace period) and a private
	// Transport (a clone of http.DefaultTransport's settings), whose idle
	// connections Close closes. A custom Client's Timeout, if set, must
	// exceed Wait; its Transport is the caller's to close. Redirects are
	// never followed.
	Client *http.Client
	// Wait is the long-poll wait requested from the server. Default 30s.
	Wait time.Duration
	// AllowInsecure permits http:// to non-loopback hosts.
	AllowInsecure bool
	// Now is the edge's clock (edge.Options.Now): the send time stamped
	// on every poll and report-only request (pollRequest.Sent), from
	// which the control plane measures the edge's clock offset and files
	// its telemetry summaries on its own clock; LastContact, which the
	// edge compares with that clock (the stale alarm); and the pause of
	// report-only requests after a 404 (noReportRetry). Pass the clock the
	// edge's summaries are written on, so that a skewed edge's send
	// times show its skew. nil means time.Now. Long-poll spacing uses
	// elapsed (monotonic) time and is unaffected.
	Now func() time.Time
}

// HTTPSource is a Source (and FeedSource, Flusher, ContactReporter and
// FeedContactReporter) that long-polls a Hub's Handler over HTTP.
//
// Every poll carries the latest reported status. A status that carries a
// telemetry summary not sent yet is also sent at once in a report-only
// request (ReportPath), so that no interval's summary is overwritten before
// a poll carries it and the control plane hears of it without waiting for
// the long poll in flight. At most one report-only request is in flight;
// see Report and Flush. Against a server that answers a report-only request
// 404 (no report endpoint) the source relies on polls alone for
// noReportRetry (5 minutes), then tries again. Every poll and report-only
// request carries the edge's clock (HTTPSourceOptions.Now) as it is sent
// (pollRequest.Sent).
type HTTPSource struct {
	pollURL   string
	reportURL string
	feedURL   string
	edgeID    string
	client    *http.Client
	own       *http.Transport // the default client's private transport; nil with a custom Client
	wait      time.Duration
	minGap    time.Duration // minimum interval between empty polls

	contact atomic.Int64 // unix nanos of the last successful poll (200 or 204)
	// feedContact is the unix nanos of the last successful feed poll (a
	// new feed, or 204): the feed endpoint fails on its own.
	feedContact atomic.Int64
	// noReportUntil is when report-only requests resume (unix nanos; 0 =
	// not suspended) after the server answered one 404: until then polls
	// carry every status.
	noReportUntil atomic.Int64
	now           func() time.Time // HTTPSourceOptions.Now: clock of noReportUntil, contact and sendTime (tests replace it)

	maxAnswer int // maxAnswerSize (tests lower it)

	mu     sync.Mutex
	token  string                 // bearer token; replaced by SetToken after a rotation
	trust  edgeconfig.TrustPolicy // checked before a config is decoded; see SetTrust
	status *Status                // latest reported status, sent with every poll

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
	if err := CheckEdgeID(o.EdgeID); err != nil {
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
	var own *http.Transport
	if o.Client != nil {
		client = *o.Client
	} else {
		own = newTransport()
		client.Transport = own
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &HTTPSource{
		pollURL:   base.JoinPath(PollPath).String(),
		reportURL: base.JoinPath(ReportPath).String(),
		feedURL:   base.JoinPath(FeedPath).String(),
		edgeID:    o.EdgeID,
		token:     o.Token,
		client:    &client,
		own:       own,
		wait:      o.Wait,
		minGap:    min(o.Wait, time.Second),
		now:       now,
		maxAnswer: maxAnswerSize,
	}, nil
}

var _ TrustSetter = (*HTTPSource)(nil)

// SetTrust sets the policy that every following answer is checked against
// before it is decoded. Without keys (the default) configs are decoded
// unchecked. Implements TrustSetter.
func (s *HTTPSource) SetTrust(p edgeconfig.TrustPolicy) {
	s.mu.Lock()
	s.trust = p
	s.mu.Unlock()
}

// newTransport returns the private transport of a default client: the
// settings of http.DefaultTransport (proxy from the environment, dial and
// TLS handshake timeouts, HTTP/2) in a transport of its own, so that
// closing its idle connections (Close) touches no one else's and other
// users of http.DefaultTransport do not share the source's connections.
// An edge holds at most a poll, a feed poll and a report-only request to
// its control plane at once. LimitTransport limits what it accepts.
func newTransport() *http.Transport {
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		t := dt.Clone()
		t.MaxIdleConnsPerHost = 4
		LimitTransport(t)
		return t
	}
	t := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	LimitTransport(t)
	return t
}

// Close closes the idle connections of the source's own transport (that of
// the default client; a Client passed in HTTPSourceOptions is the
// caller's), so that the control plane is not left holding keep-alive
// connections of an edge that stopped polling: a control plane that shuts
// down gracefully waits for connections that never carried a request. Call
// it once the edge stopped using the source (after edge.Edge.Run
// returned). The source stays usable: a later request opens a new
// connection. It always returns nil.
func (s *HTTPSource) Close() error {
	if s.own != nil {
		s.own.CloseIdleConnections()
	}
	return nil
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
// flight is waited for first. Edges call it at shutdown, so that their final
// report, which no poll follows, reaches the control plane, and after they
// refused a config, because they wait before the next poll. It tries even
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
	body, err := json.Marshal(reportRequest{EdgeID: s.edgeID, Status: st, Sent: s.sendTime()})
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
		return fmt.Errorf("configsync: report: %w", clipError(err))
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
		return fmt.Errorf("configsync: report: unexpected status %s: %s", clipText(resp.Status, maxErrorBody), strings.TrimSpace(string(msg)))
	}
}

// LastContact returns when a poll last succeeded (a config that decodes
// and is trusted, or an empty 204), on the source's clock
// (HTTPSourceOptions.Now), or the zero time if none has. Implements
// ContactReporter.
func (s *HTTPSource) LastContact() time.Time {
	n := s.contact.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// LastFeedContact returns when a feed poll last succeeded (a new feed or
// an empty 204), or the zero time if none has. Config polls do not count:
// see FeedContactReporter. Implements FeedContactReporter.
func (s *HTTPSource) LastFeedContact() time.Time {
	n := s.feedContact.Load()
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
		return nil, fmt.Errorf("configsync: poll: %w", clipError(err))
	}
	defer drainClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusNoContent:
		s.contact.Store(s.now().UnixNano())
		return nil, nil
	case http.StatusOK:
		cfg, err := s.decodeResponse(resp, have)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		s.contact.Store(s.now().UnixNano())
		return cfg, nil
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, fmt.Errorf("configsync: poll: unexpected status %s: %s", clipText(resp.Status, maxErrorBody), strings.TrimSpace(string(msg)))
	}
}

// newRequest builds a poll request whose context also bounds the whole
// exchange; the returned cancel func releases it. It is stamped with the
// time it is sent (sendTime).
func (s *HTTPSource) newRequest(ctx context.Context, have Version) (*http.Request, context.CancelFunc, error) {
	s.mu.Lock()
	body, err := json.Marshal(pollRequest{
		EdgeID: s.edgeID,
		Have:   have,
		Status: s.status,
		WaitMS: s.wait.Milliseconds(),
		Sent:   s.sendTime(),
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

// sendTime returns the send time stamped on a poll or report-only request
// (pollRequest.Sent): the edge's wall clock as the request is built, just
// before it is sent, without its monotonic reading (it travels) and in
// UTC. The Hub keeps it with the summary the request brings, so that the
// control plane can bound the edge's clock offset by this request's
// transit alone, where Status.Reported is older by however long the
// status waited (a poll after a failed report-only request).
func (s *HTTPSource) sendTime() time.Time { return s.now().UTC().Round(0) }

// decodeResponse returns the config of a 200 poll response. With trusted
// keys (SetTrust) it checks the body while it arrives and decodes it only
// if it is trusted, so an answer of anyone else costs little more memory
// than the bytes it has.
//
// A response that is not a config (another content type) fails with a plain
// error, one whose body could not be received in full (a transport error while
// reading it) or that holds the version the edge has with an *AnswerError:
// both are to be retried. A config received in full that cannot be decoded (an
// unsupported encoding or schema, corrupt or truncated content, a digest
// mismatch) or is not trusted fails with a *RejectError naming it, so the edge
// reports the rejection.
func (s *HTTPSource) decodeResponse(resp *http.Response, have Version) (*edgeconfig.Config, error) {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != edgeconfig.ContentType {
		return nil, fmt.Errorf("configsync: poll: unexpected content type %q", clipText(resp.Header.Get("Content-Type"), maxErrorBody))
	}
	src := &errReader{r: resp.Body}
	fail := func(err error, env Version, ok bool) error {
		if src.err != nil { // cut short: not the config's fault
			return &AnswerError{fmt.Errorf("configsync: poll: %w", clipError(src.err))}
		}
		return rejectError(fmt.Errorf("configsync: poll: %w", err), env, ok, resp.Header)
	}
	enc := strings.ToLower(resp.Header.Get("Content-Encoding"))
	var body io.Reader = src

	s.mu.Lock()
	trust := s.trust
	s.mu.Unlock()
	if len(trust.Keys) > 0 {
		got := &blockBuffer{limit: s.maxAnswer}
		head := &prefixWriter{n: envelopePrefix}
		var digest string
		r, err := decompress(enc, io.TeeReader(src, got))
		if err == nil {
			content := &errReader{r: r}
			digest, err = trust.VerifyReceived(io.TeeReader(content, head))
			if content.err != nil {
				err = fmt.Errorf("edgeconfig: decode: %w", content.err) // as Decode reports it
			}
		}
		env, ok := sniffVersion(head.buf)
		switch {
		case digest == "":
			return nil, fail(err, env, ok)
		case env == have:
			return nil, errAlreadyHas(have)
		case err != nil:
			return nil, &RejectError{Version: env, Digest: digest, Err: err}
		}
		body = &got.Buffers
	}

	r, err := decompress(enc, body)
	if err != nil {
		return nil, fail(err, Version{}, false)
	}
	cfg, env, ok, err := decodeEnvelope(r)
	if err != nil {
		return nil, fail(err, env, ok)
	}
	if Of(cfg) == have {
		return nil, errAlreadyHas(have)
	}
	return cfg, nil
}

func errAlreadyHas(v Version) error {
	return &AnswerError{fmt.Errorf("configsync: poll: server returned config %s/%d, the version the edge already has", v.Epoch, v.Rev)}
}

// decompress returns a reader of what r holds in the content encoding enc.
func decompress(enc string, r io.Reader) (io.Reader, error) {
	switch enc {
	case "gzip":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("gunzip: %w", err)
		}
		return zr, nil
	case "", "identity":
		return r, nil
	default:
		return nil, fmt.Errorf("unsupported content encoding %q", clipText(enc, maxErrorBody))
	}
}

// blockBuffer keeps what is written to it, at most limit bytes, in blocks of
// a fixed size: however small the writes are, it takes no more memory than
// one block over what it holds. Reading its Buffers releases what was read.
type blockBuffer struct {
	net.Buffers
	n, limit int
}

func (b *blockBuffer) Write(p []byte) (int, error) {
	if b.n += len(p); b.n > b.limit {
		return 0, fmt.Errorf("the answer is larger than the limit of %d bytes", b.limit)
	}
	for rest := p; len(rest) > 0; {
		i := len(b.Buffers) - 1
		if i < 0 || len(b.Buffers[i]) == cap(b.Buffers[i]) {
			b.Buffers = append(b.Buffers, make([]byte, 0, 64<<10))
			i++
		}
		last := b.Buffers[i]
		n := copy(last[len(last):cap(last)], rest)
		b.Buffers[i], rest = last[:len(last)+n], rest[n:]
	}
	return len(p), nil
}

// errReader records the first error other than io.EOF its reader returns:
// a body that could not be received in full (connection reset, a body
// shorter than its Content-Length, a deadline) as opposed to one that was
// received and does not decode.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF && e.err == nil {
		e.err = err
	}
	return n, err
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
