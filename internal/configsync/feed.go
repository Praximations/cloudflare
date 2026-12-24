package configsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// FeedPath is the URL path of the observed-state feed long-poll endpoint.
const FeedPath = "/edge/v1/feed"

// MaxFeedResponse bounds the encoded size of a feed on the wire.
const MaxFeedResponse = 1 << 20

// FeedContentType is the media type of a feed response.
const FeedContentType = "application/json"

// feedRequest is the JSON body of a feed poll.
type feedRequest struct {
	EdgeID string      `json:"edge_id"`
	Have   FeedVersion `json:"have"`
	WaitMS int64       `json:"wait_ms"`
}

// publishedFeed is a feed together with its wire encoding, computed once.
type publishedFeed struct {
	feed *Feed
	json []byte
}

// FeedOf returns the FeedVersion of f.
func FeedOf(f *Feed) FeedVersion { return FeedVersion{Epoch: f.Epoch, Seq: f.Seq} }

// cloneFeed returns a deep copy of f.
func cloneFeed(f *Feed) *Feed {
	cp := *f
	cp.Down = slices.Clone(f.Down)
	return &cp
}

// checkFeed validates a feed received from or handed to the network.
func checkFeed(f *Feed) error {
	if err := edgeconfig.CheckEpoch(f.Epoch); err != nil {
		return fmt.Errorf("configsync: feed: %w", err)
	}
	if len(f.Down) > MaxEdges {
		return fmt.Errorf("configsync: feed lists %d down edges (limit %d)", len(f.Down), MaxEdges)
	}
	for _, id := range f.Down {
		if err := CheckEdgeID(id); err != nil {
			return fmt.Errorf("configsync: feed: %w", err)
		}
	}
	return nil
}

// PublishFeed makes f the current observed-state feed and wakes every feed
// waiter. f is copied; Down is sorted and de-duplicated. A feed of the same
// epoch whose Seq is not higher than the current one is ignored, as is one
// that breaks the feed limits; in both cases the current feed stays.
func (h *Hub) PublishFeed(f *Feed) {
	if f == nil {
		h.log.Error("publish feed: nil feed ignored")
		return
	}
	f = cloneFeed(f)
	slices.Sort(f.Down)
	f.Down = slices.Compact(f.Down)
	if err := checkFeed(f); err != nil {
		h.log.Error("publish feed: invalid feed ignored", "epoch", f.Epoch, "seq", f.Seq, "err", err)
		return
	}
	b, err := json.Marshal(f)
	if err != nil || len(b) > MaxFeedResponse {
		h.log.Error("publish feed: feed cannot be encoded within limits; ignored", "epoch", f.Epoch, "seq", f.Seq, "bytes", len(b), "err", err)
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if cur := h.feed; cur != nil && cur.feed.Epoch == f.Epoch && f.Seq <= cur.feed.Seq {
		h.log.Warn("publish feed: seq not newer than current; ignored", "epoch", f.Epoch, "seq", f.Seq, "current_seq", cur.feed.Seq)
		return
	}
	h.feed = &publishedFeed{feed: f, json: b}
	h.log.Debug("feed published", "epoch", f.Epoch, "seq", f.Seq, "down", len(f.Down))
	close(h.feedWake)
	h.feedWake = make(chan struct{})
}

// CurrentFeed returns a copy of the current feed, or nil before the first
// PublishFeed.
func (h *Hub) CurrentFeed() *Feed {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.feed == nil {
		return nil
	}
	return cloneFeed(h.feed.feed)
}

// NextFeed implements FeedSource: it returns (a copy of) the current feed
// as soon as its version differs from have, or ctx's error once ctx ends.
func (h *Hub) NextFeed(ctx context.Context, have FeedVersion) (*Feed, error) {
	p, err := h.nextFeed(ctx, have)
	if err != nil {
		return nil, err
	}
	return cloneFeed(p.feed), nil
}

func (h *Hub) nextFeed(ctx context.Context, have FeedVersion) (*publishedFeed, error) {
	for {
		h.mu.Lock()
		cur, wake := h.feed, h.feedWake
		h.mu.Unlock()
		if cur != nil && FeedOf(cur.feed) != have {
			return cur, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wake:
		}
	}
}

// serveFeed answers POST FeedPath: it holds the request for up to
// min(wait_ms, MaxWait) until a feed other than the edge's exists, then
// answers 200 with the JSON feed, or 204 if none arrives in time. Like a
// config poll, the edge is authorized again before a feed is written. Feed
// polls do not count as liveness; only config polls and reports do.
func (h *Hub) serveFeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := h.preAuth(w, r)
	if !ok {
		return
	}
	var req feedRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxRequestBody)).Decode(&req); err != nil {
		if tooBig := (*http.MaxBytesError)(nil); errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "malformed feed request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := CheckEdgeID(req.EdgeID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := edgeconfig.CheckEpoch(req.Have.Epoch); err != nil {
		http.Error(w, "have: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !h.edgeAuth(w, token, req.EdgeID) {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.pollWait(req.WaitMS))
	defer cancel()
	p, err := h.nextFeed(ctx, req.Have)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !h.edgeAuth(w, token, req.EdgeID) { // again: revoked during the wait?
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", FeedContentType)
	hdr.Set("Content-Length", strconv.Itoa(len(p.json)))
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(p.json)
}

// NextFeed long-polls the feed endpoint until the server returns a feed
// whose version differs from have, or ctx ends. Like Next, transport and
// HTTP errors are returned at once so the caller can back off, and empty
// polls are spaced at least min(Wait, 1s) apart. Responses larger than
// MaxFeedResponse are rejected. Implements FeedSource.
func (s *HTTPSource) NextFeed(ctx context.Context, have FeedVersion) (*Feed, error) {
	for {
		start := time.Now()
		f, err := s.pollFeed(ctx, have)
		if err != nil || f != nil {
			return f, err
		}
		if err := sleep(ctx, s.minGap-time.Since(start)); err != nil {
			return nil, err
		}
	}
}

// pollFeed performs one feed long-poll. It returns (nil, nil) when nothing
// new arrived in time.
func (s *HTTPSource) pollFeed(ctx context.Context, have FeedVersion) (*Feed, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(feedRequest{EdgeID: s.edgeID, Have: have, WaitMS: s.wait.Milliseconds()})
	if err != nil {
		return nil, fmt.Errorf("configsync: encode feed poll: %w", err)
	}
	rctx, cancel := context.WithTimeout(ctx, s.wait+pollGrace)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, s.feedURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("configsync: build feed poll: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", FeedContentType)
	if token := s.currentToken(); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("configsync: feed poll: %w", clipError(err))
	}
	defer drainClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusNoContent:
		s.feedContact.Store(time.Now().UnixNano())
		return nil, nil
	case http.StatusOK:
		f, err := decodeFeed(resp)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		if FeedOf(f) == have {
			return nil, fmt.Errorf("configsync: feed poll: server returned feed %s/%d, the version the edge already has", f.Epoch, f.Seq)
		}
		s.feedContact.Store(time.Now().UnixNano())
		return f, nil
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, fmt.Errorf("configsync: feed poll: unexpected status %s: %s", clipText(resp.Status, maxErrorBody), strings.TrimSpace(string(msg)))
	}
}

// decodeFeed decodes and checks a 200 feed response, reading at most
// MaxFeedResponse bytes.
func decodeFeed(resp *http.Response) (*Feed, error) {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != FeedContentType {
		return nil, fmt.Errorf("configsync: feed poll: unexpected content type %q", clipText(resp.Header.Get("Content-Type"), maxErrorBody))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxFeedResponse+1))
	if err != nil {
		return nil, fmt.Errorf("configsync: feed poll: read: %w", clipError(err))
	}
	if len(b) > MaxFeedResponse {
		return nil, fmt.Errorf("configsync: feed poll: response exceeds %d bytes", MaxFeedResponse)
	}
	var f Feed
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("configsync: feed poll: decode: %w", clipError(err))
	}
	if err := checkFeed(&f); err != nil {
		return nil, err
	}
	return &f, nil
}
