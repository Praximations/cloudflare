package configsync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// RoundTrip wraps s so that every config Next returns has been through
// edgeconfig.Encode and edgeconfig.Decode. The in-process path then exercises
// the wire format exactly like a remote edge, and the edge never shares
// memory with the control plane. Report passes through unchanged. The result
// also implements FeedSource (see roundTrip.NextFeed) and Flusher.
func RoundTrip(s Source) Source { return roundTrip{src: s} }

type roundTrip struct{ src Source }

func (r roundTrip) Next(ctx context.Context, have Version) (*edgeconfig.Config, error) {
	c, err := r.src.Next(ctx, have)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := edgeconfig.Encode(&buf, c); err != nil {
		return nil, fmt.Errorf("configsync: round trip encode: %w", err)
	}
	out, err := edgeconfig.Decode(&buf)
	if err != nil {
		return nil, fmt.Errorf("configsync: round trip decode: %w", err)
	}
	return out, nil
}

func (r roundTrip) Report(ctx context.Context, st Status) error { return r.src.Report(ctx, st) }

// Flush implements Flusher: it flushes the wrapped source if that is a
// Flusher; otherwise Report already delivered everything.
func (r roundTrip) Flush(ctx context.Context) error {
	if f, ok := r.src.(Flusher); ok {
		return f.Flush(ctx)
	}
	return nil
}

// NextFeed implements FeedSource. If the wrapped source is a FeedSource,
// its feeds are passed through a JSON encode and decode like the wire
// format; otherwise there is never a feed, and NextFeed blocks until ctx
// ends (consumers then fail open to the full answer set).
func (r roundTrip) NextFeed(ctx context.Context, have FeedVersion) (*Feed, error) {
	fs, ok := r.src.(FeedSource)
	if !ok {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	f, err := fs.NextFeed(ctx, have)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(f)
	if err != nil {
		return nil, fmt.Errorf("configsync: round trip feed encode: %w", err)
	}
	var out Feed
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("configsync: round trip feed decode: %w", err)
	}
	return &out, nil
}
