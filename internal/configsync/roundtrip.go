package configsync

import (
	"bytes"
	"context"
	"fmt"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// RoundTrip wraps s so that every config Next returns has been through
// edgeconfig.Encode and edgeconfig.Decode. The in-process path then exercises
// the wire format exactly like a remote edge, and the edge never shares
// memory with the control plane. Report passes through unchanged.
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
