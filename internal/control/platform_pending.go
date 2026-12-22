package control

import (
	"context"
	"fmt"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// platformPending is a warning about a published config that this control
// plane would compile differently.
type platformPending struct {
	of      configsync.Version
	digest  string
	warning string
}

// checkPlatformPending runs at start, after the first publish; saved is the
// stable revision the state file held (nil: none). A restart does not
// publish a stable revision again, so when saved is the store's latest, the
// edges keep what was compiled before the restart: a changed platform
// parameter (-edge-addr, -nameserver and so on), or a build that compiles
// the same data differently, waits for the next write. This compiles the
// revision again as of its own time and remembers a warning when the content
// differs.
//
// -zone-hsts has warnings of its own (zone_hsts.go) and does not count here.
func (s *Service) checkPlatformPending(ctx context.Context, saved *edgeconfig.Config) {
	cur := s.hub.Current()
	if cur == nil || cur != saved {
		return // this process compiled it (rollout_renumber.go)
	}
	cfg, ok, err := s.compileAsOf(ctx, cur.Epoch, cur.Rev, cur.Generated, func(in *compile.Input) {
		in.Platform.ZoneHSTS = hstsZones(cur) > 0
	})
	p := platformPending{of: configsync.Of(cur), digest: cur.Digest}
	switch {
	case ok && err != nil:
		p.warning = truncate(fmt.Sprintf("platform parameters: the edges run rev %d as compiled before this control plane started; "+
			"with its flags the next write cannot be published: %v", cur.Rev, err), maxLastErrorLen)
	case ok && cfg.Digest != cur.Digest:
		p.warning = fmt.Sprintf("platform parameters: the edges run rev %d as compiled before this control plane started, and it "+
			"compiles the same data differently: a flag changed (-edge-addr, -nameserver, -platform-zone, -hostmaster, "+
			"-proxied-ttl, -cdn-loop-token) or the build did; the edges get the new values with the next write to the store "+
			"(any change, e.g. PATCH /api/v1/zones/{zone_id}/settings with {})", cur.Rev)
	default:
		return // the same, or a publish reports the error or publishes a later revision
	}
	s.log.Warn(p.warning)
	s.mu.Lock()
	s.platformPending = p
	s.mu.Unlock()
}

// platformPendingWarnings returns the ConfigStatus line of
// checkPlatformPending until another config is published.
func (s *Service) platformPendingWarnings() []string {
	cur := s.hub.Current()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.platformPending
	if p.warning == "" || cur == nil || configsync.Of(cur) != p.of || cur.Digest != p.digest {
		return nil
	}
	return []string{p.warning}
}
