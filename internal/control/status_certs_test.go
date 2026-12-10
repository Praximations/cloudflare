package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
)

// TestConfigStatusCertWarnings: GET /config/status shows a managed
// certificate whose issuance keeps failing (from the warnAttempts-th failure
// in a row, as CertWarnings lists it, with its last error), and stops
// showing it once issuance succeeds.
func TestConfigStatusCertWarnings(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) {
		o.Now = clock.Now
		o.CertLoopInterval = time.Hour // only nudges drive the loop
	})
	fi := &fakeIssuer{name: "devca", err: errors.New("urn:ietf:params:acme:error:dns: no TXT record at _acme-challenge.www.example.com")}
	e.svc.RegisterIssuer(fi)
	e.run(t)
	z := e.zone(t, "example.com")
	c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	certLines := func(ws []string) []string {
		var out []string
		for _, w := range ws {
			if strings.HasPrefix(w, "certificate ") {
				out = append(out, w)
			}
		}
		return out
	}
	for n := 1; n <= warnAttempts; n++ {
		if n > 1 {
			clock.Advance(retryMax + time.Hour)
			e.svc.nudgeCerts()
		}
		waitFor(t, 5*time.Second, fmt.Sprintf("failed attempt %d", n), func() bool {
			got, err := e.svc.GetCert(ctx, z.ID, c.ID)
			return err == nil && got.Attempts == n
		})
		st, err := e.svc.ConfigStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := certLines(st.Warnings)
		if n < warnAttempts {
			if len(got) != 0 {
				t.Errorf("after %d failures: status warnings %q, want none yet", n, st.Warnings)
			}
			continue
		}
		want, err := e.svc.CertWarnings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(want) != 1 || !slices.Equal(got, want) {
			t.Fatalf("after %d failures: status warnings %q, want CertWarnings %q", n, st.Warnings, want)
		}
		for _, part := range []string{c.ID, "www.example.com", "example.com", "no TXT record", fmt.Sprintf("failed %d times", n)} {
			if !strings.Contains(got[0], part) {
				t.Errorf("status warning %q lacks %q", got[0], part)
			}
		}
	}

	// Issuance succeeds: the warning goes.
	fi.set(nil, testCA(t))
	clock.Advance(retryMax + time.Hour)
	e.svc.nudgeCerts()
	waitFor(t, 5*time.Second, "issued", func() bool {
		got, err := e.svc.GetCert(ctx, z.ID, c.ID)
		return err == nil && got.Attempts == 0 && got.Status == model.CertActive
	})
	if st, err := e.svc.ConfigStatus(ctx); err != nil || len(certLines(st.Warnings)) != 0 {
		t.Errorf("after issuance: status warnings %q (%v), want none", st.Warnings, err)
	}

	// A cancelled request gets its context's error, not a partial status.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.svc.ConfigStatus(cctx); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled status: %v", err)
	}
}
