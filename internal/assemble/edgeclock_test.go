package assemble

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
)

// An edge's HTTP source stamps its requests with the edge's clock
// (edge.Options.Now, which Tune sets after the source is built), so that
// the control plane sees a skewed edge's clock offset in its send times;
// without Options.Now it stamps time.Now.
func TestEdgeHTTPSourceUsesTheEdgesClock(t *testing.T) {
	var (
		mu   sync.Mutex
		sent []time.Time
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Sent time.Time `json:"sent"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		sent = append(sent, body.Sent)
		mu.Unlock()
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	const lag = 2 * time.Minute
	for _, c := range []struct {
		name string
		lag  time.Duration
		tune func(*edge.Options)
	}{
		{"clock two minutes behind", lag, func(o *edge.Options) { o.Now = func() time.Time { return time.Now().Add(-lag) } }},
		{"no clock set", 0, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			e, err := NewEdge(ctx, EdgeConfig{
				EdgeID: "e", ControlURL: srv.URL, Token: "t", PollWait: time.Second, Logger: quiet(), Tune: c.tune,
				KexSelfTest: func(context.Context) error { return nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			if e.HTTPSource == nil {
				t.Fatal("no HTTP source")
			}
			mu.Lock()
			sent = nil
			mu.Unlock()
			before := time.Now().Round(0)
			if _, err := e.HTTPSource.Next(ctx, configsync.Version{}); err == nil {
				t.Fatal("a poll answered 503 succeeded")
			}
			after := time.Now().Round(0)
			mu.Lock()
			defer mu.Unlock()
			if len(sent) != 1 {
				t.Fatalf("%d polls, want 1", len(sent))
			}
			if s := sent[0]; s.Before(before.Add(-c.lag)) || s.After(after.Add(-c.lag)) {
				t.Errorf("poll stamped %s; want the edge's clock, %s behind: between %s and %s", s, c.lag, before.Add(-c.lag).UTC(), after.Add(-c.lag).UTC())
			}
		})
	}
}
