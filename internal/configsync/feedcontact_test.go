package configsync

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// Review sync-1: the feed endpoint's contact (FeedContactReporter) moves
// only when a feed poll succeeds (a new feed or 204), never on a feed
// failure and never on a config poll; config polls alone move LastContact.
// An edge restarts its feed loop's backoff on the former, so a feed
// endpoint that keeps failing while config polls succeed is still backed
// off to the cap.
func TestHTTPSourceFeedContactIsTheFeedEndpoints(t *testing.T) {
	var _ FeedContactReporter = (*HTTPSource)(nil)
	good, _ := json.Marshal(testFeed("e1", 2))
	same, _ := json.Marshal(testFeed("e1", 1))
	var feedCode atomic.Int32 // the feed endpoint's answer: 200 (good), 409 (same version as 200), 204, or an error status
	srv := fakeCP(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PollPath:
			w.WriteHeader(http.StatusNoContent)
		case FeedPath:
			switch code := int(feedCode.Load()); code {
			case http.StatusOK, http.StatusConflict:
				body := good
				if code == http.StatusConflict {
					body = same
				}
				w.Header().Set("Content-Type", FeedContentType)
				_, _ = w.Write(body)
			case http.StatusNoContent:
				w.WriteHeader(code)
			default:
				http.Error(w, "no feed here", code)
			}
		default:
			http.NotFound(w, r)
		}
	})
	src := newTestSource(t, srv, "", time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	have := FeedVersion{Epoch: "e1", Seq: 1}

	for _, code := range []int{http.StatusNotFound, http.StatusInternalServerError, http.StatusConflict} {
		feedCode.Store(int32(code))
		if _, err := src.pollFeed(ctx, have); err == nil {
			t.Fatalf("feed answer %d: no error", code)
		}
	}
	if c := src.LastFeedContact(); !c.IsZero() {
		t.Fatalf("feed failures moved the feed contact to %v", c)
	}
	if cfg, err := src.poll(ctx, Version{}); cfg != nil || err != nil {
		t.Fatalf("config poll = %v, %v; want an empty 204", cfg, err)
	}
	configContact := src.LastContact()
	if configContact.IsZero() {
		t.Fatal("a 204 config poll did not move LastContact")
	}
	if c := src.LastFeedContact(); !c.IsZero() {
		t.Fatalf("a config poll moved the feed contact to %v", c)
	}

	feedCode.Store(http.StatusNoContent)
	if f, err := src.pollFeed(ctx, have); f != nil || err != nil {
		t.Fatalf("feed poll = %v, %v; want an empty 204", f, err)
	}
	after204 := src.LastFeedContact()
	if after204.IsZero() {
		t.Fatal("a 204 feed poll did not move the feed contact")
	}
	time.Sleep(time.Millisecond) // a later contact differs on any clock
	feedCode.Store(http.StatusOK)
	if f, err := src.pollFeed(ctx, have); err != nil || f == nil || f.Seq != 2 {
		t.Fatalf("feed poll = %+v, %v; want feed 2", f, err)
	}
	if c := src.LastFeedContact(); !c.After(after204) {
		t.Fatalf("a delivered feed did not move the feed contact (%v, then %v)", after204, c)
	}
	if c := src.LastContact(); !c.Equal(configContact) {
		t.Fatalf("feed polls moved the config contact from %v to %v", configContact, c)
	}
}
