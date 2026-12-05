package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
)

func TestPurgeAPI(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	pp := "/api/v1/zones/" + z.ID + "/purge_cache"
	many := make([]string, 101)
	for i := range many {
		many[i] = fmt.Sprintf("https://www.example.com/%d", i)
	}
	tests := []struct {
		name  string
		body  any
		field string // detail field; "" = whole request
		text  string
	}{
		{"none", `{}`, "", "exactly one of"},
		{"everything false", `{"purge_everything":false}`, "", "exactly one of"},
		{"more than one", map[string]any{"purge_everything": true, "urls": []string{"https://www.example.com/"}}, "", "not purge_everything and urls"},
		{"empty list", map[string]any{"tags": []string{}}, "tags", "between 1 and 100"},
		{"too many values", map[string]any{"urls": many}, "urls", "between 1 and 100"},
		{"out-of-zone host", map[string]any{"urls": []string{"https://www.example.com/a", "https://evil.example.net/a"}}, "urls[1]", "not in zone example.com"},
		{"out-of-zone purge host", map[string]any{"hosts": []string{"example.org"}}, "hosts[0]", "not in zone"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			eb := errorBodyOf(t, e.do(t, "POST", pp, tc.body).want(t, 422))
			if len(eb.Details) != 1 || eb.Details[0].Field != tc.field || !strings.Contains(eb.Details[0].Message, tc.text) {
				t.Errorf("details = %+v", eb.Details)
			}
		})
	}
	e.do(t, "POST", pp, `{"urls":["https://www.example.com/"],"bogus":1}`).want(t, 400)
	e.do(t, "POST", "/api/v1/zones/zn_missing/purge_cache", map[string]any{"purge_everything": true}).want(t, 404)
	e.do(t, "GET", pp, nil).want(t, 405)

	var res control.PurgeResult
	e.do(t, "POST", pp, map[string]any{"urls": []string{"https://WWW.example.com/a?x=1#frag", "www.example.com/a?x=1"}}).write(t, 200).decode(t, &res)
	if res.Kind != "url" || len(res.Values) != 1 || res.Values[0] != "www.example.com/a?x=1" || res.Retained != 1 || res.ZoneID != z.ID {
		t.Errorf("url purge = %+v", res)
	}
	e.do(t, "POST", pp, map[string]any{"tags": []string{"Product-1"}}).write(t, 200).decode(t, &res)
	if res.Values[0] != "product-1" || res.Retained != 2 {
		t.Errorf("tag purge = %+v", res)
	}
	r := e.do(t, "POST", pp, map[string]any{"purge_everything": true}).write(t, 200)
	r.decode(t, &res)
	if res.Kind != "everything" || res.Retained != 0 || time.Since(res.PurgedBefore) > time.Minute {
		t.Errorf("purge everything = %s", r.body)
	}
	// The purge reaches the compiled zone with the next snapshot.
	rev := r.rev(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		cfg := e.hub.Current()
		if cfg != nil && cfg.Rev >= rev {
			for _, zc := range cfg.Zones {
				if zc.Name == "example.com" && (zc.Cache == nil || !zc.Cache.PurgedBefore.Equal(res.PurgedBefore)) {
					t.Errorf("published cache = %+v", zc.Cache)
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not published")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
