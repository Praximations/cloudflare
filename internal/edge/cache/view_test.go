package cache

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestBuildErrorsAndWarnings(t *testing.T) {
	rt := NewRuntime(Options{Logger: quietLogger()})
	if _, err := rt.Build(nil); err == nil {
		t.Error("nil config accepted")
	}
	dup := &edgeconfig.Config{Zones: []edgeconfig.Zone{
		{ID: "a", Name: "a.test", Cache: &edgeconfig.Cache{}},
		{ID: "a", Name: "b.test", Cache: &edgeconfig.Cache{}},
	}}
	if _, err := rt.Build(dup); err == nil {
		t.Error("duplicate zone ID accepted")
	}
	cfg := &edgeconfig.Config{Zones: []edgeconfig.Zone{
		{ID: "", Name: "empty.test", Cache: &edgeconfig.Cache{}},
		{ID: "x|y", Name: "pipe.test", Cache: &edgeconfig.Cache{}},
		{ID: "off", Name: "off.test"},
		{ID: "neg", Name: "neg.test", Cache: &edgeconfig.Cache{MaxObjectSize: -1, QueryString: "bogus"}},
		{ID: "huge", Name: "huge.test", Cache: &edgeconfig.Cache{MaxObjectSize: MaxObjectSizeLimit + 1}},
		{ID: "dflt", Name: "dflt.test", Cache: &edgeconfig.Cache{StaleWhileRevalidate: dur(-time.Second)}},
		{ID: "ok", Name: "ok.test", Cache: &edgeconfig.Cache{MaxObjectSize: 123, QueryString: "sort", StaleIfError: dur(time.Minute)}},
	}}
	v, err := rt.Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.zones) != 4 {
		t.Errorf("zones = %d, want 4", len(v.zones))
	}
	if v.zones["off"] != nil || v.zones[""] != nil {
		t.Error("zone without cache or ID indexed")
	}
	if z := v.zones["neg"]; z.maxObject != DefaultMaxObjectSize || z.query != queryInclude {
		t.Errorf("neg zone: %+v", z)
	}
	if z := v.zones["huge"]; z.maxObject != MaxObjectSizeLimit {
		t.Errorf("huge zone max = %d", z.maxObject)
	}
	if z := v.zones["dflt"]; z.maxObject != DefaultMaxObjectSize || z.swr != 0 {
		t.Errorf("default zone: %+v", z)
	}
	if z := v.zones["ok"]; z.maxObject != 123 || z.query != querySort || z.sie != time.Minute {
		t.Errorf("ok zone: %+v", z)
	}
	if w := v.Warnings(); len(w) != 5 {
		t.Errorf("warnings = %d: %q", len(w), w)
	}
}

func TestPurgeIndex(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := t0.Add(time.Hour)
	c := &edgeconfig.Cache{
		QueryString: "sort",
		Purges: []edgeconfig.Purge{
			{Kind: "url", Values: []string{"Example.com/page?b=2&a=1", "example.com/plain"}, At: at},
			{Kind: "prefix", Values: []string{"example.com/static/", "img.example.com"}, At: at},
			{Kind: "tag", Values: []string{"Product-1"}, At: at},
			{Kind: "host", Values: []string{"API.example.com."}, At: at},
			{Kind: "url", Values: []string{"", "/nohost"}, At: at}, // invalid values
			{Kind: "tag", Values: []string{"late"}},                // no time: ignored
		},
	}
	rt := NewRuntime(Options{Logger: quietLogger()})
	v, err := rt.Build(&edgeconfig.Config{Zones: []edgeconfig.Zone{{ID: "z", Name: "example.com", Cache: c}}})
	if err != nil {
		t.Fatal(err)
	}
	z := v.zones["z"]
	if len(v.Warnings()) != 3 {
		t.Errorf("warnings: %q", v.Warnings())
	}
	before, after := at.Add(-time.Minute), at.Add(time.Minute)
	tests := []struct {
		name   string
		e      Entry
		purged bool
	}{
		{"url exact (sorted query)", Entry{URL: "example.com/page?a=1&b=2", Stored: before}, true},
		{"url stored after purge", Entry{URL: "example.com/page?a=1&b=2", Stored: after}, false},
		{"url other query", Entry{URL: "example.com/page?a=1", Stored: before}, false},
		{"url without query", Entry{URL: "example.com/plain", Stored: before}, true},
		{"url is not a prefix", Entry{URL: "example.com/plain/x", Stored: before}, false},
		{"prefix", Entry{URL: "example.com/static/app.js", Stored: before}, true},
		{"prefix stored after", Entry{URL: "example.com/static/app.js", Stored: after}, false},
		{"prefix other path", Entry{URL: "example.com/dynamic", Stored: before}, false},
		{"host-only prefix", Entry{URL: "img.example.com/a.png", Stored: before}, true},
		{"host-only prefix is segment-aware", Entry{URL: "img.example.com.evil/a.png", Stored: before}, false},
		{"tag", Entry{URL: "example.com/p", Tags: []string{"x", "product-1"}, Stored: before}, true},
		{"tag stored after", Entry{URL: "example.com/p", Tags: []string{"product-1"}, Stored: after}, false},
		{"untimed tag purge ignored", Entry{URL: "example.com/p", Tags: []string{"late"}, Stored: before}, false},
		{"host", Entry{URL: "api.example.com/v1/x", Stored: before}, true},
		{"other host", Entry{URL: "www.example.com/v1/x", Stored: before}, false},
	}
	for _, tt := range tests {
		e := tt.e
		e.Status = 200
		if got := z.invalid(&e); got != tt.purged {
			t.Errorf("%s: invalid = %v, want %v", tt.name, got, tt.purged)
		}
	}
	if !z.invalid(&Entry{Status: 0, Stored: after}) || !z.invalid(&Entry{Status: 1000, Stored: after}) {
		t.Error("malformed status accepted")
	}
}

func TestPurgedBeforeAndFailSafe(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	build := func(c *edgeconfig.Cache) (*zoneCache, *View) {
		rt := NewRuntime(Options{Logger: quietLogger()})
		v, err := rt.Build(&edgeconfig.Config{Zones: []edgeconfig.Zone{{ID: "z", Name: "example.com", Cache: c}}})
		if err != nil {
			t.Fatal(err)
		}
		return v.zones["z"], v
	}

	z, _ := build(&edgeconfig.Cache{PurgedBefore: t0})
	if !z.invalid(&Entry{Status: 200, Stored: t0.Add(-time.Nanosecond)}) || z.invalid(&Entry{Status: 200, Stored: t0}) {
		t.Error("PurgedBefore boundary wrong")
	}

	// Unknown purge kinds are treated as purge everything at their time.
	z, v := build(&edgeconfig.Cache{Purges: []edgeconfig.Purge{{Kind: "regex", Values: []string{".*"}, At: t0}}})
	if z.purgedBefore != t0 || len(v.Warnings()) != 1 {
		t.Errorf("unknown kind: purgedBefore %v warnings %q", z.purgedBefore, v.Warnings())
	}

	// Values beyond the limit escalate to purge everything (at the latest such time).
	values := make([]string, maxPurgeValues+5)
	for i := range values {
		values[i] = fmt.Sprintf("example.com/p%d", i)
	}
	z, v = build(&edgeconfig.Cache{Purges: []edgeconfig.Purge{
		{Kind: "url", Values: values, At: t0},
		{Kind: "tag", Values: []string{"x"}, At: t0.Add(time.Hour)},
	}})
	if z.purgedBefore != t0.Add(time.Hour) || len(z.urls) != maxPurgeValues {
		t.Errorf("overflow: purgedBefore %v urls %d", z.purgedBefore, len(z.urls))
	}
	if w := v.Warnings(); len(w) != 1 || !strings.Contains(w[0], "purge everything") {
		t.Errorf("overflow warnings %q", w)
	}

	// Prefixes are scanned newest first and the scan stops at older ones.
	z, _ = build(&edgeconfig.Cache{Purges: []edgeconfig.Purge{
		{Kind: "prefix", Values: []string{"example.com/old"}, At: t0},
		{Kind: "prefix", Values: []string{"example.com/new"}, At: t0.Add(2 * time.Hour)},
	}})
	if list := z.prefixes["example.com"]; len(list) != 2 || list[0].value != "example.com/new" {
		t.Errorf("prefix order: %+v", list)
	}
	if z.invalid(&Entry{Status: 200, URL: "example.com/old/x", Stored: t0.Add(time.Hour)}) {
		t.Error("old prefix purge applied to a newer entry")
	}
	if !z.invalid(&Entry{Status: 200, URL: "example.com/new/x", Stored: t0.Add(time.Hour)}) {
		t.Error("new prefix purge not applied")
	}

	// Later purges of the same value keep the latest time.
	z, _ = build(&edgeconfig.Cache{Purges: []edgeconfig.Purge{
		{Kind: "tag", Values: []string{"t"}, At: t0.Add(time.Hour)},
		{Kind: "tag", Values: []string{"T"}, At: t0},
	}})
	if z.tags["t"] != t0.Add(time.Hour) {
		t.Errorf("tag time = %v", z.tags["t"])
	}
}
