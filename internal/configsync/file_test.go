package configsync

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestWriteReadFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lkg.json")
	for _, c := range []*edgeconfig.Config{testConfig("e1", 1, "a"), testConfig("e1", 2, "b")} {
		if err := WriteFile(path, c); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		got, err := ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if !reflect.DeepEqual(got, c) {
			t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, c)
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode = %v, want 0600", perm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("directory holds %d entries, want only the config (temp files left behind?)", len(entries))
	}
}

func TestReadFileGzip(t *testing.T) {
	c := testConfig("e1", 1, "a")
	gz, err := edgeconfig.EncodeGzip(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cfg.json.gz")
	if err := os.WriteFile(path, gz, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Fatal("gzip file decoded to a different config")
	}
}

func TestReadFileErrors(t *testing.T) {
	var good bytes.Buffer
	if err := edgeconfig.Encode(&good, testConfig("e1", 1, "a")); err != nil {
		t.Fatal(err)
	}
	future := testConfig("e1", 1, "a")
	future.Schema = edgeconfig.SchemaVersion + 1
	var futureJSON bytes.Buffer
	if err := edgeconfig.Encode(&futureJSON, future); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		content []byte // nil means the file does not exist
		check   func(error) bool
	}{
		{"missing", nil, func(err error) bool { return errors.Is(err, fs.ErrNotExist) }},
		{"empty", []byte{}, func(err error) bool { return strings.Contains(err.Error(), "decode") }},
		{"one byte", []byte{0x1f}, func(err error) bool { return strings.Contains(err.Error(), "decode") }},
		{"garbage", []byte("not json"), func(err error) bool { return strings.Contains(err.Error(), "decode") }},
		{"bad gzip", []byte{0x1f, 0x8b, 0, 0}, func(err error) bool { return err != nil }},
		{"tampered", bytes.Replace(good.Bytes(), []byte("secret-key"), []byte("stolen-key"), 1),
			func(err error) bool { return strings.Contains(err.Error(), "digest mismatch") }},
		{"future schema", futureJSON.Bytes(), func(err error) bool {
			var se *edgeconfig.SchemaError
			return errors.As(err, &se)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cfg.json")
			if tt.content != nil {
				if err := os.WriteFile(path, tt.content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			c, err := ReadFile(path)
			if err == nil || c != nil {
				t.Fatalf("ReadFile = %v, %v; want error", c, err)
			}
			if !tt.check(err) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestWriteFileErrors(t *testing.T) {
	dir := t.TempDir()
	c := testConfig("e1", 1, "a")
	unencodable := testConfig("e1", 1, "a")
	unencodable.Generated = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Mkdir(filepath.Join(dir, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "occupied", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		path string
		cfg  *edgeconfig.Config
	}{
		{"nil config", filepath.Join(dir, "a.json"), nil},
		{"missing directory", filepath.Join(dir, "nope", "a.json"), c},
		{"unencodable", filepath.Join(dir, "b.json"), unencodable},
		{"target is a directory", filepath.Join(dir, "occupied"), c},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := WriteFile(tt.path, tt.cfg); err == nil {
				t.Fatal("WriteFile succeeded")
			}
		})
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("failed writes left %d entries behind", len(entries)-1)
	}
}

func TestFileSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edge.json")
	src := NewFileSource(path, 5*time.Millisecond)
	src.log = quietLogger()
	ctx := context.Background()
	next := func(have Version) <-chan result[*edgeconfig.Config] {
		return async(func() (*edgeconfig.Config, error) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return src.Next(ctx, have)
		})
	}
	expect := func(ch <-chan result[*edgeconfig.Config], want *edgeconfig.Config) {
		t.Helper()
		r := await(t, ch, 5*time.Second)
		if r.err != nil {
			t.Fatalf("Next: %v", r.err)
		}
		if !reflect.DeepEqual(r.v, want) {
			t.Fatalf("Next = rev %d, want rev %d", r.v.Rev, want.Rev)
		}
	}

	// The file does not exist yet.
	ch := next(Version{})
	assertPending(t, ch)
	c1 := testConfig("e1", 1, "a")
	mustWrite(t, path, c1)
	expect(ch, c1)

	// Unchanged, invalid, and older files are not returned; an invalid
	// one is reported once as a *RejectError (finding F6).
	ch = next(Of(c1))
	assertPending(t, ch)
	// Replace the file atomically: os.WriteFile truncates first, and a
	// writer descheduled for two polls between truncate and write shows
	// the source an unchanged empty file, which it rightly reports
	// before reporting the garbage too.
	writeAtomic(t, path, []byte("{garbage"))
	r := await(t, ch, 5*time.Second)
	var rej *RejectError
	if !errors.As(r.err, &rej) || r.v != nil || rej.Version != (Version{}) {
		t.Fatalf("Next = %v, %v; want a *RejectError of an unknown version", r.v, r.err)
	}
	ch = next(Of(c1))
	assertPending(t, ch)
	mustWrite(t, path, testConfig("e1", 0, "old"))
	assertPending(t, ch)
	c2 := testConfig("e1", 2, "b")
	mustWrite(t, path, c2)
	expect(ch, c2)

	// The last good config is served to a caller that is behind, even though
	// the file has not changed since.
	expect(next(Version{Epoch: "e1", Rev: 1}), c2)

	// A new epoch replaces a higher revision.
	ch = next(Of(c2))
	assertPending(t, ch)
	c3 := testConfig("e2", 1, "c")
	mustWrite(t, path, c3)
	expect(ch, c3)

	// The file disappearing keeps the last good config.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	expect(next(Version{}), c3)
}

func TestFileSourceContextCancel(t *testing.T) {
	src := NewFileSource(filepath.Join(t.TempDir(), "none.json"), time.Hour)
	src.log = quietLogger()
	ctx, cancel := context.WithCancel(context.Background())
	ch := async(func() (*edgeconfig.Config, error) { return src.Next(ctx, Version{}) })
	assertPending(t, ch)
	cancel()
	if r := await(t, ch, 5*time.Second); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("Next = %v, want context.Canceled", r.err)
	}
}

func TestFileSourceDefaultsAndReport(t *testing.T) {
	src := NewFileSource("x.json", 0)
	if src.poll != defaultFilePoll {
		t.Fatalf("poll = %v, want %v", src.poll, defaultFilePoll)
	}
	if err := src.Report(context.Background(), Status{EdgeID: "e"}); err != nil {
		t.Fatalf("Report: %v", err)
	}
}

func mustWrite(t *testing.T, path string, c *edgeconfig.Config) {
	t.Helper()
	if err := WriteFile(path, c); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}
