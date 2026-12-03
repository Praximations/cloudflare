package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
)

func openFile(t *testing.T, path string) *Memory {
	t.Helper()
	m, err := OpenFile(path)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assertMode0600(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v, want 0600", fi.Mode().Perm())
	}
}

// allDocs returns every document of the given kinds, in order.
func allDocs(t *testing.T, s Store, kinds ...string) []Doc {
	t.Helper()
	var out []Doc
	mustView(t, s, func(tx Tx) error {
		for _, k := range kinds {
			docs, err := tx.List(k, "")
			if err != nil {
				return err
			}
			out = append(out, docs...)
		}
		return nil
	})
	return out
}

func TestOpenFileCreatesNewState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m := openFile(t, path)
	if m.Rev() != 0 || len(m.Epoch()) != 32 {
		t.Fatalf("new store: rev=%d epoch=%q", m.Rev(), m.Epoch())
	}
	assertMode0600(t, path)

	var sf stateFile
	if err := json.Unmarshal(readFile(t, path), &sf); err != nil {
		t.Fatal(err)
	}
	if sf.Format != 1 || sf.Epoch != m.Epoch() || sf.Rev != 0 || sf.Docs == nil || len(sf.Docs) != 0 {
		t.Errorf("initial file = %+v", sf)
	}

	// Reopening an untouched store keeps its epoch.
	m.Close()
	if again := openFile(t, path); again.Epoch() != m.Epoch() {
		t.Errorf("epoch changed on reopen: %q -> %q", m.Epoch(), again.Epoch())
	}
}

func TestFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	m := openFile(t, path)

	createZone(t, m, newZone("zn_b", "b.com"))
	createZone(t, m, newZone("zn_a", "a.com"))
	mustUpdate(t, m, func(tx Tx) error {
		for _, r := range []*model.Record{
			newRecord("rr_2", "zn_a", "www.a.com", "192.0.2.2"),
			newRecord("rr_1", "zn_b", "www.b.com", "192.0.2.1"),
			newRecord("rr_3", "zn_a", "x.a.com", "192.0.2.3"),
		} {
			if err := Create(tx, model.KindRecord, r); err != nil {
				return err
			}
		}
		// HTML-significant characters must survive byte-for-byte.
		return tx.Put(Doc{Kind: model.KindSystem, ID: "raw", Version: 4, ModRev: 3,
			Data: []byte(`{"html":"<b>&amp;</b>","n":1.50,"u":"é"}`)}, 0)
	})
	z := getZone(t, m, "zn_a")
	z.Status = model.ZoneActive
	mustUpdate(t, m, func(tx Tx) error { return Update(tx, model.KindZone, z) })
	mustUpdate(t, m, func(tx Tx) error { return Delete(tx, model.KindRecord, "rr_3", 0) })

	kinds := []string{model.KindRecord, model.KindSystem, model.KindZone}
	want := allDocs(t, m, kinds...)
	epoch, rev := m.Epoch(), m.Rev()
	if rev != 5 {
		t.Fatalf("rev = %d, want 5", rev)
	}
	assertMode0600(t, path)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	re := openFile(t, path)
	if re.Epoch() != epoch || re.Rev() != rev {
		t.Fatalf("reopened epoch/rev = %q/%d, want %q/%d", re.Epoch(), re.Rev(), epoch, rev)
	}
	got := allDocs(t, re, kinds...)
	if !slices.EqualFunc(got, want, docEqual) {
		t.Fatalf("reopened docs differ:\n got %v\nwant %v", got, want)
	}
	if z := getZone(t, re, "zn_a"); z.Status != model.ZoneActive || z.Version != 2 || z.ModRev != 4 {
		t.Errorf("reopened zone = %+v", z)
	}
	mustView(t, re, func(tx Tx) error {
		rs, err := List[*model.Record](tx, model.KindRecord, "zn_a")
		if err != nil {
			return err
		}
		if len(rs) != 1 || rs[0].ID != "rr_2" {
			t.Errorf("records in zn_a = %+v", rs)
		}
		return nil
	})

	// The reopened store continues the revision sequence and keeps persisting.
	if r := createZone(t, re, newZone("zn_c", "c.com")); r != rev+1 {
		t.Errorf("next rev = %d, want %d", r, rev+1)
	}
	re.Close()
	if again := openFile(t, path); again.Rev() != rev+1 {
		t.Errorf("rev after second reopen = %d, want %d", again.Rev(), rev+1)
	}

	// Only the state file is left behind; temporary files are renamed away.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Errorf("dir entries = %v, want only state.json", entries)
	}
}

func docEqual(a, b Doc) bool {
	return a.Kind == b.Kind && a.ID == b.ID && a.Scope == b.Scope &&
		a.Version == b.Version && a.ModRev == b.ModRev && bytes.Equal(a.Data, b.Data)
}

func TestFileLayout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m := openFile(t, path)
	mustUpdate(t, m, func(tx Tx) error {
		for _, d := range []Doc{
			{Kind: "b", ID: "2", Scope: "s", Version: 1, ModRev: 1, Data: []byte(`{"x":1}`)},
			{Kind: "a", ID: "9", Version: 1, ModRev: 1, Data: []byte(`[]`)},
			{Kind: "b", ID: "1", Version: 1, ModRev: 1, Data: []byte(`null`)},
		} {
			if err := tx.Put(d, 0); err != nil {
				return err
			}
		}
		return nil
	})

	var raw struct {
		Format int    `json:"format"`
		Epoch  string `json:"epoch"`
		Rev    uint64 `json:"rev"`
		Docs   []map[string]json.RawMessage
	}
	if err := json.Unmarshal(readFile(t, path), &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Format != 1 || raw.Epoch != m.Epoch() || raw.Rev != 1 {
		t.Errorf("header = %d %q %d", raw.Format, raw.Epoch, raw.Rev)
	}
	var keys []string
	for _, d := range raw.Docs {
		for _, f := range []string{"kind", "id", "scope", "version", "mod_rev", "data"} {
			if _, ok := d[f]; !ok {
				t.Errorf("doc %v lacks field %q", d, f)
			}
		}
		keys = append(keys, string(d["kind"])+"/"+string(d["id"])+"="+string(d["data"]))
	}
	want := []string{`"a"/"9"=[]`, `"b"/"1"=null`, `"b"/"2"={"x":1}`}
	if !slices.Equal(keys, want) {
		t.Errorf("docs = %v, want %v (sorted by kind, id; data as raw JSON)", keys, want)
	}
}

func TestOpenFileRejectsCorruptFiles(t *testing.T) {
	const good = `{"format":1,"epoch":"e","rev":2,"docs":[{"kind":"k","id":"a","scope":"","version":1,"mod_rev":1,"data":{}}]}`
	tests := []struct {
		name, content string
	}{
		{"empty", ``},
		{"garbage", `not json`},
		{"truncated", good[:len(good)/2]},
		{"trailing data", good + ` {}`},
		{"wrong type", `[]`},
		{"missing format", `{"epoch":"e","rev":0,"docs":[]}`},
		{"future format", `{"format":2,"epoch":"e","rev":0,"docs":[]}`},
		{"missing epoch", `{"format":1,"rev":0,"docs":[]}`},
		{"negative rev", `{"format":1,"epoch":"e","rev":-1,"docs":[]}`},
		{"doc without kind", `{"format":1,"epoch":"e","rev":1,"docs":[{"id":"a","version":1,"data":{}}]}`},
		{"doc without id", `{"format":1,"epoch":"e","rev":1,"docs":[{"kind":"k","version":1,"data":{}}]}`},
		{"doc with zero version", `{"format":1,"epoch":"e","rev":1,"docs":[{"kind":"k","id":"a","version":0,"data":{}}]}`},
		{"doc without data", `{"format":1,"epoch":"e","rev":1,"docs":[{"kind":"k","id":"a","version":1}]}`},
		{"duplicate doc", `{"format":1,"epoch":"e","rev":1,"docs":[` +
			`{"kind":"k","id":"a","version":1,"data":{}},{"kind":"k","id":"a","version":2,"data":{}}]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if m, err := OpenFile(path); err == nil {
				m.Close()
				t.Fatal("OpenFile accepted a corrupt file")
			}
			// The corrupt file is left untouched for inspection.
			if got := string(readFile(t, path)); got != tc.content {
				t.Errorf("file was modified: %q", got)
			}
		})
	}

	// Sanity check: the base document is accepted.
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	m := openFile(t, path)
	if m.Epoch() != "e" || m.Rev() != 2 {
		t.Errorf("good file: epoch=%q rev=%d", m.Epoch(), m.Rev())
	}
}

func TestOpenFileErrors(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name, path string
	}{
		{"empty path", ""},
		{"path is a directory", dir},
		{"missing parent", filepath.Join(dir, "missing", "state.json")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if m, err := OpenFile(tc.path); err == nil {
				m.Close()
				t.Fatal("want error")
			}
		})
	}
}

func TestPersistFailureDoesNotApply(t *testing.T) {
	sub := filepath.Join(t.TempDir(), "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	m := openFile(t, filepath.Join(sub, "state.json"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := m.Watch(ctx)

	// Removing the directory makes the next write fail (even for root).
	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}
	rev, err := m.Update(context.Background(), func(tx Tx) error { return tx.Put(doc("a", 1, `{}`), 0) })
	if err == nil || rev != 0 {
		t.Fatalf("Update = (%d, %v), want persist error", rev, err)
	}
	for _, se := range []error{ErrNotFound, ErrExists, ErrConflict, ErrClosed} {
		if errors.Is(err, se) {
			t.Errorf("persist error %v matches sentinel %v", err, se)
		}
	}
	if m.Rev() != 0 {
		t.Errorf("Rev = %d, want 0", m.Rev())
	}
	if _, err := getDoc(t, m, kindT, "a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("failed commit is visible: %v", err)
	}
	assertNoValue(t, ch)

	// Once the location is writable again, the same write commits as rev 1.
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if rev := putDoc(t, m, doc("a", 1, `{}`)); rev != 1 {
		t.Errorf("rev = %d, want 1", rev)
	}
	if got, _ := recv(t, ch); got != 1 {
		t.Errorf("watch got %d, want 1", got)
	}
}

func TestFileUnchangedWithoutCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m := openFile(t, path)
	putDoc(t, m, doc("a", 1, `{}`))
	before := readFile(t, path)

	if _, err := m.Update(context.Background(), func(tx Tx) error {
		_ = tx.Put(doc("b", 1, `{}`), 0)
		return errBoom
	}); err != errBoom {
		t.Fatalf("err = %v", err)
	}
	if _, err := m.Update(context.Background(), func(Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if after := readFile(t, path); !bytes.Equal(before, after) {
		t.Errorf("file changed without a commit:\nbefore %s\nafter  %s", before, after)
	}
	if !strings.Contains(string(before), `"rev":1`) {
		t.Errorf("file does not record rev 1: %s", before)
	}
}
