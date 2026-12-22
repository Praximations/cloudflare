package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
)

const kindT = "things"

var errBoom = errors.New("boom")

func doc(id string, version uint64, data string) Doc {
	return Doc{Kind: kindT, ID: id, Version: version, ModRev: 1, Data: []byte(data)}
}

func putDoc(t *testing.T, s Store, d Doc) model.Rev {
	t.Helper()
	return mustUpdate(t, s, func(tx Tx) error { return tx.Put(d, 0) })
}

func getDoc(t *testing.T, s Store, kind, id string) (Doc, error) {
	t.Helper()
	var d Doc
	err := s.View(context.Background(), func(tx Tx) error {
		var err error
		d, err = tx.Get(kind, id)
		return err
	})
	return d, err
}

func listIDs(t *testing.T, tx Tx, kind, scope string) []string {
	t.Helper()
	docs, err := tx.List(kind, scope)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	ids := make([]string, len(docs))
	for i, d := range docs {
		ids[i] = d.ID
	}
	return ids
}

// recv waits briefly for a value on ch.
func recv(t *testing.T, ch <-chan model.Rev) (model.Rev, bool) {
	t.Helper()
	select {
	case r, ok := <-ch:
		return r, ok
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting on watch channel")
		return 0, false
	}
}

// assertNoValue fails if ch holds a value or is closed.
func assertNoValue(t *testing.T, ch <-chan model.Rev) {
	t.Helper()
	select {
	case r, ok := <-ch:
		t.Fatalf("unexpected watch event: rev=%d open=%v", r, ok)
	default:
	}
}

func TestNewMemory(t *testing.T) {
	a, b := NewMemory(), NewMemory()
	for _, m := range []*Memory{a, b} {
		if raw, err := hex.DecodeString(m.Epoch()); err != nil || len(raw) != 16 {
			t.Errorf("epoch %q is not 16 hex-encoded bytes", m.Epoch())
		}
		if m.Rev() != 0 {
			t.Errorf("Rev = %d, want 0", m.Rev())
		}
	}
	if a.Epoch() == b.Epoch() {
		t.Error("two stores share an epoch")
	}
}

func TestTxRev(t *testing.T) {
	s := NewMemory()
	mustView(t, s, func(tx Tx) error {
		if tx.Rev() != 0 {
			t.Errorf("view rev = %d, want 0", tx.Rev())
		}
		return nil
	})
	for want := model.Rev(1); want <= 3; want++ {
		rev := mustUpdate(t, s, func(tx Tx) error {
			if tx.Rev() != want {
				t.Errorf("update tx rev = %d, want %d", tx.Rev(), want)
			}
			return tx.Put(doc(fmt.Sprint(want), 1, `{}`), 0)
		})
		if rev != want || s.Rev() != want {
			t.Fatalf("Update returned %d, Rev() = %d, want %d", rev, s.Rev(), want)
		}
		mustView(t, s, func(tx Tx) error {
			if tx.Rev() != want {
				t.Errorf("view rev = %d, want %d", tx.Rev(), want)
			}
			return nil
		})
	}
}

func TestTxSkipTo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mustUpdate(t, s, func(tx Tx) error { return tx.Put(doc("a", 1, `{}`), 0) })
	if err := s.View(ctx, func(tx Tx) error { return tx.SkipTo(9) }); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("in a read-only transaction: %v", err)
	}
	if _, err := s.Update(ctx, func(tx Tx) error { return tx.SkipTo(1) }); err == nil {
		t.Fatal("skipped back")
	}
	if _, err := s.Update(ctx, func(tx Tx) error {
		if err := tx.Put(doc("b", 1, `{}`), 0); err != nil {
			return err
		}
		return tx.SkipTo(9)
	}); err == nil {
		t.Fatal("skipped after a write, which holds the old number")
	}
	// Without a write nothing commits.
	if rev := mustUpdate(t, s, func(tx Tx) error { return tx.SkipTo(9) }); rev != 1 || s.Rev() != 1 {
		t.Fatalf("an empty transaction took revision %d, the store is at %d", rev, s.Rev())
	}
	watch := s.Watch(ctx)
	rev := mustUpdate(t, s, func(tx Tx) error {
		if err := tx.SkipTo(9); err != nil {
			return err
		}
		if tx.Rev() != 9 {
			t.Errorf("tx rev = %d after the skip", tx.Rev())
		}
		return tx.Put(doc("b", 1, `{}`), 0)
	})
	if got := <-watch; rev != 9 || s.Rev() != 9 || got != 9 {
		t.Fatalf("Update returned %d, Rev() = %d, watched %d, want 9", rev, s.Rev(), got)
	}
	s.Close()
	if s, err = OpenFile(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if next := mustUpdate(t, s, func(tx Tx) error { return tx.Put(doc("c", 1, `{}`), 0) }); next != 10 {
		t.Fatalf("after a restart the next revision is %d, want 10", next)
	}
}

func TestPutExpectVersion(t *testing.T) {
	tests := []struct {
		name   string
		id     string
		expect uint64
		want   error
	}{
		{"create new", "b", 0, nil},
		{"create existing", "a", 0, ErrExists},
		{"replace missing", "b", 1, ErrNotFound},
		{"replace stale", "a", 2, ErrConflict},
		{"replace current", "a", 1, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMemory()
			putDoc(t, s, doc("a", 1, `{"v":"old"}`))
			_, err := s.Update(context.Background(), func(tx Tx) error {
				return tx.Put(doc(tc.id, 2, `{"v":"new"}`), tc.expect)
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			d, err := getDoc(t, s, kindT, tc.id)
			switch {
			case tc.want == nil && (err != nil || string(d.Data) != `{"v":"new"}` || d.Version != 2):
				t.Errorf("after success: doc=%+v err=%v", d, err)
			case tc.want != nil && s.Rev() != 1:
				t.Errorf("failed put advanced rev to %d", s.Rev())
			}
		})
	}
}

func TestDeleteExpectVersion(t *testing.T) {
	tests := []struct {
		name   string
		id     string
		expect uint64
		want   error
	}{
		{"unconditional", "a", 0, nil},
		{"matching", "a", 1, nil},
		{"stale", "a", 5, ErrConflict},
		{"missing unconditional", "b", 0, ErrNotFound},
		{"missing with version", "b", 1, ErrNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMemory()
			putDoc(t, s, doc("a", 1, `{}`))
			rev, err := s.Update(context.Background(), func(tx Tx) error {
				return tx.Delete(kindT, tc.id, tc.expect)
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			_, getErr := getDoc(t, s, kindT, "a")
			if tc.want == nil {
				if rev != 2 || !errors.Is(getErr, ErrNotFound) {
					t.Errorf("rev=%d getErr=%v, want 2 and ErrNotFound", rev, getErr)
				}
			} else if getErr != nil || s.Rev() != 1 {
				t.Errorf("failed delete changed state: getErr=%v rev=%d", getErr, s.Rev())
			}
		})
	}
}

func TestPutRejectsInvalidDocs(t *testing.T) {
	sentinels := []error{ErrNotFound, ErrExists, ErrConflict, ErrReadOnly, ErrClosed}
	tests := []struct {
		name string
		doc  Doc
	}{
		{"empty kind", Doc{ID: "a", Version: 1, Data: []byte(`{}`)}},
		{"empty id", Doc{Kind: kindT, Version: 1, Data: []byte(`{}`)}},
		{"long id", doc(strings.Repeat("x", maxKeyLen+1), 1, `{}`)},
		{"long scope", Doc{Kind: kindT, ID: "a", Scope: strings.Repeat("s", maxKeyLen+1), Version: 1, Data: []byte(`{}`)}},
		{"invalid utf8 id", doc("a\xff", 1, `{}`)},
		{"zero version", doc("a", 0, `{}`)},
		{"empty data", doc("a", 1, ``)},
		{"invalid json", doc("a", 1, `{"a":`)},
		{"two values", doc("a", 1, `{} {}`)},
		{"trailing garbage", doc("a", 1, `{}x`)},
		{"too large", doc("a", 1, `"`+strings.Repeat("x", maxDocSize)+`"`)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMemory()
			var putErr error
			rev, err := s.Update(context.Background(), func(tx Tx) error {
				putErr = tx.Put(tc.doc, 0)
				return nil
			})
			if putErr == nil {
				t.Fatal("Put accepted invalid doc")
			}
			for _, se := range sentinels {
				if errors.Is(putErr, se) {
					t.Errorf("Put err = %v, should not be a sentinel", putErr)
				}
			}
			if err != nil || rev != 0 {
				t.Errorf("Update = (%d, %v), want (0, nil): nothing was written", rev, err)
			}
		})
	}
}

func TestPutAcceptsAnyJSONValue(t *testing.T) {
	s := NewMemory()
	for i, data := range []string{`null`, `1`, `"s"`, `[1,2]`, `{"a":{"b":[true,false]}}`} {
		putDoc(t, s, doc(fmt.Sprint(i), 1, data))
		if d, err := getDoc(t, s, kindT, fmt.Sprint(i)); err != nil || string(d.Data) != data {
			t.Errorf("Get(%d) = %q, %v; want %q", i, d.Data, err, data)
		}
	}
}

func TestPutCompactsData(t *testing.T) {
	s := NewMemory()
	putDoc(t, s, doc("a", 1, " {\n \"a\" : [ 1 , \"<&>\" ] } \n"))
	d, err := getDoc(t, s, kindT, "a")
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":[1,"<&>"]}`; string(d.Data) != want {
		t.Errorf("Data = %s, want %s", d.Data, want)
	}
}

func TestUpdateSeesOwnWrites(t *testing.T) {
	s := NewMemory()
	mustUpdate(t, s, func(tx Tx) error {
		for _, id := range []string{"b", "d"} {
			if err := tx.Put(doc(id, 1, `{"v":1}`), 0); err != nil {
				return err
			}
		}
		return nil
	})

	rev := mustUpdate(t, s, func(tx Tx) error {
		steps := []struct {
			name string
			err  error
		}{
			{"put a", tx.Put(doc("a", 1, `{"v":"a"}`), 0)},
			{"put a again", expectErr(tx.Put(doc("a", 1, `{}`), 0), ErrExists)},
			{"replace staged a", tx.Put(doc("a", 2, `{"v":"a2"}`), 1)},
			{"delete committed b", tx.Delete(kindT, "b", 1)},
			{"delete b again", expectErr(tx.Delete(kindT, "b", 0), ErrNotFound)},
			{"replace deleted b", expectErr(tx.Put(doc("b", 2, `{}`), 1), ErrNotFound)},
			{"recreate b", tx.Put(doc("b", 1, `{"v":"b-new"}`), 0)},
			{"put then delete c", tx.Put(doc("c", 1, `{}`), 0)},
			{"delete c", tx.Delete(kindT, "c", 1)},
		}
		for _, st := range steps {
			if st.err != nil {
				t.Errorf("%s: %v", st.name, st.err)
			}
		}

		if d, err := tx.Get(kindT, "a"); err != nil || d.Version != 2 || string(d.Data) != `{"v":"a2"}` {
			t.Errorf("Get a = %+v, %v", d, err)
		}
		if _, err := tx.Get(kindT, "c"); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get c err = %v, want ErrNotFound", err)
		}
		if got := strings.Join(listIDs(t, tx, kindT, ""), ","); got != "a,b,d" {
			t.Errorf("List = %s, want a,b,d", got)
		}
		return nil
	})
	if rev != 2 {
		t.Fatalf("rev = %d, want 2", rev)
	}
	mustView(t, s, func(tx Tx) error {
		if got := strings.Join(listIDs(t, tx, kindT, ""), ","); got != "a,b,d" {
			t.Errorf("committed List = %s, want a,b,d", got)
		}
		if d, err := tx.Get(kindT, "b"); err != nil || string(d.Data) != `{"v":"b-new"}` {
			t.Errorf("Get b = %+v, %v", d, err)
		}
		return nil
	})
}

func expectErr(got, want error) error {
	if errors.Is(got, want) {
		return nil
	}
	return fmt.Errorf("err = %v, want %v", got, want)
}

func TestListScopesAndKinds(t *testing.T) {
	s := NewMemory()
	mustUpdate(t, s, func(tx Tx) error {
		for _, d := range []Doc{
			{Kind: kindT, ID: "3", Scope: "z1", Version: 1, Data: []byte(`{}`)},
			{Kind: kindT, ID: "1", Scope: "z2", Version: 1, Data: []byte(`{}`)},
			{Kind: kindT, ID: "2", Scope: "z1", Version: 1, Data: []byte(`{}`)},
			{Kind: "other", ID: "0", Scope: "z1", Version: 1, Data: []byte(`{}`)},
		} {
			if err := tx.Put(d, 0); err != nil {
				return err
			}
		}
		return nil
	})
	tests := []struct {
		kind, scope, want string
	}{
		{kindT, "", "1,2,3"},
		{kindT, "z1", "2,3"},
		{kindT, "z2", "1"},
		{kindT, "z3", ""},
		{"other", "", "0"},
		{"missing", "", ""},
	}
	mustView(t, s, func(tx Tx) error {
		for _, tc := range tests {
			if got := strings.Join(listIDs(t, tx, tc.kind, tc.scope), ","); got != tc.want {
				t.Errorf("List(%q, %q) = %s, want %s", tc.kind, tc.scope, got, tc.want)
			}
		}
		return nil
	})
}

func TestRollbackOnError(t *testing.T) {
	s := NewMemory()
	putDoc(t, s, doc("a", 1, `{"v":1}`))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := s.Watch(ctx)

	verr := model.Invalid("name", "bad")
	for _, fnErr := range []error{errBoom, verr} {
		rev, err := s.Update(context.Background(), func(tx Tx) error {
			if err := tx.Put(doc("b", 1, `{}`), 0); err != nil {
				return err
			}
			if err := tx.Delete(kindT, "a", 0); err != nil {
				return err
			}
			if err := tx.Put(doc("c", 1, `{}`), 0); err != nil {
				return err
			}
			return fnErr
		})
		if err != fnErr || rev != 0 {
			t.Fatalf("Update = (%d, %v), want (0, %v) unchanged", rev, err, fnErr)
		}
	}
	if s.Rev() != 1 {
		t.Errorf("Rev = %d, want 1", s.Rev())
	}
	mustView(t, s, func(tx Tx) error {
		if got := strings.Join(listIDs(t, tx, kindT, ""), ","); got != "a" {
			t.Errorf("List = %s, want a", got)
		}
		return nil
	})
	assertNoValue(t, ch)
}

func TestUpdateWithoutWritesKeepsRev(t *testing.T) {
	s := NewMemory()
	putDoc(t, s, doc("a", 1, `{}`))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := s.Watch(ctx)

	fns := map[string]func(Tx) error{
		"nothing": func(Tx) error { return nil },
		"reads only": func(tx Tx) error {
			_, err := tx.Get(kindT, "a")
			return err
		},
		"failed writes": func(tx Tx) error {
			_ = tx.Put(doc("a", 1, `{}`), 0)   // ErrExists
			_ = tx.Delete(kindT, "missing", 0) // ErrNotFound
			return nil
		},
	}
	for name, fn := range fns {
		rev, err := s.Update(context.Background(), fn)
		if err != nil || rev != 1 {
			t.Errorf("%s: Update = (%d, %v), want (1, nil)", name, rev, err)
		}
	}
	if s.Rev() != 1 {
		t.Errorf("Rev = %d, want 1", s.Rev())
	}
	assertNoValue(t, ch)
}

func TestViewIsReadOnly(t *testing.T) {
	s := NewMemory()
	putDoc(t, s, doc("a", 1, `{}`))
	err := s.View(context.Background(), func(tx Tx) error {
		if err := tx.Put(doc("b", 1, `{}`), 0); !errors.Is(err, ErrReadOnly) {
			t.Errorf("Put err = %v, want ErrReadOnly", err)
		}
		if err := tx.Delete(kindT, "a", 0); !errors.Is(err, ErrReadOnly) {
			t.Errorf("Delete err = %v, want ErrReadOnly", err)
		}
		return errBoom
	})
	if err != errBoom {
		t.Errorf("View err = %v, want fn's error unchanged", err)
	}
	if s.Rev() != 1 {
		t.Errorf("Rev = %d, want 1", s.Rev())
	}
}

func TestDoneContext(t *testing.T) {
	s := NewMemory()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	fn := func(Tx) error { called = true; return nil }

	if err := s.View(ctx, fn); !errors.Is(err, context.Canceled) {
		t.Errorf("View err = %v, want context.Canceled", err)
	}
	if rev, err := s.Update(ctx, fn); !errors.Is(err, context.Canceled) || rev != 0 {
		t.Errorf("Update = (%d, %v), want (0, context.Canceled)", rev, err)
	}
	if called {
		t.Error("fn ran with a done context")
	}
	if _, ok := recv(t, s.Watch(ctx)); ok {
		t.Error("Watch with a done context: channel not closed")
	}
}

func TestClose(t *testing.T) {
	s := NewMemory()
	putDoc(t, s, doc("a", 1, `{}`))
	epoch := s.Epoch()
	ch := s.Watch(context.Background())

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, ok := recv(t, ch); ok {
		t.Error("watch channel not closed by Close")
	}
	if err := s.View(context.Background(), func(Tx) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Errorf("View err = %v, want ErrClosed", err)
	}
	if rev, err := s.Update(context.Background(), func(Tx) error { return nil }); !errors.Is(err, ErrClosed) || rev != 0 {
		t.Errorf("Update = (%d, %v), want (0, ErrClosed)", rev, err)
	}
	if _, ok := recv(t, s.Watch(context.Background())); ok {
		t.Error("Watch after Close: channel not closed")
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if s.Epoch() != epoch || s.Rev() != 1 {
		t.Errorf("Epoch/Rev changed after Close: %q %d", s.Epoch(), s.Rev())
	}
}

func TestWatchCoalesces(t *testing.T) {
	s := NewMemory()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch1, ch2 := s.Watch(ctx), s.Watch(ctx)

	for i := 1; i <= 3; i++ {
		putDoc(t, s, doc(fmt.Sprint(i), 1, `{}`))
	}
	for _, ch := range []<-chan model.Rev{ch1, ch2} {
		if rev, ok := recv(t, ch); !ok || rev != 3 {
			t.Errorf("got (%d, %v), want newest rev 3", rev, ok)
		}
		assertNoValue(t, ch)
	}

	putDoc(t, s, doc("4", 1, `{}`))
	if rev, _ := recv(t, ch1); rev != 4 {
		t.Errorf("got %d, want 4", rev)
	}
	// ch2 has not been read yet; another commit replaces its value.
	putDoc(t, s, doc("5", 1, `{}`))
	if rev, _ := recv(t, ch2); rev != 5 {
		t.Errorf("got %d, want 5", rev)
	}
	if rev, _ := recv(t, ch1); rev != 5 {
		t.Errorf("got %d, want 5", rev)
	}
}

func TestWatchClosesOnContextDone(t *testing.T) {
	s := NewMemory()
	ctx, cancel := context.WithCancel(context.Background())
	ch := s.Watch(ctx)
	other := s.Watch(context.Background())
	cancel()
	if _, ok := recv(t, ch); ok {
		t.Fatal("channel not closed after cancel")
	}
	// Commits after the watcher went away must not panic or block, and other
	// watchers keep working.
	putDoc(t, s, doc("a", 1, `{}`))
	if rev, ok := recv(t, other); !ok || rev != 1 {
		t.Errorf("other watcher got (%d, %v), want (1, true)", rev, ok)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if len(s.watchers) != 1 {
		t.Errorf("%d watchers registered, want 1", len(s.watchers))
	}
}

func TestPanicReleasesLocks(t *testing.T) {
	s := NewMemory()
	putDoc(t, s, doc("a", 1, `{}`))

	mustPanic := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: no panic propagated", name)
			}
		}()
		f()
	}
	mustPanic("update", func() {
		_, _ = s.Update(context.Background(), func(tx Tx) error {
			_ = tx.Put(doc("b", 1, `{}`), 0)
			panic("update fn")
		})
	})
	mustPanic("view", func() {
		_ = s.View(context.Background(), func(Tx) error { panic("view fn") })
	})

	done := make(chan error, 1)
	go func() {
		_, err := s.Update(context.Background(), func(tx Tx) error { return tx.Put(doc("c", 1, `{}`), 0) })
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Update after panics: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("store still locked after panics")
	}
	if _, err := getDoc(t, s, kindT, "b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("write from panicking tx was committed: %v", err)
	}
	if s.Rev() != 2 {
		t.Errorf("Rev = %d, want 2", s.Rev())
	}
}

func TestTxUnusableAfterReturn(t *testing.T) {
	s := NewMemory()
	putDoc(t, s, doc("a", 1, `{}`))
	var leaked []Tx
	mustUpdate(t, s, func(tx Tx) error { leaked = append(leaked, tx); return nil })
	mustView(t, s, func(tx Tx) error { leaked = append(leaked, tx); return nil })

	for i, tx := range leaked {
		if _, err := tx.Get(kindT, "a"); !errors.Is(err, errTxDone) {
			t.Errorf("tx %d Get err = %v", i, err)
		}
		if _, err := tx.List(kindT, ""); !errors.Is(err, errTxDone) {
			t.Errorf("tx %d List err = %v", i, err)
		}
		if err := tx.Put(doc("z", 1, `{}`), 0); !errors.Is(err, errTxDone) {
			t.Errorf("tx %d Put err = %v", i, err)
		}
		if err := tx.Delete(kindT, "a", 0); !errors.Is(err, errTxDone) {
			t.Errorf("tx %d Delete err = %v", i, err)
		}
	}
}

func TestDataIsCopied(t *testing.T) {
	s := NewMemory()
	const orig = `{"v":"orig"}`
	buf := []byte(orig)
	mustUpdate(t, s, func(tx Tx) error {
		if err := tx.Put(Doc{Kind: kindT, ID: "a", Version: 1, Data: buf}, 0); err != nil {
			return err
		}
		copy(buf, `{"v":"XXXX"}`) // caller reuses its buffer inside the tx
		d, err := tx.Get(kindT, "a")
		if err != nil {
			return err
		}
		if string(d.Data) != orig {
			t.Errorf("staged data aliased caller buffer: %s", d.Data)
		}
		d.Data[0] = '!' // mutate a staged copy
		return nil
	})

	mutateAll := func(tx Tx) error {
		d, err := tx.Get(kindT, "a")
		if err != nil {
			return err
		}
		copy(d.Data, `XXXXXXXX`)
		docs, err := tx.List(kindT, "")
		if err != nil {
			return err
		}
		copy(docs[0].Data, `YYYYYYYY`)
		return nil
	}
	mustView(t, s, mutateAll)
	mustUpdate(t, s, mutateAll)

	if d, err := getDoc(t, s, kindT, "a"); err != nil || string(d.Data) != orig {
		t.Errorf("stored data changed: %s, %v", d.Data, err)
	}
}

// TestConcurrentAccess checks serializability under -race: every Update
// increments a counter document and creates one item atomically, so any
// snapshot must hold exactly counter items.
func TestConcurrentAccess(t *testing.T) {
	const (
		writers = 8
		perW    = 40
		readers = 4
		total   = writers * perW
	)
	s := NewMemory()
	putDoc(t, s, Doc{Kind: "counter", ID: "n", Version: 1, Data: []byte(`0`)})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watch := s.Watch(ctx)
	watchDone := make(chan model.Rev)
	go func() {
		var last model.Rev
		for rev := range watch {
			if rev <= last {
				t.Errorf("watch went backwards: %d after %d", rev, last)
			}
			last = rev
		}
		watchDone <- last
	}()

	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perW; i++ {
				_, err := s.Update(context.Background(), func(tx Tx) error {
					c, err := tx.Get("counter", "n")
					if err != nil {
						return err
					}
					var n int
					if err := json.Unmarshal(c.Data, &n); err != nil {
						return err
					}
					c.Data = []byte(fmt.Sprint(n + 1))
					c.Version++
					if err := tx.Put(c, c.Version-1); err != nil {
						return err
					}
					return tx.Put(doc(fmt.Sprintf("w%d-%d", w, i), 1, `{}`), 0)
				})
				if err != nil {
					t.Errorf("Update: %v", err)
					return
				}
			}
		}(w)
	}
	stop := make(chan struct{})
	var rwg sync.WaitGroup
	for r := 0; r < readers; r++ {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				err := s.View(context.Background(), func(tx Tx) error {
					c, err := tx.Get("counter", "n")
					if err != nil {
						return err
					}
					items, err := tx.List(kindT, "")
					if err != nil {
						return err
					}
					if string(c.Data) != fmt.Sprint(len(items)) {
						return fmt.Errorf("torn snapshot: counter=%s items=%d", c.Data, len(items))
					}
					if want := model.Rev(len(items) + 1); tx.Rev() != want {
						return fmt.Errorf("view rev %d, want %d", tx.Rev(), want)
					}
					return nil
				})
				if err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(stop)
	rwg.Wait()

	if want := model.Rev(total + 1); s.Rev() != want {
		t.Errorf("Rev = %d, want %d", s.Rev(), want)
	}
	// The final revision was sent before cancel; a closed channel still
	// delivers its buffered value first, so the watcher must have seen it.
	cancel()
	select {
	case last := <-watchDone:
		if last != model.Rev(total+1) {
			t.Errorf("watcher last saw %d, want %d", last, total+1)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch channel not closed after cancel")
	}
}

func TestContextCancelledWhileWaitingForLock(t *testing.T) {
	s := NewMemory()
	inView, release := make(chan struct{}), make(chan struct{})
	viewDone := make(chan error, 1)
	go func() {
		viewDone <- s.View(context.Background(), func(Tx) error {
			close(inView)
			<-release
			return nil
		})
	}()
	<-inView

	ctx, cancel := context.WithCancel(context.Background())
	called := make(chan struct{}, 1)
	updDone := make(chan error, 1)
	go func() {
		_, err := s.Update(ctx, func(Tx) error { called <- struct{}{}; return nil })
		updDone <- err
	}()
	// Whether Update is already blocked on the lock or not yet started, a
	// cancelled context must keep fn from running.
	cancel()
	close(release)
	if err := <-viewDone; err != nil {
		t.Fatal(err)
	}
	if err := <-updDone; !errors.Is(err, context.Canceled) {
		t.Errorf("Update err = %v, want context.Canceled", err)
	}
	select {
	case <-called:
		t.Error("fn ran after its context was cancelled")
	default:
	}
}
