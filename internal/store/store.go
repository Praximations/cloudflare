// Package store persists desired state.
//
// The backend contract is deliberately a tiny, schema-less document store:
// documents are JSON blobs addressed by (kind, id), optionally grouped by a
// scope (usually the zone ID), versioned per document and committed in
// serializable transactions that advance one global revision. Typed access is
// layered on top with generics (Get/List/Create/Update/Delete below), so a new
// feature adds a new kind without touching any backend, and a new backend
// (SQLite, Postgres JSONB, etcd, FoundationDB) only implements Store and Tx.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	ErrConflict = errors.New("version conflict") // CAS mismatch (maps to HTTP 412)
	ErrReadOnly = errors.New("read-only transaction")
	ErrClosed   = errors.New("store closed")
)

// Store is implemented by persistence backends.
type Store interface {
	// Epoch is a random identity created with the store. Edges use it to tell
	// "the store was reset" apart from "this config is old".
	Epoch() string
	// Rev returns the latest committed revision.
	Rev() model.Rev
	// View runs fn in a read-only snapshot transaction.
	View(ctx context.Context, fn func(Tx) error) error
	// Update runs fn in a serializable read-write transaction. If fn returns
	// nil and wrote anything, all writes commit atomically as one new revision,
	// which is returned. If fn wrote nothing, nothing commits and the current
	// revision is returned. If fn returns an error, nothing is written.
	Update(ctx context.Context, fn func(Tx) error) (model.Rev, error)
	// Watch delivers the newest committed revision after each commit. The
	// channel has capacity 1 and coalesces: a slow reader skips intermediate
	// revisions but always eventually sees the latest one. It is closed when
	// ctx ends or the store is closed.
	Watch(ctx context.Context) <-chan model.Rev
	Close() error
}

// Doc is the backend-level representation of one object.
type Doc struct {
	Kind    string
	ID      string
	Scope   string // e.g. zone ID; "" for global objects
	Version uint64 // > 0 once stored
	ModRev  model.Rev
	Data    []byte // JSON of the full typed object (including its Meta)
}

// Tx is a transaction. Implementations must give each transaction a
// consistent snapshot and see their own uncommitted writes.
type Tx interface {
	// Rev is the revision this transaction reads at (View) or will commit as (Update).
	Rev() model.Rev
	// SkipTo makes an Update transaction that has written nothing yet commit
	// as revision rev, which must not be lower than Rev(): the numbers in
	// between are never used.
	SkipTo(rev model.Rev) error
	// Get returns ErrNotFound if absent.
	Get(kind, id string) (Doc, error)
	// List returns all documents of kind (in scope, unless scope == ""), ordered by ID.
	List(kind, scope string) ([]Doc, error)
	// Put stores d. expectVersion 0 means "must not exist" (ErrExists);
	// otherwise the stored version must equal expectVersion (ErrNotFound /
	// ErrConflict). The caller sets d.Version and d.ModRev.
	Put(d Doc, expectVersion uint64) error
	// Delete removes a document. expectVersion 0 means unconditional.
	Delete(kind, id string, expectVersion uint64) error
}

// ---- typed helpers --------------------------------------------------------

// Get loads one object of kind into a new T.
func Get[T model.Entity](tx Tx, kind, id string) (T, error) {
	var zero T
	d, err := tx.Get(kind, id)
	if err != nil {
		return zero, err
	}
	return decode[T](d)
}

// List loads all objects of kind in scope ("" = all), ordered by ID.
func List[T model.Entity](tx Tx, kind, scope string) ([]T, error) {
	docs, err := tx.List(kind, scope)
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(docs))
	for _, d := range docs {
		v, err := decode[T](d)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// Create stores a new object. v's ID must be set by the caller (model.NewID).
// Version, ModRev and timestamps are filled in.
func Create[T model.Entity](tx Tx, kind string, v T) error {
	m := v.GetMeta()
	if m.ID == "" {
		return fmt.Errorf("store: create %s: empty ID", kind)
	}
	now := time.Now().UTC()
	m.Version = 1
	m.ModRev = tx.Rev()
	m.CreatedAt = now
	m.UpdatedAt = now
	return put(tx, kind, v, 0)
}

// Update replaces an existing object. If v's Version is non-zero it must
// match the stored version (compare-and-swap); 0 means unconditional.
// Version, ModRev and UpdatedAt are advanced; CreatedAt is preserved.
func Update[T model.Entity](tx Tx, kind string, v T) error {
	m := v.GetMeta()
	cur, err := tx.Get(kind, m.ID)
	if err != nil {
		return err
	}
	if m.Version != 0 && m.Version != cur.Version {
		return ErrConflict
	}
	var old struct {
		CreatedAt time.Time `json:"created_at"`
	}
	_ = json.Unmarshal(cur.Data, &old)
	m.CreatedAt = old.CreatedAt
	m.Version = cur.Version + 1
	m.ModRev = tx.Rev()
	m.UpdatedAt = time.Now().UTC()
	return put(tx, kind, v, cur.Version)
}

// Delete removes an object; version 0 means unconditional.
func Delete(tx Tx, kind, id string, version uint64) error {
	return tx.Delete(kind, id, version)
}

func put[T model.Entity](tx Tx, kind string, v T, expect uint64) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("store: encode %s: %w", kind, err)
	}
	m := v.GetMeta()
	return tx.Put(Doc{Kind: kind, ID: m.ID, Scope: v.ScopeID(), Version: m.Version, ModRev: m.ModRev, Data: data}, expect)
}

func decode[T model.Entity](d Doc) (T, error) {
	// T is a pointer type (e.g. *model.Zone); allocate the pointee.
	v := newOf[T]()
	if err := json.Unmarshal(d.Data, v); err != nil {
		var zero T
		return zero, fmt.Errorf("store: decode %s/%s: %w", d.Kind, d.ID, err)
	}
	m := v.GetMeta()
	m.Version = d.Version
	m.ModRev = d.ModRev
	return v, nil
}

// newOf allocates the value a pointer type T points to (T is e.g. *model.Zone).
func newOf[T any]() T {
	var zero T
	t := reflect.TypeOf(zero)
	if t == nil || t.Kind() != reflect.Pointer {
		panic("store: entity type parameter must be a pointer type")
	}
	return reflect.New(t.Elem()).Interface().(T)
}
