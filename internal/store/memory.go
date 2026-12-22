package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/model"
)

// Limits enforced by Memory. Input that exceeds one is rejected with an error.
const (
	// maxKeyLen bounds Doc.Kind, Doc.ID and Doc.Scope.
	maxKeyLen = 256
	// maxDocSize bounds Doc.Data. Real objects are a few KiB at most.
	maxDocSize = 16 << 20
	// maxFileSize bounds the state file that OpenFile reads.
	maxFileSize = 1 << 30
	// fileFormat is the version of the state file layout.
	fileFormat = 1
)

// errTxDone is returned when a Tx is used after its View or Update returned.
var errTxDone = errors.New("store: transaction used after it finished")

// Memory is a Store that keeps all committed state in memory and, when opened
// with OpenFile, persists every commit atomically to a JSON file.
//
// Transactions are serialised by one RWMutex: View holds the read lock and
// Update the write lock for the whole of fn. fn must therefore not call View,
// Update or Close on the same Memory (that deadlocks); calling Watch is fine.
// A Tx must only be used by the goroutine running fn and only until fn
// returns.
//
// Document data is validated and compacted JSON. It is copied on Put and on
// Get/List, so callers and the store never share byte slices.
type Memory struct {
	epoch string
	path  string // state file; "" means no persistence

	rev atomic.Uint64 // last committed revision; written only with mu held

	mu     sync.RWMutex
	docs   map[string]map[string]Doc // kind -> id -> doc
	closed bool

	wmu      sync.Mutex
	watchers map[*watcher]struct{}
	wclosed  bool
}

var _ Store = (*Memory)(nil)

// watcher is one Watch subscription.
type watcher struct {
	ch   chan model.Rev
	stop func() bool // unregisters the context callback
}

// NewMemory returns an empty, non-persistent store with a fresh random epoch.
func NewMemory() *Memory {
	return newMemory(newEpoch(), "", 0, nil)
}

// OpenFile returns a store persisted to the JSON file at path. If the file
// exists it is loaded and validated; a malformed file is an error. Otherwise
// a new store with a fresh epoch is created and written to path immediately,
// so the epoch survives restarts and an unwritable location is reported at
// once. The parent directory must exist. Every commit rewrites the file
// atomically with mode 0600, because it holds private keys. Only one process
// may use a file at a time.
func OpenFile(path string) (*Memory, error) {
	if path == "" {
		return nil, errors.New("store: empty file path")
	}
	sf, docs, err := readStateFile(path)
	switch {
	case err == nil:
		return newMemory(sf.Epoch, path, sf.Rev, docs), nil
	case errors.Is(err, fs.ErrNotExist):
		m := newMemory(newEpoch(), path, 0, nil)
		if err := m.persist(m.stateAfter(&tx{m: m})); err != nil {
			return nil, err
		}
		return m, nil
	default:
		return nil, err
	}
}

func newMemory(epoch, path string, rev model.Rev, docs map[string]map[string]Doc) *Memory {
	if docs == nil {
		docs = make(map[string]map[string]Doc)
	}
	m := &Memory{
		epoch:    epoch,
		path:     path,
		docs:     docs,
		watchers: make(map[*watcher]struct{}),
	}
	m.rev.Store(uint64(rev))
	return m
}

// newEpoch returns 16 random bytes, hex encoded.
func newEpoch() string {
	var b [16]byte
	// Since Go 1.24 crypto/rand.Read never returns an error (it aborts the
	// program instead), so there is nothing to handle.
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Epoch implements Store.
func (m *Memory) Epoch() string { return m.epoch }

// Rev implements Store. It does not block on running transactions.
func (m *Memory) Rev() model.Rev { return model.Rev(m.rev.Load()) }

// View implements Store. It returns ctx.Err() without running fn if ctx is
// already done, and ErrClosed once the store is closed.
func (m *Memory) View(ctx context.Context, fn func(Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return (&tx{m: m, rev: m.Rev()}).run(fn)
}

// Update implements Store. It returns ctx.Err() without running fn if ctx is
// already done, and ErrClosed once the store is closed. Errors from fn are
// returned unchanged. If persisting the commit fails, nothing is applied.
func (m *Memory) Update(ctx context.Context, fn func(Tx) error) (model.Rev, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	cur := m.Rev()
	t := &tx{m: m, rev: cur + 1, writable: true}
	if err := t.run(fn); err != nil {
		return 0, err
	}
	if len(t.pending) == 0 {
		return cur, nil
	}
	if err := m.commit(t); err != nil {
		return 0, err
	}
	return t.rev, nil
}

// Watch implements Store. The returned channel is already closed if ctx is
// done or the store is closed.
func (m *Memory) Watch(ctx context.Context) <-chan model.Rev {
	ch := make(chan model.Rev, 1)
	m.wmu.Lock()
	defer m.wmu.Unlock()
	if m.wclosed || ctx.Err() != nil {
		close(ch)
		return ch
	}
	w := &watcher{ch: ch}
	m.watchers[w] = struct{}{}
	w.stop = context.AfterFunc(ctx, func() { m.unwatch(w) })
	return ch
}

// Close implements Store. It waits for running transactions, closes every
// Watch channel and makes later View/Update calls fail with ErrClosed. Epoch
// and Rev keep working. Close is idempotent and always returns nil.
func (m *Memory) Close() error {
	m.mu.Lock()
	m.closed = true
	m.docs = nil
	m.mu.Unlock()

	m.wmu.Lock()
	defer m.wmu.Unlock()
	m.wclosed = true
	for w := range m.watchers {
		w.stop()
		delete(m.watchers, w)
		close(w.ch)
	}
	return nil
}

// unwatch removes w and closes its channel, unless Close already did.
func (m *Memory) unwatch(w *watcher) {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	if _, ok := m.watchers[w]; ok {
		delete(m.watchers, w)
		close(w.ch)
	}
}

// commit persists (if configured) and then applies t's writes. It is called
// with mu held for writing, which also keeps notifications in commit order.
func (m *Memory) commit(t *tx) error {
	if m.path != "" {
		if err := m.persist(m.stateAfter(t)); err != nil {
			return err
		}
	}
	m.apply(t.pending)
	m.rev.Store(uint64(t.rev))
	m.notify(t.rev)
	return nil
}

// apply merges staged writes (nil = delete) into the committed state.
func (m *Memory) apply(pending map[string]map[string]*Doc) {
	for kind, staged := range pending {
		docs := m.docs[kind]
		for id, d := range staged {
			if d == nil {
				delete(docs, id)
				continue
			}
			if docs == nil {
				docs = make(map[string]Doc)
				m.docs[kind] = docs
			}
			docs[id] = *d
		}
		if len(docs) == 0 {
			delete(m.docs, kind)
		}
	}
}

// notify hands rev to every watcher, replacing an unread older revision.
func (m *Memory) notify(rev model.Rev) {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	for w := range m.watchers {
		select {
		case <-w.ch: // drop the stale value
		default:
		}
		// Only notify sends, and only with wmu held, so the buffer has room
		// now; the default case is purely defensive.
		select {
		case w.ch <- rev:
		default:
		}
	}
}

// ---- transactions ----------------------------------------------------------

// tx implements Tx over the committed state of m plus its own staged writes.
type tx struct {
	m        *Memory
	rev      model.Rev
	writable bool
	done     bool
	pending  map[string]map[string]*Doc // kind -> id -> staged doc; nil = delete
}

// run calls fn and marks t finished when fn returns or panics.
func (t *tx) run(fn func(Tx) error) error {
	defer func() { t.done = true }()
	return fn(t)
}

// Rev implements Tx.
func (t *tx) Rev() model.Rev { return t.rev }

// SkipTo implements Tx.
func (t *tx) SkipTo(rev model.Rev) error {
	if err := t.checkWritable(); err != nil {
		return err
	}
	if len(t.pending) != 0 || rev < t.rev {
		return fmt.Errorf("store: cannot skip from revision %d to %d", t.rev, rev)
	}
	t.rev = rev
	return nil
}

// Get implements Tx. The returned Data is a private copy.
func (t *tx) Get(kind, id string) (Doc, error) {
	if t.done {
		return Doc{}, errTxDone
	}
	d, ok := t.lookup(kind, id)
	if !ok {
		return Doc{}, ErrNotFound
	}
	d.Data = bytes.Clone(d.Data)
	return d, nil
}

// List implements Tx. The returned Data slices are private copies.
func (t *tx) List(kind, scope string) ([]Doc, error) {
	if t.done {
		return nil, errTxDone
	}
	docs := t.docs(kind, scope)
	for i := range docs {
		docs[i].Data = bytes.Clone(docs[i].Data)
	}
	return docs, nil
}

// Put implements Tx. Besides the version checks it rejects documents with an
// empty or oversized kind/ID, invalid UTF-8 keys, a zero Version, or Data
// that is not a single valid JSON value. Data is stored compacted.
func (t *tx) Put(d Doc, expectVersion uint64) error {
	if err := t.checkWritable(); err != nil {
		return err
	}
	d, err := prepareDoc(d)
	if err != nil {
		return err
	}
	cur, exists := t.lookup(d.Kind, d.ID)
	switch {
	case expectVersion == 0 && exists:
		return ErrExists
	case expectVersion != 0 && !exists:
		return ErrNotFound
	case expectVersion != 0 && cur.Version != expectVersion:
		return ErrConflict
	}
	t.stage(d.Kind, d.ID, &d)
	return nil
}

// Delete implements Tx. A missing document is ErrNotFound even when
// expectVersion is 0.
func (t *tx) Delete(kind, id string, expectVersion uint64) error {
	if err := t.checkWritable(); err != nil {
		return err
	}
	cur, exists := t.lookup(kind, id)
	if !exists {
		return ErrNotFound
	}
	if expectVersion != 0 && cur.Version != expectVersion {
		return ErrConflict
	}
	t.stage(kind, id, nil)
	return nil
}

func (t *tx) checkWritable() error {
	if t.done {
		return errTxDone
	}
	if !t.writable {
		return ErrReadOnly
	}
	return nil
}

// stage records a write (d != nil) or delete (d == nil) in the transaction.
func (t *tx) stage(kind, id string, d *Doc) {
	if t.pending == nil {
		t.pending = make(map[string]map[string]*Doc)
	}
	staged := t.pending[kind]
	if staged == nil {
		staged = make(map[string]*Doc)
		t.pending[kind] = staged
	}
	staged[id] = d
}

// lookup returns the document visible to t, without copying its Data.
func (t *tx) lookup(kind, id string) (Doc, bool) {
	if d, ok := t.pending[kind][id]; ok {
		if d == nil {
			return Doc{}, false
		}
		return *d, true
	}
	d, ok := t.m.docs[kind][id]
	return d, ok
}

// docs returns the documents of kind visible to t (in scope unless scope is
// ""), ordered by ID, without copying their Data.
func (t *tx) docs(kind, scope string) []Doc {
	committed, staged := t.m.docs[kind], t.pending[kind]
	out := make([]Doc, 0, len(committed)+len(staged))
	for id, d := range committed {
		if _, overridden := staged[id]; !overridden && inScope(d, scope) {
			out = append(out, d)
		}
	}
	for _, d := range staged {
		if d != nil && inScope(*d, scope) {
			out = append(out, *d)
		}
	}
	slices.SortFunc(out, func(a, b Doc) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func inScope(d Doc, scope string) bool { return scope == "" || d.Scope == scope }

// prepareDoc validates d for storage and returns it with a private, compacted
// copy of its Data.
func prepareDoc(d Doc) (Doc, error) {
	if err := checkKey("kind", d.Kind, false); err != nil {
		return Doc{}, err
	}
	if err := checkKey("id", d.ID, false); err != nil {
		return Doc{}, err
	}
	if err := checkKey("scope", d.Scope, true); err != nil {
		return Doc{}, err
	}
	if d.Version == 0 {
		return Doc{}, fmt.Errorf("store: %s/%s: version must be positive", d.Kind, d.ID)
	}
	if len(d.Data) > maxDocSize {
		return Doc{}, fmt.Errorf("store: %s/%s: data larger than %d bytes", d.Kind, d.ID, maxDocSize)
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, d.Data); err != nil {
		return Doc{}, fmt.Errorf("store: %s/%s: data is not valid JSON: %w", d.Kind, d.ID, err)
	}
	d.Data = buf.Bytes()
	return d, nil
}

// checkKey validates a document key. Keys must be valid UTF-8 so that they
// survive a JSON round trip through the state file unchanged.
func checkKey(field, s string, allowEmpty bool) error {
	switch {
	case s == "" && !allowEmpty:
		return fmt.Errorf("store: %s is empty", field)
	case len(s) > maxKeyLen:
		return fmt.Errorf("store: %s longer than %d bytes", field, maxKeyLen)
	case !utf8.ValidString(s):
		return fmt.Errorf("store: %s is not valid UTF-8", field)
	}
	return nil
}

// ---- file persistence --------------------------------------------------------

// stateFile is the on-disk layout. Docs are sorted by (kind, id) so the file
// is deterministic.
type stateFile struct {
	Format int       `json:"format"`
	Epoch  string    `json:"epoch"`
	Rev    model.Rev `json:"rev"`
	Docs   []fileDoc `json:"docs"`
}

type fileDoc struct {
	Kind    string          `json:"kind"`
	ID      string          `json:"id"`
	Scope   string          `json:"scope"`
	Version uint64          `json:"version"`
	ModRev  model.Rev       `json:"mod_rev"`
	Data    json.RawMessage `json:"data"`
}

// stateAfter returns the full state as it will be once t commits. Called with
// mu held (or before m is shared).
func (m *Memory) stateAfter(t *tx) stateFile {
	kinds := make([]string, 0, len(m.docs)+len(t.pending))
	for k := range m.docs {
		kinds = append(kinds, k)
	}
	for k := range t.pending {
		if _, ok := m.docs[k]; !ok {
			kinds = append(kinds, k)
		}
	}
	slices.Sort(kinds)
	sf := stateFile{Format: fileFormat, Epoch: m.epoch, Rev: t.rev, Docs: []fileDoc{}}
	for _, k := range kinds {
		for _, d := range t.docs(k, "") {
			sf.Docs = append(sf.Docs, fileDoc{
				Kind: d.Kind, ID: d.ID, Scope: d.Scope,
				Version: d.Version, ModRev: d.ModRev, Data: d.Data,
			})
		}
	}
	return sf
}

// persist writes sf to m.path atomically.
func (m *Memory) persist(sf stateFile) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep Data bytes exactly as stored
	if err := enc.Encode(sf); err != nil {
		return fmt.Errorf("store: encode state: %w", err)
	}
	if err := writeFileAtomic(m.path, buf.Bytes()); err != nil {
		return fmt.Errorf("store: persist %s: %w", m.path, err)
	}
	return nil
}

// readStateFile loads and validates the state file at path. A missing file
// yields an error matching fs.ErrNotExist.
func readStateFile(path string) (stateFile, map[string]map[string]Doc, error) {
	f, err := os.Open(path)
	if err != nil {
		return stateFile{}, nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return stateFile{}, nil, fmt.Errorf("store: read %s: %w", path, err)
	}
	if len(b) > maxFileSize {
		return stateFile{}, nil, fmt.Errorf("store: %s is larger than %d bytes", path, maxFileSize)
	}
	sf, docs, err := decodeState(b)
	if err != nil {
		return stateFile{}, nil, fmt.Errorf("store: load %s: %w", path, err)
	}
	return sf, docs, nil
}

// decodeState parses and validates a state file image.
func decodeState(b []byte) (stateFile, map[string]map[string]Doc, error) {
	var sf stateFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return stateFile{}, nil, err
	}
	if sf.Format != fileFormat {
		return stateFile{}, nil, fmt.Errorf("unsupported format %d (want %d)", sf.Format, fileFormat)
	}
	if sf.Epoch == "" {
		return stateFile{}, nil, errors.New("missing epoch")
	}
	docs := make(map[string]map[string]Doc)
	for i, fd := range sf.Docs {
		d, err := prepareDoc(Doc{
			Kind: fd.Kind, ID: fd.ID, Scope: fd.Scope,
			Version: fd.Version, ModRev: fd.ModRev, Data: fd.Data,
		})
		if err != nil {
			return stateFile{}, nil, fmt.Errorf("docs[%d]: %w", i, err)
		}
		byID := docs[d.Kind]
		if byID == nil {
			byID = make(map[string]Doc)
			docs[d.Kind] = byID
		}
		if _, dup := byID[d.ID]; dup {
			return stateFile{}, nil, fmt.Errorf("docs[%d]: duplicate document %s/%s", i, d.Kind, d.ID)
		}
		byID[d.ID] = d
	}
	return sf, docs, nil
}

// writeFileAtomic replaces path with data: it writes a temporary file in the
// same directory (created with mode 0600), syncs it, renames it over path and
// syncs the directory, so readers see either the old or the new file.
func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close() // may already be closed; the write already failed
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// syncDir fsyncs a directory so a rename inside it is durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
