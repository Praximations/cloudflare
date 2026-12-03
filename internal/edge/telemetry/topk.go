package telemetry

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
)

const (
	maxTopK       = 4096 // counters per TopK
	maxTopKKeyLen = 1024 // longer keys are truncated
)

// Item is one TopK entry: Count is an upper bound of the key's true count
// and Count-Err a lower bound.
type Item struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
	Err   uint64 `json:"err,omitempty"`
}

// TopK finds heavy hitters with the space-saving algorithm using k counters:
// every key whose true count exceeds Total()/k is guaranteed to be present.
// It is not safe for concurrent use. Merging follows the mergeable
// space-saving summaries construction, so the bounds hold for the union of
// the merged streams.
type TopK struct {
	k     int
	total uint64
	heap  []*tkEntry // min-heap by (count, key)
	index map[string]*tkEntry
}

type tkEntry struct {
	key        string
	count, err uint64
	pos        int
}

// NewTopK returns a TopK with k counters, clamped to [1, 4096].
func NewTopK(k int) *TopK {
	k = min(max(k, 1), maxTopK)
	return &TopK{k: k, index: make(map[string]*tkEntry, k)}
}

// K returns the number of counters.
func (t *TopK) K() int { return t.k }

// Total returns the sum of all added counts (saturating).
func (t *TopK) Total() uint64 { return t.total }

// Len returns the number of keys tracked.
func (t *TopK) Len() int { return len(t.heap) }

// Add adds n occurrences of key. Keys longer than 1 KiB are truncated.
func (t *TopK) Add(key string, n uint64) {
	if t == nil || n == 0 {
		return
	}
	t.init()
	if len(key) > maxTopKKeyLen {
		key = key[:maxTopKKeyLen]
	}
	t.total = satAdd(t.total, n)
	if e, ok := t.index[key]; ok {
		e.count = satAdd(e.count, n)
		t.down(e.pos)
		return
	}
	if len(t.heap) < t.k {
		e := &tkEntry{key: strings.Clone(key), count: n, pos: len(t.heap)}
		t.heap = append(t.heap, e)
		t.index[e.key] = e
		t.up(e.pos)
		return
	}
	// Replace the minimum: the newcomer inherits its count as error.
	e := t.heap[0]
	delete(t.index, e.key)
	e.key = strings.Clone(key)
	e.err = e.count
	e.count = satAdd(e.count, n)
	t.index[e.key] = e
	t.down(0)
}

// Top returns the tracked keys by descending count (ties by key).
func (t *TopK) Top() []Item {
	if t == nil {
		return nil
	}
	out := make([]Item, len(t.heap))
	for i, e := range t.heap {
		out[i] = Item{Key: e.key, Count: e.count, Err: e.err}
	}
	sortItems(out)
	return out
}

func sortItems(items []Item) {
	slices.SortFunc(items, func(a, b Item) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
}

// Merge folds o into t, keeping t's k. A key missing from a full summary is
// charged that summary's minimum count (as both count and error), which
// keeps Count an upper and Count-Err a lower bound.
func (t *TopK) Merge(o *TopK) error {
	if o == nil {
		return nil
	}
	t.init()
	if o == t {
		o = t.clone()
	}
	minT, minO := t.minCount(), o.minCount()
	merged := make([]Item, 0, len(t.heap)+len(o.heap))
	for _, e := range t.heap {
		it := Item{Key: e.key, Count: e.count, Err: e.err}
		if oe, ok := o.index[e.key]; ok {
			it.Count, it.Err = satAdd(it.Count, oe.count), satAdd(it.Err, oe.err)
		} else {
			it.Count, it.Err = satAdd(it.Count, minO), satAdd(it.Err, minO)
		}
		merged = append(merged, it)
	}
	for _, oe := range o.heap {
		if _, ok := t.index[oe.key]; ok {
			continue
		}
		merged = append(merged, Item{Key: oe.key, Count: satAdd(oe.count, minT), Err: satAdd(oe.err, minT)})
	}
	sortItems(merged)
	if len(merged) > t.k {
		merged = merged[:t.k]
	}
	t.rebuild(merged)
	t.total = satAdd(t.total, o.total)
	return nil
}

// Reset empties the TopK.
func (t *TopK) Reset() {
	t.heap = t.heap[:0]
	clear(t.index)
	t.total = 0
}

// init makes a zero-value TopK usable (one counter).
func (t *TopK) init() {
	if t.k < 1 {
		t.k = 1
	}
	if t.index == nil {
		t.index = make(map[string]*tkEntry, t.k)
	}
}

// minCount is the count charged to keys a full summary does not track.
func (t *TopK) minCount() uint64 {
	if len(t.heap) < t.k || len(t.heap) == 0 {
		return 0
	}
	return t.heap[0].count
}

func (t *TopK) clone() *TopK {
	c := NewTopK(t.k)
	c.rebuild(t.Top())
	c.total = t.total
	return c
}

func (t *TopK) rebuild(items []Item) {
	t.init()
	t.heap = t.heap[:0]
	clear(t.index)
	for _, it := range items {
		e := &tkEntry{key: it.Key, count: it.Count, err: it.Err, pos: len(t.heap)}
		t.heap = append(t.heap, e)
		t.index[e.key] = e
	}
	for i := len(t.heap)/2 - 1; i >= 0; i-- {
		t.down(i)
	}
}

func (t *TopK) less(i, j int) bool {
	a, b := t.heap[i], t.heap[j]
	if a.count != b.count {
		return a.count < b.count
	}
	return a.key > b.key // among equal counts, evict the largest key first (deterministic)
}

func (t *TopK) swap(i, j int) {
	t.heap[i], t.heap[j] = t.heap[j], t.heap[i]
	t.heap[i].pos, t.heap[j].pos = i, j
}

func (t *TopK) up(i int) {
	for i > 0 {
		p := (i - 1) / 2
		if !t.less(i, p) {
			return
		}
		t.swap(i, p)
		i = p
	}
}

func (t *TopK) down(i int) {
	n := len(t.heap)
	for {
		l := 2*i + 1
		if l >= n {
			return
		}
		m := l
		if r := l + 1; r < n && t.less(r, l) {
			m = r
		}
		if !t.less(m, i) {
			return
		}
		t.swap(i, m)
		i = m
	}
}

// MarshalBinary encodes the TopK (version 1), items in Top order:
//
//	"TK" 0x01 | uvarint k | uvarint total | uvarint n | n × (uvarint len, key, uvarint count, uvarint err)
func (t *TopK) MarshalBinary() ([]byte, error) {
	b := make([]byte, 0, 32+len(t.heap)*24)
	b = append(b, 'T', 'K', 1)
	b = binary.AppendUvarint(b, uint64(max(t.k, 1)))
	b = binary.AppendUvarint(b, t.total)
	items := t.Top()
	b = binary.AppendUvarint(b, uint64(len(items)))
	for _, it := range items {
		b = binary.AppendUvarint(b, uint64(len(it.Key)))
		b = append(b, it.Key...)
		b = binary.AppendUvarint(b, it.Count)
		b = binary.AppendUvarint(b, it.Err)
	}
	return b, nil
}

// UnmarshalBinary decodes a MarshalBinary encoding, replacing t. Malformed
// input returns an error and leaves t unchanged.
func (t *TopK) UnmarshalBinary(data []byte) error {
	d := decoder{b: data}
	d.header("TK", 1)
	k, total, n := d.uvarint(), d.uvarint(), d.uvarint()
	if d.err != nil || k < 1 || k > maxTopK || n > k || n > uint64(len(d.b))/3 {
		return errCorrupt
	}
	items := make([]Item, 0, n)
	for i := uint64(0); i < n; i++ {
		l := d.uvarint()
		if l > maxTopKKeyLen {
			return errCorrupt
		}
		key := string(d.bytes(l))
		items = append(items, Item{Key: key, Count: d.uvarint(), Err: d.uvarint()})
	}
	if err := d.done(); err != nil {
		return err
	}
	return t.load(int(k), total, items)
}

type topKJSON struct {
	K     int    `json:"k"`
	Total uint64 `json:"total"`
	Items []Item `json:"items"`
}

// MarshalJSON encodes the TopK as {"k":…,"total":…,"items":[…]}.
func (t *TopK) MarshalJSON() ([]byte, error) {
	items := t.Top()
	if items == nil {
		items = []Item{}
	}
	return json.Marshal(topKJSON{K: max(t.k, 1), Total: t.total, Items: items})
}

// UnmarshalJSON decodes MarshalJSON output with the same validation as
// UnmarshalBinary.
func (t *TopK) UnmarshalJSON(data []byte) error {
	if len(data) > maxSketchEncoding {
		return errCorrupt
	}
	var v topKJSON
	if err := json.Unmarshal(data, &v); err != nil {
		return errCorrupt
	}
	if v.K < 1 || v.K > maxTopK {
		return errCorrupt
	}
	return t.load(v.K, v.Total, v.Items)
}

// load validates decoded items and installs them.
func (t *TopK) load(k int, total uint64, items []Item) error {
	if len(items) > k {
		return errCorrupt
	}
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		if len(it.Key) > maxTopKKeyLen || it.Err > it.Count || it.Count == 0 || seen[it.Key] {
			return errCorrupt
		}
		seen[it.Key] = true
	}
	nt := NewTopK(k)
	nt.rebuild(items)
	nt.total = total
	*t = *nt
	return nil
}
