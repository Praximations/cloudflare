package telemetry

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// zipfStream returns n keys drawn from a Zipf distribution over universe
// keys, deterministically, plus the true counts.
func zipfStream(seed uint64, n int, universe uint64) ([]string, map[string]uint64) {
	rng := rand.New(rand.NewPCG(seed, seed^0x5eed))
	z := rand.NewZipf(rng, 1.1, 1, universe-1)
	keys := make([]string, n)
	truth := make(map[string]uint64)
	for i := range keys {
		k := fmt.Sprintf("key-%d", z.Uint64())
		keys[i] = k
		truth[k]++
	}
	return keys, truth
}

// ---- count-min ----------------------------------------------------------------

func TestCountMinDimensions(t *testing.T) {
	tests := []struct {
		name         string
		cm           *CountMin
		wantW, wantD int
	}{
		{"explicit", NewCountMin(100, 4), 100, 4},
		{"zero clamps to 1x1", NewCountMin(0, 0), 1, 1},
		{"negative", NewCountMin(-5, -1), 1, 1},
		{"depth capped", NewCountMin(10, 100), 10, maxCMDepth},
		{"cells capped", NewCountMin(maxCMWidth, maxCMDepth), maxCMCells / maxCMDepth, maxCMDepth},
		{"eps 0.01 delta 0.01", NewCountMinWithError(0.01, 0.01), 272, 5},
		{"eps 0.001 delta 0.001", NewCountMinWithError(0.001, 0.001), 2719, 7},
		{"NaN clamps", NewCountMinWithError(math.NaN(), math.NaN()), maxCMCells / maxCMDepth, maxCMDepth},
		{"huge eps", NewCountMinWithError(5, 0.9), 3, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cm.Width() != tc.wantW || tc.cm.Depth() != tc.wantD {
				t.Errorf("got %dx%d, want %dx%d", tc.cm.Width(), tc.cm.Depth(), tc.wantW, tc.wantD)
			}
			if tc.cm.Width()*tc.cm.Depth() > maxCMCells {
				t.Errorf("cells %d exceed limit", tc.cm.Width()*tc.cm.Depth())
			}
		})
	}
}

func TestCountMinAccuracy(t *testing.T) {
	const eps, delta = 0.001, 0.01
	cm := NewCountMinWithError(eps, delta)
	keys, truth := zipfStream(1, 200_000, 50_000)
	for _, k := range keys {
		cm.Add(k, 1)
	}
	n := uint64(len(keys))
	if cm.Total() != n {
		t.Fatalf("Total = %d, want %d", cm.Total(), n)
	}
	bound := uint64(math.Ceil(eps * float64(n)))
	violations := 0
	for k, want := range truth {
		got := cm.Estimate(k)
		if got < want {
			t.Fatalf("Estimate(%q) = %d underestimates %d", k, got, want)
		}
		if got-want > bound {
			violations++
		}
	}
	if limit := int(math.Ceil(delta * float64(len(truth)))); violations > limit {
		t.Errorf("%d of %d keys exceed the ε·N bound (%d); allowed %d", violations, len(truth), bound, limit)
	}
	// Keys never added stay within the bound too.
	absentViolations := 0
	for i := 0; i < 1000; i++ {
		if cm.Estimate(fmt.Sprintf("absent-%d", i)) > bound {
			absentViolations++
		}
	}
	if absentViolations > 10 {
		t.Errorf("%d/1000 absent keys exceed the bound", absentViolations)
	}
}

func TestCountMinMergeEqualsUnion(t *testing.T) {
	a, b, all := NewCountMin(512, 4), NewCountMin(512, 4), NewCountMin(512, 4)
	ka, _ := zipfStream(2, 20_000, 5_000)
	kb, _ := zipfStream(3, 20_000, 5_000)
	for _, k := range ka {
		a.Add(k, 2)
		all.Add(k, 2)
	}
	for _, k := range kb {
		b.Add(k, 1)
		all.Add(k, 1)
	}
	if err := a.Merge(b); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.cells, all.cells) || a.Total() != all.Total() {
		t.Error("merged sketch differs from the sketch of the union")
	}
	if err := a.Merge(nil); err != nil {
		t.Errorf("Merge(nil) = %v", err)
	}
	if err := a.Merge(NewCountMin(511, 4)); err == nil {
		t.Error("Merge with different width should fail")
	}
	if err := a.Merge(NewCountMin(512, 3)); err == nil {
		t.Error("Merge with different depth should fail")
	}
}

func TestCountMinSaturatesAndResets(t *testing.T) {
	cm := NewCountMin(16, 2)
	cm.Add("k", math.MaxUint64)
	cm.Add("k", math.MaxUint64)
	cm.Add("k", 0) // no-op
	if cm.Estimate("k") != math.MaxUint64 || cm.Total() != math.MaxUint64 {
		t.Errorf("no saturation: %d %d", cm.Estimate("k"), cm.Total())
	}
	other := NewCountMin(16, 2)
	other.Add("k", 5)
	if err := cm.Merge(other); err != nil || cm.Estimate("k") != math.MaxUint64 {
		t.Errorf("merge overflowed: %v %d", err, cm.Estimate("k"))
	}
	cm.Reset()
	if cm.Estimate("k") != 0 || cm.Total() != 0 {
		t.Error("Reset left counts")
	}
	var nilCM *CountMin
	nilCM.Add("k", 1)
	if nilCM.Estimate("k") != 0 {
		t.Error("nil sketch should estimate 0")
	}
}

func TestCountMinEncoding(t *testing.T) {
	cm := NewCountMin(64, 3)
	keys, truth := zipfStream(4, 5_000, 500)
	for _, k := range keys {
		cm.Add(k, 3)
	}
	bin, err := cm.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var got CountMin
	if err := got.UnmarshalBinary(bin); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	js, err := json.Marshal(cm)
	if err != nil {
		t.Fatal(err)
	}
	var gotJSON CountMin
	if err := json.Unmarshal(js, &gotJSON); err != nil {
		t.Fatalf("json: %v", err)
	}
	for _, g := range []*CountMin{&got, &gotJSON} {
		if g.Width() != 64 || g.Depth() != 3 || g.Total() != cm.Total() {
			t.Errorf("dims/total mismatch: %dx%d %d", g.Width(), g.Depth(), g.Total())
		}
		for k := range truth {
			if g.Estimate(k) != cm.Estimate(k) {
				t.Fatalf("Estimate(%q) changed after decode", k)
			}
		}
		if err := g.Merge(cm); err != nil {
			t.Errorf("decoded sketch does not merge: %v", err)
		}
	}

	hdr := func(w, d, total uint64) []byte {
		b := []byte{'C', 'M', 1}
		b = binary.AppendUvarint(b, w)
		b = binary.AppendUvarint(b, d)
		return binary.AppendUvarint(b, total)
	}
	bad := map[string][]byte{
		"empty":                       nil,
		"bad magic":                   append([]byte("XX"), bin[2:]...),
		"bad version":                 append([]byte{'C', 'M', 2}, bin[3:]...),
		"zero width":                  hdr(0, 1, 0),
		"zero depth":                  append(hdr(1, 0, 0), 0),
		"width too big":               hdr(maxCMWidth+1, 1, 0),
		"depth too big":               hdr(1, maxCMDepth+1, 0),
		"too many cells (alloc bomb)": hdr(maxCMWidth, maxCMDepth, 0),
		"truncated cells":             append(hdr(4, 1, 0), 0, 0, 0),
		"trailing byte":               append(slices.Clone(bin), 0),
		"bad varint":                  append(hdr(1, 1, 0), 0xff),
	}
	for name, in := range bad {
		before := *cm
		if err := cm.UnmarshalBinary(in); err == nil {
			t.Errorf("%s: decoded without error", name)
		}
		if cm.width != before.width || cm.total != before.total {
			t.Errorf("%s: failed decode modified the sketch", name)
		}
	}
	for _, in := range []string{`123`, `"!!!"`, `"` + strings.Repeat("A", 8) + `"`} {
		var c CountMin
		if err := json.Unmarshal([]byte(in), &c); err == nil {
			t.Errorf("json %s decoded without error", in)
		}
	}
}

// ---- hyperloglog --------------------------------------------------------------

func TestHyperLogLogAccuracy(t *testing.T) {
	sizes := []int{0, 1, 2, 10, 100, 1_000, 10_000, 40_000, 100_000}
	if !testing.Short() {
		sizes = append(sizes, 500_000)
	}
	for _, n := range sizes {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			h := NewHyperLogLog()
			for i := 0; i < n; i++ {
				h.Add(fmt.Sprintf("visitor-%d", i))
			}
			got := float64(h.Estimate())
			tol := math.Max(1, 0.02*float64(n)) // ~2.5σ at precision 14
			t.Logf("n=%d estimate=%v error=%.3f%%", n, got, 100*(got-float64(n))/math.Max(1, float64(n)))
			if math.Abs(got-float64(n)) > tol {
				t.Errorf("Estimate = %v, want %d ± %v", got, n, tol)
			}
		})
	}
}

func TestHyperLogLogDuplicatesAndBytes(t *testing.T) {
	a, b := NewHyperLogLog(), NewHyperLogLog()
	for i := 0; i < 5000; i++ {
		k := fmt.Sprint("k", i)
		a.Add(k)
		b.AddBytes([]byte(k))
		b.Add(k) // duplicates never change a register
	}
	if !bytes.Equal(a.reg, b.reg) {
		t.Error("Add/AddBytes/duplicates disagree")
	}
	if a.Precision() != 14 {
		t.Errorf("Precision = %d", a.Precision())
	}
	var zero HyperLogLog // the zero value is usable
	if zero.Estimate() != 0 {
		t.Error("zero sketch should estimate 0")
	}
	zero.Add("x")
	if zero.Estimate() != 1 {
		t.Errorf("one key estimates %d", zero.Estimate())
	}
	zero.Reset()
	if zero.Estimate() != 0 {
		t.Error("Reset left registers")
	}
}

func TestHyperLogLogMerge(t *testing.T) {
	a, b, union := NewHyperLogLog(), NewHyperLogLog(), NewHyperLogLog()
	for i := 0; i < 60_000; i++ {
		a.Add(fmt.Sprint("u", i))
		union.Add(fmt.Sprint("u", i))
	}
	for i := 40_000; i < 100_000; i++ {
		b.Add(fmt.Sprint("u", i))
		union.Add(fmt.Sprint("u", i))
	}
	if err := a.Merge(b); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.reg, union.reg) {
		t.Error("merged registers differ from the union's")
	}
	if got := float64(a.Estimate()); math.Abs(got-100_000) > 2_000 {
		t.Errorf("merged estimate %v, want 100000 ± 2%%", got)
	}
	var empty HyperLogLog
	if err := empty.Merge(a); err != nil || !bytes.Equal(empty.reg, a.reg) {
		t.Error("merge into a zero sketch failed")
	}
	if err := a.Merge(nil); err != nil {
		t.Error(err)
	}
	if err := a.Merge(&HyperLogLog{}); err != nil || !bytes.Equal(a.reg, union.reg) {
		t.Error("merging an empty sketch changed registers")
	}
}

func TestHyperLogLogEncoding(t *testing.T) {
	for _, n := range []int{0, 3, 1000, 50_000} {
		h := NewHyperLogLog()
		for i := 0; i < n; i++ {
			h.Add(fmt.Sprint("e", i))
		}
		bin, err := h.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		wantSparse := n < 1000*4 // few registers set
		if sparse := bin[4] == 1; sparse != wantSparse {
			t.Errorf("n=%d: sparse=%v (len %d)", n, sparse, len(bin))
		}
		if n == 0 && len(bin) != 6 {
			t.Errorf("empty sketch encodes to %d bytes", len(bin))
		}
		var got HyperLogLog
		if err := got.UnmarshalBinary(bin); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !bytes.Equal(got.reg, h.reg) && !(n == 0 && got.Estimate() == 0) {
			t.Errorf("n=%d: registers differ after decode", n)
		}
		js, _ := json.Marshal(h)
		var gotJSON HyperLogLog
		if err := json.Unmarshal(js, &gotJSON); err != nil || gotJSON.Estimate() != h.Estimate() {
			t.Errorf("n=%d: json roundtrip: %v", n, err)
		}
	}

	dense := append([]byte{'H', 'L', 1, hllP, 0}, make([]byte, hllM)...)
	badReg := slices.Clone(dense)
	badReg[100] = hllMaxR + 1
	sparse := func(entries ...uint64) []byte { // n, then (delta, value) pairs
		b := []byte{'H', 'L', 1, hllP, 1}
		for _, e := range entries {
			b = binary.AppendUvarint(b, e)
		}
		return b
	}
	bad := map[string][]byte{
		"empty":             nil,
		"bad magic":         []byte("XL\x01\x0e\x00"),
		"bad version":       []byte("HL\x02\x0e\x00"),
		"wrong precision":   []byte("HL\x01\x0c\x01\x00"),
		"unknown encoding":  []byte("HL\x01\x0e\x07"),
		"dense truncated":   dense[:100],
		"dense bad reg":     badReg,
		"dense trailing":    append(slices.Clone(dense), 1),
		"sparse idx range":  sparse(1, hllM, 1),
		"sparse dup idx":    sparse(2, 5, 1, 0, 2),
		"sparse zero value": sparse(1, 5, 0),
		"sparse big value":  sparse(1, 5, hllMaxR+1),
		"sparse n too big":  sparse(hllM + 1),
		"sparse truncated":  sparse(3, 1, 1),
		"sparse trailing":   append(sparse(1, 1, 1), 9),
	}
	for name, in := range bad {
		h := NewHyperLogLog()
		h.Add("keep")
		if err := h.UnmarshalBinary(in); err == nil {
			t.Errorf("%s: decoded without error", name)
		}
		if h.Estimate() != 1 {
			t.Errorf("%s: failed decode modified the sketch", name)
		}
	}
}

// ---- topk ---------------------------------------------------------------------

// heavyStream mixes heavy hitters (with fixed shares) into uniform noise.
func heavyStream(seed uint64, n int, heavy map[string]float64) ([]string, map[string]uint64) {
	rng := rand.New(rand.NewPCG(seed, 7))
	keys := make([]string, 0, n)
	truth := map[string]uint64{}
	names := make([]string, 0, len(heavy))
	for k := range heavy {
		names = append(names, k)
	}
	slices.Sort(names)
	for i := 0; i < n; i++ {
		r := rng.Float64()
		k := ""
		for _, h := range names {
			if r < heavy[h] {
				k = h
				break
			}
			r -= heavy[h]
		}
		if k == "" {
			k = fmt.Sprintf("noise-%d", rng.IntN(100_000))
		}
		keys = append(keys, k)
		truth[k]++
	}
	return keys, truth
}

func checkTopKBounds(t *testing.T, tk *TopK, truth map[string]uint64) {
	t.Helper()
	var n uint64
	for _, c := range truth {
		n += c
	}
	present := map[string]bool{}
	for _, it := range tk.Top() {
		present[it.Key] = true
		if it.Count < truth[it.Key] || it.Count-it.Err > truth[it.Key] {
			t.Errorf("%s: count %d err %d does not bound true %d", it.Key, it.Count, it.Err, truth[it.Key])
		}
	}
	for k, c := range truth { // space-saving guarantee
		if c > n/uint64(tk.K()) && !present[k] {
			t.Errorf("%s (count %d > N/k = %d) missing", k, c, n/uint64(tk.K()))
		}
	}
}

func TestTopKHeavyHitters(t *testing.T) {
	heavy := map[string]float64{}
	for i := 0; i < 10; i++ {
		heavy[fmt.Sprint("heavy-", i)] = 0.02 + float64(i)*0.005 // 2%..6.5%
	}
	keys, truth := heavyStream(11, 200_000, heavy)
	tk := NewTopK(64)
	for _, k := range keys {
		tk.Add(k, 1)
	}
	if tk.Total() != uint64(len(keys)) || tk.Len() != 64 {
		t.Fatalf("Total %d Len %d", tk.Total(), tk.Len())
	}
	checkTopKBounds(t, tk, truth)
	top := tk.Top()[:10]
	for i, it := range top {
		if heavy[it.Key] == 0 {
			t.Errorf("top[%d] = %q is not a heavy hitter", i, it.Key)
		}
	}
	if top[0].Key != "heavy-9" {
		t.Errorf("top[0] = %q, want heavy-9", top[0].Key)
	}
}

func TestTopKMerge(t *testing.T) {
	heavy := map[string]float64{"a": 0.05, "b": 0.04, "c": 0.03}
	k1, t1 := heavyStream(21, 50_000, heavy)
	k2, t2 := heavyStream(22, 50_000, map[string]float64{"a": 0.01, "c": 0.08, "d": 0.05})
	x, y := NewTopK(32), NewTopK(32)
	for _, k := range k1 {
		x.Add(k, 1)
	}
	for _, k := range k2 {
		y.Add(k, 1)
	}
	if err := x.Merge(y); err != nil {
		t.Fatal(err)
	}
	truth := map[string]uint64{}
	for k, c := range t1 {
		truth[k] += c
	}
	for k, c := range t2 {
		truth[k] += c
	}
	if x.Total() != 100_000 {
		t.Errorf("Total = %d", x.Total())
	}
	checkTopKBounds(t, x, truth)
	var got []string
	for _, it := range x.Top()[:4] {
		got = append(got, it.Key)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("merged top 4 = %v", got)
	}
}

func TestTopKMergeExactWhenNotFull(t *testing.T) {
	x, y := NewTopK(10), NewTopK(10)
	x.Add("a", 3)
	x.Add("b", 1)
	y.Add("a", 2)
	y.Add("c", 5)
	if err := x.Merge(y); err != nil {
		t.Fatal(err)
	}
	want := []Item{{Key: "a", Count: 5}, {Key: "c", Count: 5}, {Key: "b", Count: 1}}
	if got := x.Top(); !slices.Equal(got, want) {
		t.Errorf("Top = %v, want %v", got, want)
	}
	if err := x.Merge(x); err != nil { // self-merge doubles
		t.Fatal(err)
	}
	if got := x.Top(); got[0].Count != 10 || x.Total() != 22 {
		t.Errorf("self-merge: %v total %d", got, x.Total())
	}
	if err := x.Merge(nil); err != nil {
		t.Error(err)
	}
	small := NewTopK(2) // receiver keeps its k
	if err := small.Merge(x); err != nil || small.Len() != 2 || small.K() != 2 {
		t.Errorf("merge into smaller k: len %d", small.Len())
	}
}

func TestTopKBasics(t *testing.T) {
	tk := NewTopK(3)
	for _, k := range []string{"b", "a", "c", "b", "a", "z"} {
		tk.Add(k, 1)
	}
	tk.Add("ignored", 0)
	// z replaced the minimum: c (count 1, largest key among count-1 entries)
	want := []Item{{Key: "a", Count: 2}, {Key: "b", Count: 2}, {Key: "z", Count: 2, Err: 1}}
	if got := tk.Top(); !slices.Equal(got, want) {
		t.Errorf("Top = %v, want %v", got, want)
	}
	long := strings.Repeat("x", maxTopKKeyLen+100)
	tk.Add(long, 10)
	if got := tk.Top()[0].Key; len(got) != maxTopKKeyLen {
		t.Errorf("long key kept %d bytes", len(got))
	}
	if NewTopK(0).K() != 1 || NewTopK(1<<30).K() != maxTopK {
		t.Error("k not clamped")
	}
	var zero TopK
	zero.Add("a", 1)
	zero.Add("b", 2)
	if got := zero.Top(); len(got) != 1 || got[0].Key != "b" {
		t.Errorf("zero TopK: %v", got)
	}
	tk.Reset()
	if tk.Len() != 0 || tk.Total() != 0 {
		t.Error("Reset left entries")
	}
	var nilTK *TopK
	nilTK.Add("a", 1)
	if nilTK.Top() != nil {
		t.Error("nil TopK should have no items")
	}
}

func TestTopKEncoding(t *testing.T) {
	tk := NewTopK(16)
	keys, _ := zipfStream(31, 10_000, 1_000)
	for _, k := range keys {
		tk.Add(k, 1)
	}
	bin, _ := tk.MarshalBinary()
	var got TopK
	if err := got.UnmarshalBinary(bin); err != nil {
		t.Fatal(err)
	}
	js, _ := json.Marshal(tk)
	var gotJSON TopK
	if err := json.Unmarshal(js, &gotJSON); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*TopK{&got, &gotJSON} {
		if !slices.Equal(g.Top(), tk.Top()) || g.K() != 16 || g.Total() != tk.Total() {
			t.Errorf("roundtrip mismatch: %v", g.Top())
		}
		g.Add("new", 1<<40) // decoded sketches stay usable
		if g.Top()[0].Key != "new" {
			t.Error("decoded heap broken")
		}
	}
	var empty TopK
	if js, _ := json.Marshal(&empty); string(js) != `{"k":1,"total":0,"items":[]}` {
		t.Errorf("empty json = %s", js)
	}

	item := func(key string, count, err uint64) []byte {
		b := binary.AppendUvarint(nil, uint64(len(key)))
		b = append(b, key...)
		b = binary.AppendUvarint(b, count)
		return binary.AppendUvarint(b, err)
	}
	enc := func(k, total, n uint64, items ...[]byte) []byte {
		b := []byte{'T', 'K', 1}
		b = binary.AppendUvarint(b, k)
		b = binary.AppendUvarint(b, total)
		b = binary.AppendUvarint(b, n)
		for _, it := range items {
			b = append(b, it...)
		}
		return b
	}
	bad := map[string][]byte{
		"empty":        nil,
		"bad magic":    []byte("XK\x01"),
		"k zero":       enc(0, 0, 0),
		"k too big":    enc(maxTopK+1, 0, 0),
		"n > k":        enc(1, 2, 2, item("a", 1, 0), item("b", 1, 0)),
		"dup key":      enc(4, 2, 2, item("a", 1, 0), item("a", 1, 0)),
		"err > count":  enc(4, 1, 1, item("a", 1, 2)),
		"zero count":   enc(4, 0, 1, item("a", 0, 0)),
		"key too long": enc(4, 1, 1, item(strings.Repeat("k", maxTopKKeyLen+1), 1, 0)),
		"truncated":    enc(4, 1, 1, item("abc", 1, 0)[:3]),
		"trailing":     append(enc(4, 1, 1, item("a", 1, 0)), 0),
		"n bomb":       enc(maxTopK, 0, maxTopK),
	}
	for name, in := range bad {
		before := tk.Top()
		if err := tk.UnmarshalBinary(in); err == nil {
			t.Errorf("%s: decoded without error", name)
		}
		if !slices.Equal(tk.Top(), before) {
			t.Errorf("%s: failed decode modified the sketch", name)
		}
	}
	for _, in := range []string{`[]`, `{"k":0,"items":[]}`, `{"k":1,"items":[{"key":"a","count":1},{"key":"b","count":1}]}`,
		`{"k":2,"items":[{"key":"a","count":1,"err":2}]}`} {
		var x TopK
		if err := json.Unmarshal([]byte(in), &x); err == nil {
			t.Errorf("json %s decoded without error", in)
		}
	}
}

// ---- fuzzing: decoders never panic and re-encode stably ---------------------------

func fuzzRoundTrip[T any, P interface {
	*T
	MarshalBinary() ([]byte, error)
	UnmarshalBinary([]byte) error
}](t *testing.T, data []byte) {
	var a T
	if err := P(&a).UnmarshalBinary(data); err != nil {
		return
	}
	enc, err := P(&a).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var b T
	if err := P(&b).UnmarshalBinary(enc); err != nil {
		t.Fatalf("re-encoding does not decode: %v", err)
	}
	enc2, _ := P(&b).MarshalBinary()
	if !bytes.Equal(enc, enc2) {
		t.Fatal("encoding not stable")
	}
}

func FuzzCountMinDecode(f *testing.F) {
	cm := NewCountMin(8, 2)
	cm.Add("a", 3)
	b, _ := cm.MarshalBinary()
	f.Add(b)
	f.Add([]byte("CM\x01\x01\x01\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) { fuzzRoundTrip[CountMin](t, data) })
}

func FuzzHyperLogLogDecode(f *testing.F) {
	h := NewHyperLogLog()
	h.Add("a")
	b, _ := h.MarshalBinary()
	f.Add(b)
	f.Add([]byte("HL\x01\x0e\x01\x02\x00\x05\x03\x07"))
	f.Fuzz(func(t *testing.T, data []byte) { fuzzRoundTrip[HyperLogLog](t, data) })
}

func FuzzTopKDecode(f *testing.F) {
	tk := NewTopK(4)
	tk.Add("a", 2)
	tk.Add("b", 1)
	b, _ := tk.MarshalBinary()
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) { fuzzRoundTrip[TopK](t, data) })
}
