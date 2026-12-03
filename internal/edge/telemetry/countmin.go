package telemetry

import (
	"encoding/binary"
	"fmt"
	"math"
)

const (
	maxCMWidth = 1 << 20
	maxCMDepth = 16
	maxCMCells = 1 << 20 // 8 MiB of counters
)

// CountMin is a count-min sketch: Estimate never underestimates, and with
// width w = ceil(e/ε) and depth d = ceil(ln(1/δ)) it overestimates by more
// than ε·Total() with probability at most δ. It is not safe for concurrent
// use. Sketches with equal dimensions merge exactly (cell-wise sums).
type CountMin struct {
	width, depth int
	total        uint64
	cells        []uint64 // depth rows of width counters, row-major
}

// NewCountMin returns a sketch of the given dimensions, clamped to
// [1, 2^20] columns, [1, 16] rows and 2^20 cells in total.
func NewCountMin(width, depth int) *CountMin {
	depth = min(max(depth, 1), maxCMDepth)
	width = min(max(width, 1), maxCMWidth, maxCMCells/depth)
	return &CountMin{width: width, depth: depth, cells: make([]uint64, width*depth)}
}

// NewCountMinWithError sizes a sketch for error ε·Total() with probability
// 1-δ. Out-of-range arguments are clamped (ε to [1e-6, 1], δ to [1e-9, 0.5]).
func NewCountMinWithError(epsilon, delta float64) *CountMin {
	if !(epsilon >= 1e-6) { // also catches NaN
		epsilon = 1e-6
	}
	if !(delta >= 1e-9) {
		delta = 1e-9
	}
	epsilon, delta = math.Min(epsilon, 1), math.Min(delta, 0.5)
	w := int(math.Ceil(math.E / epsilon))
	d := int(math.Ceil(math.Log(1 / delta)))
	return NewCountMin(w, d)
}

// Width returns the number of columns.
func (c *CountMin) Width() int { return c.width }

// Depth returns the number of rows.
func (c *CountMin) Depth() int { return c.depth }

// Total returns the sum of all added counts (saturating).
func (c *CountMin) Total() uint64 { return c.total }

// index returns the column of row i for hash h (Kirsch–Mitzenmacher double
// hashing: two 64-bit hashes generate all rows).
func (c *CountMin) index(h, h2 uint64, i int) int {
	return int((h + uint64(i)*h2) % uint64(c.width))
}

func cmHashes(key string) (uint64, uint64) {
	h := hashString(key)
	return h, mix64(h^0x9e3779b97f4a7c15) | 1
}

// Add adds n occurrences of key. Counters saturate instead of wrapping.
func (c *CountMin) Add(key string, n uint64) {
	if c == nil || n == 0 || len(c.cells) == 0 {
		return
	}
	h, h2 := cmHashes(key)
	for i := 0; i < c.depth; i++ {
		p := i*c.width + c.index(h, h2, i)
		c.cells[p] = satAdd(c.cells[p], n)
	}
	c.total = satAdd(c.total, n)
}

// Estimate returns an upper bound of key's count.
func (c *CountMin) Estimate(key string) uint64 {
	if c == nil || len(c.cells) == 0 {
		return 0
	}
	h, h2 := cmHashes(key)
	est := ^uint64(0)
	for i := 0; i < c.depth; i++ {
		est = min(est, c.cells[i*c.width+c.index(h, h2, i)])
	}
	return est
}

// Merge adds o into c. Both must have the same dimensions.
func (c *CountMin) Merge(o *CountMin) error {
	if o == nil {
		return nil
	}
	if c.width != o.width || c.depth != o.depth {
		return fmt.Errorf("telemetry: count-min dimensions differ (%dx%d vs %dx%d)", c.width, c.depth, o.width, o.depth)
	}
	for i := range c.cells {
		c.cells[i] = satAdd(c.cells[i], o.cells[i])
	}
	c.total = satAdd(c.total, o.total)
	return nil
}

// Reset clears all counts.
func (c *CountMin) Reset() {
	clear(c.cells)
	c.total = 0
}

// MarshalBinary encodes the sketch (version 1):
//
//	"CM" 0x01 | uvarint width | uvarint depth | uvarint total | width·depth × uvarint cell
func (c *CountMin) MarshalBinary() ([]byte, error) {
	b := make([]byte, 0, 3+3*binary.MaxVarintLen64+len(c.cells))
	b = append(b, 'C', 'M', 1)
	b = binary.AppendUvarint(b, uint64(c.width))
	b = binary.AppendUvarint(b, uint64(c.depth))
	b = binary.AppendUvarint(b, c.total)
	for _, v := range c.cells {
		b = binary.AppendUvarint(b, v)
	}
	return b, nil
}

// UnmarshalBinary decodes a MarshalBinary encoding, replacing c. Malformed
// or oversized input returns an error and leaves c unchanged.
func (c *CountMin) UnmarshalBinary(data []byte) error {
	d := decoder{b: data}
	d.header("CM", 1)
	w, dep, total := d.uvarint(), d.uvarint(), d.uvarint()
	if d.err != nil || w < 1 || w > maxCMWidth || dep < 1 || dep > maxCMDepth || w*dep > maxCMCells {
		return errCorrupt
	}
	n := int(w * dep)
	if len(d.b) < n { // every cell takes at least one byte: no allocation bombs
		return errCorrupt
	}
	cells := make([]uint64, n)
	for i := range cells {
		cells[i] = d.uvarint()
	}
	if err := d.done(); err != nil {
		return err
	}
	c.width, c.depth, c.total, c.cells = int(w), int(dep), total, cells
	return nil
}

// MarshalJSON encodes the sketch as a JSON string holding the base64 of
// MarshalBinary.
func (c *CountMin) MarshalJSON() ([]byte, error) { return marshalBase64JSON(c.MarshalBinary()) }

// UnmarshalJSON decodes MarshalJSON output.
func (c *CountMin) UnmarshalJSON(data []byte) error {
	b, err := unmarshalBase64JSON(data)
	if err != nil {
		return errCorrupt
	}
	return c.UnmarshalBinary(b)
}
