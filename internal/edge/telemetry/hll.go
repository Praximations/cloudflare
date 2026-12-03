package telemetry

import (
	"encoding/binary"
	"math"
	"math/bits"
)

const (
	hllP    = 14
	hllM    = 1 << hllP
	hllQ    = 64 - hllP // hash bits left for the rank
	hllMaxR = hllQ + 1  // largest register value
)

// HyperLogLog estimates the number of distinct keys with precision 14
// (16384 one-byte registers, standard error ≈ 0.81%). It uses 64-bit hashes
// and Ertl's improved estimator, which is unbiased from tiny to very large
// cardinalities without empirical correction tables. It is not safe for
// concurrent use. Merge is exact: the merged sketch equals the sketch of the
// union of both inputs. The zero value is an empty sketch.
type HyperLogLog struct {
	reg []uint8 // hllM registers, allocated on first Add
}

// NewHyperLogLog returns an empty sketch.
func NewHyperLogLog() *HyperLogLog { return &HyperLogLog{reg: make([]uint8, hllM)} }

// Precision returns the sketch precision (14).
func (h *HyperLogLog) Precision() int { return hllP }

// Add adds key.
func (h *HyperLogLog) Add(key string) { h.AddHash(hashString(key)) }

// AddBytes adds key.
func (h *HyperLogLog) AddBytes(key []byte) { h.AddHash(hashBytes(key)) }

// AddHash adds a key by its 64-bit hash. Use only hashes that are uniformly
// distributed; Add and AddBytes are the normal entry points.
func (h *HyperLogLog) AddHash(x uint64) {
	if h.reg == nil {
		h.reg = make([]uint8, hllM)
	}
	idx := x >> hllQ
	r := uint8(min(bits.LeadingZeros64(x<<hllP), hllQ) + 1)
	if r > h.reg[idx] {
		h.reg[idx] = r
	}
}

// Merge folds o into h (register-wise maximum).
func (h *HyperLogLog) Merge(o *HyperLogLog) error {
	if o == nil || o.reg == nil {
		return nil
	}
	if h.reg == nil {
		h.reg = make([]uint8, hllM)
	}
	for i, r := range o.reg {
		if r > h.reg[i] {
			h.reg[i] = r
		}
	}
	return nil
}

// Reset empties the sketch.
func (h *HyperLogLog) Reset() { clear(h.reg) }

// Estimate returns the estimated number of distinct keys added.
func (h *HyperLogLog) Estimate() uint64 {
	if h == nil || h.reg == nil {
		return 0
	}
	var c [hllMaxR + 1]int // register value histogram
	for _, r := range h.reg {
		c[r]++
	}
	if c[0] == hllM {
		return 0
	}
	const m = float64(hllM)
	z := m * hllTau(1-float64(c[hllMaxR])/m)
	for k := hllQ; k >= 1; k-- {
		z = 0.5 * (z + float64(c[k]))
	}
	z += m * hllSigma(float64(c[0])/m)
	est := m * m / (2 * math.Ln2 * z) // α∞ = 1/(2 ln 2)
	if math.IsNaN(est) || est < 0 {
		return 0
	}
	if est >= math.MaxUint64 {
		return math.MaxUint64
	}
	return uint64(math.Round(est))
}

// hllSigma and hllTau are the series from Ertl, "New cardinality estimation
// algorithms for HyperLogLog sketches" (2017), Algorithm 6.
func hllSigma(x float64) float64 {
	if x == 1 {
		return math.Inf(1)
	}
	y, z := 1.0, x
	for i := 0; i < 1000; i++ { // converges in < 64 steps; the bound is defensive
		x *= x
		zPrev := z
		z += x * y
		y += y
		if z == zPrev {
			break
		}
	}
	return z
}

func hllTau(x float64) float64 {
	if x == 0 || x == 1 {
		return 0
	}
	y, z := 1.0, 1-x
	for i := 0; i < 1000; i++ {
		x = math.Sqrt(x)
		zPrev := z
		y *= 0.5
		z -= (1 - x) * (1 - x) * y
		if z == zPrev {
			break
		}
	}
	return z / 3
}

// MarshalBinary encodes the sketch (version 1):
//
//	"HL" 0x01 | precision byte | 0x00 | 2^p register bytes           (dense)
//	"HL" 0x01 | precision byte | 0x01 | uvarint n | n × (uvarint index delta, register byte)   (sparse)
//
// Sparse is used while fewer than a quarter of the registers are set, so a
// sketch of a few visitors costs a few bytes.
func (h *HyperLogLog) MarshalBinary() ([]byte, error) {
	nonzero := 0
	for _, r := range h.reg {
		if r != 0 {
			nonzero++
		}
	}
	if nonzero < hllM/4 {
		b := make([]byte, 0, 5+binary.MaxVarintLen32+nonzero*3)
		b = append(b, 'H', 'L', 1, hllP, 1)
		b = binary.AppendUvarint(b, uint64(nonzero))
		prev := 0
		for i, r := range h.reg {
			if r == 0 {
				continue
			}
			b = binary.AppendUvarint(b, uint64(i-prev))
			b = append(b, r)
			prev = i
		}
		return b, nil
	}
	b := make([]byte, 0, 5+hllM)
	b = append(b, 'H', 'L', 1, hllP, 0)
	return append(b, h.reg...), nil
}

// UnmarshalBinary decodes a MarshalBinary encoding, replacing h. Malformed
// input returns an error and leaves h unchanged.
func (h *HyperLogLog) UnmarshalBinary(data []byte) error {
	d := decoder{b: data}
	d.header("HL", 1)
	p, enc := d.byte(), d.byte()
	if d.err != nil || p != hllP {
		return errCorrupt
	}
	reg := make([]uint8, hllM)
	switch enc {
	case 0:
		copy(reg, d.bytes(hllM))
		for _, r := range reg {
			if r > hllMaxR {
				return errCorrupt
			}
		}
	case 1:
		n := d.uvarint()
		if n > hllM || n > uint64(len(d.b))/2 {
			return errCorrupt
		}
		idx := uint64(0)
		for i := uint64(0); i < n; i++ {
			delta := d.uvarint()
			if i > 0 && delta == 0 {
				return errCorrupt // indices strictly increase
			}
			idx += delta
			r := d.byte()
			if d.err != nil || idx >= hllM || r == 0 || r > hllMaxR {
				return errCorrupt
			}
			reg[idx] = r
		}
	default:
		return errCorrupt
	}
	if err := d.done(); err != nil {
		return err
	}
	h.reg = reg
	return nil
}

// MarshalJSON encodes the sketch as a JSON string holding the base64 of
// MarshalBinary.
func (h *HyperLogLog) MarshalJSON() ([]byte, error) { return marshalBase64JSON(h.MarshalBinary()) }

// UnmarshalJSON decodes MarshalJSON output.
func (h *HyperLogLog) UnmarshalJSON(data []byte) error {
	b, err := unmarshalBase64JSON(data)
	if err != nil {
		return errCorrupt
	}
	return h.UnmarshalBinary(b)
}
