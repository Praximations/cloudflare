package telemetry

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
)

// Sketch hashing is part of the encoding contract: sketches built by
// different processes merge correctly only if they hash keys identically.
// Version 1 uses FNV-1a (64-bit) finalised with MurmurHash3's fmix64, which
// is fast, allocation-free and well distributed after the finaliser.

const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

func hashString(s string) uint64 {
	h := uint64(fnvOffset64)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= fnvPrime64
	}
	return mix64(h)
}

func hashBytes(b []byte) uint64 {
	h := uint64(fnvOffset64)
	for _, c := range b {
		h ^= uint64(c)
		h *= fnvPrime64
	}
	return mix64(h)
}

// mix64 is MurmurHash3's fmix64 finaliser (a bijection).
func mix64(h uint64) uint64 {
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}

// ---- shared encoding helpers ------------------------------------------------

// maxSketchEncoding bounds any encoded sketch accepted by a decoder.
const maxSketchEncoding = 16 << 20

var errCorrupt = errors.New("telemetry: corrupt sketch encoding")

// decoder reads the varint-based sketch encodings. Every read is bounds
// checked; the first failure sticks and all later reads return zero.
type decoder struct {
	b   []byte
	err error
}

func (d *decoder) fail() {
	if d.err == nil {
		d.err = errCorrupt
	}
}

func (d *decoder) byte() byte {
	if d.err != nil || len(d.b) < 1 {
		d.fail()
		return 0
	}
	c := d.b[0]
	d.b = d.b[1:]
	return c
}

func (d *decoder) uvarint() uint64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Uvarint(d.b)
	if n <= 0 {
		d.fail()
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *decoder) bytes(n uint64) []byte {
	if d.err != nil || n > uint64(len(d.b)) {
		d.fail()
		return nil
	}
	s := d.b[:n]
	d.b = d.b[n:]
	return s
}

// header checks the 2-byte magic and the version byte.
func (d *decoder) header(magic string, version byte) {
	if len(d.b) > maxSketchEncoding {
		d.fail()
		return
	}
	m := d.bytes(2)
	if d.err == nil && (string(m) != magic || d.byte() != version) {
		d.fail()
	}
}

// done fails if bytes remain (no trailing garbage).
func (d *decoder) done() error {
	if d.err == nil && len(d.b) != 0 {
		d.fail()
	}
	return d.err
}

// marshalBase64JSON encodes a binary encoding as a JSON string (base64).
func marshalBase64JSON(b []byte, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	return json.Marshal(base64.StdEncoding.EncodeToString(b))
}

// unmarshalBase64JSON decodes a JSON string holding a base64 encoding.
func unmarshalBase64JSON(data []byte) ([]byte, error) {
	if len(data) > maxSketchEncoding*4/3+16 {
		return nil, errCorrupt
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(s)
}

func satAdd(a, b uint64) uint64 {
	if s := a + b; s >= a {
		return s
	}
	return ^uint64(0)
}
