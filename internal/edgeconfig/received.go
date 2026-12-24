package edgeconfig

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
)

const (
	// maxHeadSize bounds the part of an encoding before its content. The
	// longest one a build writes has less than 1 KiB.
	maxHeadSize = 4 << 10
	// maxSignaturesSize is the room for the signatures at the end of an
	// encoding: MaxSignatures of the largest standard algorithms (SLH-DSA,
	// 66 KiB each in base64) take about half of it.
	maxSignaturesSize = 1 << 20
)

// headForm matches the start of an encoding (encodedHead). The members after
// the schema are optional, so that a later schema is recognized whatever
// follows it.
var headForm = regexp.MustCompile(`^\{"schema":([0-9]+)(?:,"epoch":"(?:[^"\\]|\\.)*","rev":([0-9]+),"digest":"[0-9a-f]{64}","generated":("[^"\\]*"),)?`)

var errForm = errors.New("edgeconfig: decode: not in the form a control plane writes: schema, epoch, rev, digest and generated first, signatures last")

// VerifyReceived reads an encoding from r to its end and decides by p whether
// it may be decoded. It needs a few MiB of memory, whatever the encoding would
// take when decoded, so use it before Decode for input from a host that is not
// trusted. nil means that Decode returns nothing but the epoch, revision and
// content that a trusted key signed: only Generated and signatures by other
// keys can differ. p must have keys: without one, no config is accepted.
//
// digest is the config's digest if the content has it, else "". With a digest
// and an error the config is whole, but p does not accept its signatures; the
// error is the one Verify returns. An error of r is returned unchanged.
//
// Unlike Decode it accepts only the form that Encode writes, with nothing
// after it: other spellings of the same JSON have another digest.
func (p TrustPolicy) VerifyReceived(r io.Reader) (digest string, err error) {
	limited := &io.LimitedReader{R: r, N: MaxEncodedSize + 1}
	br := bufio.NewReaderSize(limited, 2*maxSignaturesSize)
	head, err := br.Peek(maxHeadSize)
	if err != nil && err != io.EOF {
		return "", err
	}
	m := headForm.FindSubmatch(head)
	if m == nil {
		return "", errForm
	}
	if n, err := strconv.Atoi(string(m[1])); err != nil || n < MinSchema || n > SchemaVersion {
		return "", &SchemaError{Got: n}
	}
	var c Config // without its content
	if m[2] == nil || json.Unmarshal(append(bytes.Clone(m[0][:len(m[0])-1]), '}'), &c) != nil {
		return "", errForm
	}
	if err := CheckEpoch(c.Epoch); err != nil {
		return "", err
	}
	// The head can be spelled in one way only: keep compares it as well.
	if !bytes.Equal(m[0], encodedHead(c.Schema, c.Epoch, m[2], []byte(`"`+c.Digest+`"`), m[3])) {
		return "", errForm
	}
	_, _ = br.Discard(len(m[0]))

	// Hash the content as keep does, but hold back the end, which has the
	// signatures.
	h := sha256.New()
	h.Write(encodedHead(c.Schema, c.Epoch, []byte("0"), []byte(`""`), zeroTimeJSON))
	b, err := br.Peek(2 * maxSignaturesSize)
	for ; err == nil; b, err = br.Peek(2 * maxSignaturesSize) {
		h.Write(b[:maxSignaturesSize])
		_, _ = br.Discard(maxSignaturesSize)
	}
	if err != io.EOF {
		return "", err
	}
	if limited.N == 0 {
		return "", fmt.Errorf("edgeconfig: decode: larger than %d MiB", MaxEncodedSize>>20)
	}
	b, ok := bytes.CutSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("}"))
	if !ok {
		return "", errors.New("edgeconfig: decode: cut short, or followed by something else")
	}
	// Only the last place can be the signatures: no string holds this text
	// unescaped, and no signature has a member of this name. Trying others
	// would let a hostile answer cost much time. A wrong split has a wrong
	// digest.
	const member = `,"signatures":`
	if i := bytes.LastIndex(b, []byte(member+"[")); i >= 0 {
		array := b[i+len(member):]
		var count []struct{}                  // its elements take no memory
		var sigs [MaxSignatures + 1]Signature // elements beyond it are not kept
		if json.Unmarshal(array, &count) == nil && json.Unmarshal(array, &sigs) == nil {
			b = b[:i]
			c.Signatures = sigs[:min(len(count), len(sigs))]
		}
	}
	h.Write(b)
	h.Write(encodedTail(nil))
	if d := hex.EncodeToString(h.Sum(nil)); d != c.Digest {
		return "", fmt.Errorf("%w (have %s, computed %s)", ErrDigestMismatch, c.Digest, d)
	}
	_, err = verifySignatures(&c, p.Keys, p.Required, "required")
	return c.Digest, err
}
