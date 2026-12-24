package edgeconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// Settings this build does not know.
//
// A control plane of a later release may send a config with settings this
// build has no field for. The digest covers them, so Decode checks it
// against the bytes it received, and the Config keeps those bytes: its
// digest and signatures stay valid, and Encode writes the settings back, so
// an edge's last-known-good file still holds them when a later build reads
// it. A setting that is not safe to ignore is announced in Zone.Requires or
// raises the schema (RequiredSchema).

// keptContent is what a Config keeps of the received bytes when they hold
// more than its fields.
type keptContent struct {
	// content is the config's members between "generated" and
	// "signatures", without white space.
	content []byte
	digest  string // the config's digest, which covers content
	// known is the digest of the fields this build knows, as decoded. While
	// they still have it, content says the same as the fields.
	known string
	// ignored are the settings this build does not know (IgnoredSettings).
	ignored []string
}

// ErrEditedConfig is returned (wrapped) by Encode and EncodeGzip for a
// config with settings this build does not know whose other settings were
// changed after Decode: neither the received content nor the fields are the
// whole config.
var ErrEditedConfig = errors.New("edgeconfig: a config with settings this build does not know was changed after it was decoded")

// NewerContent reports whether c holds content this build does not know: a
// build of a later release wrote it. Such a config can be verified, encoded
// and run, but not changed (Encode fails with ErrEditedConfig).
func (c *Config) NewerContent() bool { return c.kept != nil }

// IgnoredSettings returns the settings of c that this build does not know
// and ignores, as paths such as "zones[].settings.early_hints": sorted,
// each once, at most MaxIgnoredSettings. They are covered by c's digest and
// signatures. Extension lines, and members of their bodies (ext.go), are not
// listed.
func (c *Config) IgnoredSettings() []string {
	if c.kept == nil {
		return nil
	}
	return c.kept.ignored
}

// keep makes c, decoded from raw, keep the received content if c.Digest is
// the digest of exactly that content; known is the digest of c's fields.
//
// raw must have the form every build writes: schema, epoch, rev, digest and
// generated first, signatures last. The digest covers it with rev, digest
// and generated zero and signatures absent, like the digest of the fields,
// so nothing else in raw can differ from what was signed: a second or
// differently spelled member is part of the content.
func (c *Config) keep(raw []byte, known string) bool {
	buf := bytes.NewBuffer(make([]byte, 0, len(raw)))
	if json.Compact(buf, raw) != nil {
		return false
	}
	var env struct {
		Rev        json.RawMessage `json:"rev"`
		Digest     json.RawMessage `json:"digest"`
		Generated  json.RawMessage `json:"generated"`
		Signatures json.RawMessage `json:"signatures"`
	}
	b := buf.Bytes()
	if json.Unmarshal(b, &env) != nil {
		return false
	}
	b, ok := bytes.CutPrefix(b, encodedHead(c.Schema, c.Epoch, env.Rev, env.Digest, env.Generated))
	if !ok {
		return false
	}
	if b, ok = bytes.CutSuffix(b, encodedTail(env.Signatures)); !ok {
		return false
	}
	h := sha256.New()
	h.Write(encodedHead(c.Schema, c.Epoch, []byte("0"), []byte(`""`), zeroTimeJSON))
	h.Write(b)
	h.Write(encodedTail(nil))
	if hex.EncodeToString(h.Sum(nil)) != c.Digest {
		return false
	}
	c.kept = &keptContent{content: b, digest: c.Digest, known: known, ignored: UnknownSettings(buf.Bytes())}
	return true
}

// encode returns the encoding of c with its received content.
func (k *keptContent) encode(c *Config) ([]byte, error) {
	if knownDigest(c) != k.known {
		return nil, ErrEditedConfig
	}
	digest, err := json.Marshal(c.Digest)
	if err != nil {
		return nil, err
	}
	generated, err := json.Marshal(c.Generated)
	if err != nil {
		return nil, err
	}
	var sigs []byte
	if len(c.Signatures) > 0 {
		if sigs, err = json.Marshal(c.Signatures); err != nil {
			return nil, err
		}
	}
	head := encodedHead(c.Schema, c.Epoch, strconv.AppendUint(nil, c.Rev, 10), digest, generated)
	tail := encodedTail(sigs)
	out := make([]byte, 0, len(head)+len(k.content)+len(tail)+1)
	out = append(append(append(out, head...), k.content...), tail...)
	return append(out, '\n'), nil
}

// encodedHead returns how the encoding of a config starts, up to its
// content: the members of Config before Platform. nil if epoch cannot be
// encoded.
func encodedHead(schema int, epoch string, rev, digest, generated []byte) []byte {
	e, err := json.Marshal(epoch)
	if err != nil {
		return nil
	}
	b := strconv.AppendInt([]byte(`{"schema":`), int64(schema), 10)
	b = append(append(b, `,"epoch":`...), e...)
	b = append(append(b, `,"rev":`...), rev...)
	b = append(append(b, `,"digest":`...), digest...)
	b = append(append(b, `,"generated":`...), generated...)
	return append(b, ',')
}

// encodedTail returns how the encoding of a config ends, after its content.
func encodedTail(signatures []byte) []byte {
	if signatures == nil {
		return []byte("}")
	}
	return append(append([]byte(`,"signatures":`), signatures...), '}')
}

var zeroTimeJSON, _ = json.Marshal(time.Time{})
