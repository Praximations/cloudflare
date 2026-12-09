package configsync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// envelopePrefix bounds how much of a config's encoding is kept to read
// its envelope ("epoch" and "rev") after it failed to decode. Encode
// writes schema, epoch and rev first, within a few hundred bytes.
const envelopePrefix = 4 << 10

// Response headers of a served config (writeConfig): what the control
// plane says it served, for reporting a config that cannot be decoded.
const (
	HeaderConfigEpoch = "X-Config-Epoch"
	HeaderConfigRev   = "X-Config-Rev"
)

// prefixWriter keeps the first n bytes written to it.
type prefixWriter struct {
	buf []byte
	n   int
}

func (w *prefixWriter) Write(p []byte) (int, error) {
	if room := w.n - len(w.buf); room > 0 {
		w.buf = append(w.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// decodeEnvelope decodes a config from r with edgeconfig.Decode. On
// failure it also returns what the encoding's envelope says the config is
// (ok false when it cannot be read), from the first envelopePrefix bytes.
func decodeEnvelope(r io.Reader) (c *edgeconfig.Config, env Version, ok bool, err error) {
	pw := &prefixWriter{n: envelopePrefix}
	c, err = edgeconfig.Decode(io.TeeReader(r, pw))
	if err == nil {
		return c, Of(c), true, nil
	}
	env, ok = sniffVersion(pw.buf)
	return nil, env, ok, err
}

// sniffVersion reads the "epoch" and "rev" members of the JSON object
// prefix starts (keys matched case-insensitively, as encoding/json does),
// skipping other members, until both are found or prefix ends. ok reports
// that a rev was found. The epoch is bounded (boundEpoch).
func sniffVersion(prefix []byte) (Version, bool) {
	dec := json.NewDecoder(bytes.NewReader(prefix))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return Version{}, false
	}
	var v Version
	var epoch, rev bool
	for !(epoch && rev) && dec.More() {
		tok, err := dec.Token()
		key, isKey := tok.(string)
		if err != nil || !isKey {
			break
		}
		switch {
		case strings.EqualFold(key, "epoch"):
			err = dec.Decode(&v.Epoch)
			epoch = err == nil
		case strings.EqualFold(key, "rev"):
			err = dec.Decode(&v.Rev)
			rev = err == nil
		default:
			var skip json.RawMessage
			err = dec.Decode(&skip)
		}
		if err != nil {
			break // the prefix ends (or is not JSON) here
		}
	}
	if !rev {
		return Version{}, false
	}
	if !epoch {
		v.Epoch = ""
	}
	v.Epoch = boundEpoch(v.Epoch)
	return v, true
}

// headerVersion reads the version a server says it served from h
// (HeaderConfigEpoch, HeaderConfigRev); ok is false without a valid rev.
func headerVersion(h http.Header) (Version, bool) {
	rev, err := strconv.ParseUint(strings.TrimSpace(h.Get(HeaderConfigRev)), 10, 64)
	if err != nil {
		return Version{}, false
	}
	return Version{Epoch: boundEpoch(h.Get(HeaderConfigEpoch)), Rev: rev}, true
}

// boundEpoch returns epoch, or a bounded stand-in ("oversized:" or
// "invalid:" and a SHA-256 prefix of it, stable for the same epoch) for
// one edgeconfig.CheckEpoch refuses: an epoch from a config that could not
// be decoded is unverified input, and the hub refuses a status whose
// rejected epoch is too long (and JSON would turn invalid bytes into
// 3-byte U+FFFD).
func boundEpoch(epoch string) string {
	if edgeconfig.CheckEpoch(epoch) == nil {
		return epoch
	}
	sum := sha256.Sum256([]byte(epoch))
	prefix := "invalid:"
	if len(epoch) > edgeconfig.MaxEpochLen {
		prefix = "oversized:" // the edge's stand-in for an over-long epoch
	}
	return prefix + hex.EncodeToString(sum[:16])
}

// rejectError builds the *RejectError of a config that failed to decode:
// its envelope's version if known, else hdr's (nil hdr: none), else zero.
func rejectError(err error, env Version, envOK bool, hdr http.Header) *RejectError {
	v := env
	if !envOK {
		v = Version{}
		if hdr != nil {
			if hv, ok := headerVersion(hdr); ok {
				v = hv
			}
		}
	}
	return &RejectError{Version: v, Err: err}
}
