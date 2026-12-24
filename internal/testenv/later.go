package testenv

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// LaterSetting is the zone setting of a LaterBuild that this build does not
// know, as an edge reports it.
const LaterSetting = "zones[].settings.x_test_setting"

// LaterBuild makes a control plane of this build look like one of a later
// build to the edges whose source it wraps: they get its configs with a zone
// setting this build does not know and with requirements it does not meet,
// under the digest and the signature that the later build would have given
// them. TXT records named "later" stand for the settings, so that a test
// changes them with ordinary writes, which roll out like any other:
//
//	later  TXT  x_test_setting   LaterSetting in this zone
//	later  TXT  requires=<name>  a name in this zone's Requires
//
// An edge without it runs the control plane's own configs, as an edge of the
// later build would: nothing is unknown to it and nothing is missing.
type LaterBuild struct {
	// Key signs the configs; nil leaves them unsigned.
	Key ed25519.PrivateKey

	mu sync.Mutex
	// compiled maps the digest of a later build's config to that of the
	// config it was made from.
	compiled map[string]string
}

// Wrap returns src with the later build's configs. Install it as an edge's
// source with edge.Options.Source, in Tune.
func (l *LaterBuild) Wrap(src configsync.Source) configsync.Source { return laterSource{src, l} }

type laterSource struct {
	configsync.Source
	l *LaterBuild
}

func (s laterSource) Next(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
	c, err := s.Source.Next(ctx, have)
	if err != nil || c == nil {
		return c, err
	}
	out, err := s.l.config(c)
	if err != nil { // the edge reports it, as for any config it cannot decode
		return nil, &configsync.RejectError{Version: configsync.Version{Epoch: c.Epoch, Rev: c.Rev}, Err: err}
	}
	return out, nil
}

// Report names the applied config by the digest the control plane here knows
// it by.
func (s laterSource) Report(ctx context.Context, st configsync.Status) error {
	s.l.mu.Lock()
	if d, ok := s.l.compiled[st.AppliedDigest]; ok {
		st.AppliedDigest = d
	}
	s.l.mu.Unlock()
	return s.Source.Report(ctx, st)
}

// Flush and LastContact pass on what the edge asks of an HTTP source.
func (s laterSource) Flush(ctx context.Context) error {
	if f, ok := s.Source.(configsync.Flusher); ok {
		return f.Flush(ctx)
	}
	return nil
}

func (s laterSource) LastContact() time.Time {
	if cr, ok := s.Source.(configsync.ContactReporter); ok {
		return cr.LastContact()
	}
	return time.Now()
}

// config returns c as the later build would have written it and this build
// decodes it; c itself if no zone has a "later" record.
func (l *LaterBuild) config(c *edgeconfig.Config) (*edgeconfig.Config, error) {
	full := *c
	full.Zones = slices.Clone(c.Zones)
	var with []string // IDs of the zones with the setting
	later := false
	for i := range full.Zones {
		z := &full.Zones[i]
		for _, rec := range z.Records {
			f := strings.Fields(rec) // name ttl IN TXT "value"
			if len(f) != 5 || f[0] != "later."+z.Name+"." || f[3] != "TXT" {
				continue
			}
			later = true
			value := strings.Trim(f[4], `"`)
			if name, ok := strings.CutPrefix(value, "requires="); ok {
				z.Requires = append(z.Requires, name)
			} else if value == "x_test_setting" {
				with = append(with, z.ID)
			} else {
				return nil, fmt.Errorf("testenv: unknown setting in the record %s", rec)
			}
		}
	}
	if !later {
		return c, nil
	}
	encode := func(c edgeconfig.Config) ([]byte, error) {
		var buf bytes.Buffer
		if err := edgeconfig.Encode(&buf, &c); err != nil {
			return nil, err
		}
		b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		for _, id := range with {
			zone, settings := []byte(`{"id":"`+id+`","name":`), []byte(`"settings":{`)
			at := bytes.Index(b, zone)
			in := bytes.Index(b[max(at, 0):], settings)
			if at < 0 || in < 0 {
				return nil, fmt.Errorf("testenv: no settings of zone %s in the encoded config", id)
			}
			b = slices.Insert(b, at+in+len(settings), []byte(`"x_test_setting":true,`)...)
		}
		return b, nil
	}
	bare := full
	bare.Rev, bare.Digest, bare.Generated, bare.Signatures = 0, "", time.Time{}, nil
	b, err := encode(bare)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	full.Digest, full.Signatures = hex.EncodeToString(sum[:]), nil
	if b, err = encode(full); err != nil {
		return nil, err
	}
	out, err := edgeconfig.Decode(bytes.NewReader(b))
	if err == nil && l.Key != nil {
		err = edgeconfig.Sign(out, l.Key)
	}
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.compiled == nil {
		l.compiled = map[string]string{}
	}
	l.compiled[out.Digest] = c.Digest
	return out, nil
}
