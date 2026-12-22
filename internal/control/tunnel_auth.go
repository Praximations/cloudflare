package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Tunnel credentials: the authentication mode, the secret with the grace of
// its last rotation, and the registered connector keys. No change is ever
// refused because a connector still uses what it revokes; the warnings of
// a change (TunnelChange.Warnings) count those connections.

// ErrTunnelGraceActive refuses a rotation with a grace while the secret
// before the last rotation is still valid: at most two secrets of a tunnel
// are valid at any time.
var ErrTunnelGraceActive = errors.New("a previous tunnel secret is still valid")

// Kinds of TunnelWarning.
const (
	WarnTunnelPreviousSecretValid = "previous_secret_valid"  // the secret before the last rotation still authenticates
	WarnTunnelGraceOldEdges       = "grace_old_edges"        // edges of older releases refuse it already
	WarnTunnelKeyAuthOldEdges     = "key_auth_old_edges"     // edges of older releases know no keys
	WarnTunnelNoKeys              = "no_keys"                // auth key without a usable key: nothing attaches
	WarnTunnelKeysUnused          = "keys_unused"            // keys are registered and auth is secret
	WarnTunnelKeyNotPublished     = "key_not_published"      // a stored key that cannot be read
	WarnTunnelConnectionsCut      = "connections_cut"        // the change revokes what live connections use
	WarnTunnelSecretStillValid    = "secret_still_valid"     // a key was deleted, the secret still authenticates
	WarnTunnelEdgesPending        = "edges_pending"          // live edges do not run the last change yet
	WarnTunnelGraceTooShort       = "grace_too_short"        // edges get the rotation after its grace, or are not known to get it before
	WarnTunnelConnsIncomplete     = "connections_incomplete" // the control plane started: not every edge has reported yet
	WarnTunnelKeySignsConfigs     = "key_signs_configs"      // a registered key is one of this control plane's config signing keys
)

// TunnelWarning is a consequence of a tunnel's authentication settings, or
// of a change of them, worth attention.
type TunnelWarning struct {
	Kind    string `json:"kind"`  // WarnTunnel...
	Field   string `json:"field"` // e.g. "auth"
	Message string `json:"message"`
}

// TunnelStatus is a tunnel as GET shows it: without its secrets' digests
// and its keys' PEM, with what its connections use.
type TunnelStatus struct {
	*model.Tunnel
	// Connections is what the live edges reported: nil when none of them has
	// one, nor lags behind. Just after the control plane started, edges that
	// have not reported yet are missing (WarnTunnelConnsIncomplete).
	Connections *TunnelConnections `json:"connections,omitempty"`
	Warnings    []TunnelWarning    `json:"warnings,omitempty"`
}

// TunnelChange is the result of a change of a tunnel's credentials.
type TunnelChange struct {
	Tunnel *model.Tunnel // as API responses show it
	// Secret is the connector secret the change issued ("" when it issued
	// none). It is not stored and cannot be shown again.
	Secret   string
	Rev      model.Rev // 0: there was nothing to change
	Warnings []TunnelWarning
}

type requestIDKey struct{}

// WithRequestID returns ctx carrying the ID of the API request (the
// X-Request-ID and request_id of its audit entries) that a call serves, for
// the log lines of changes whose audit entry does not say what changed
// (request bodies are not audited).
func WithRequestID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, requestIDKey{}, id)
}

// logTunnel logs a change of tunnel id.
func (s *Service) logTunnel(ctx context.Context, msg, id string, args ...any) {
	args = append([]any{"tunnel_id", id}, args...)
	if rid, _ := ctx.Value(requestIDKey{}).(string); rid != "" {
		args = append(args, "request_id", rid)
	}
	s.log.Info(msg, args...)
}

// tunnelEdit is a change of a tunnel under way.
type tunnelEdit struct {
	*model.Tunnel             // the stored tunnel, to change
	before        tunnelEdges // what the edges made of it before the change
	now           time.Time
	rev           model.Rev // the revision the change gets
}

// changeTunnel applies change to tunnel id in one transaction and returns
// it as API responses show it. change returns false when there is nothing
// to change. version is the expected version (0 = unconditional).
func (s *Service) changeTunnel(ctx context.Context, id string, version uint64, change func(e *tunnelEdit) (bool, error)) (*TunnelChange, error) {
	var (
		t       *model.Tunnel
		now     time.Time
		changed bool
	)
	rev, err := s.store.Update(ctx, func(tx store.Tx) (err error) {
		if t, err = store.Get[*model.Tunnel](tx, model.KindTunnel, id); err != nil {
			return err
		}
		if err := checkVersion(version, t.Version); err != nil {
			return err
		}
		now = s.now()
		damaged := t.Validate() != nil
		if changed, err = change(&tunnelEdit{t, s.tunnelEdges(t), now, tx.Rev()}); err != nil || !changed {
			return err
		}
		t.Normalize()
		// A damaged record must not keep a credential from being revoked.
		if err := t.Validate(); err != nil && !damaged {
			return err
		}
		return store.Update(tx, model.KindTunnel, t)
	})
	if err != nil {
		return nil, err
	}
	out := &TunnelChange{Tunnel: t.View(now), Warnings: s.tunnelWarnings(t, s.tunnelEdges(t), now)}
	if changed {
		out.Rev = rev
	}
	return out, nil
}

// RotateTunnelSecretGrace replaces the connector secret of tunnel id. The
// secret it replaces stays valid for grace (0: it is revoked at once, and
// so is the one before it if its grace was running). It refuses a grace
// while another runs (ErrTunnelGraceActive), and a tunnel on auth "key",
// which has no secret.
func (s *Service) RotateTunnelSecretGrace(ctx context.Context, id string, version uint64, grace time.Duration) (*TunnelChange, error) {
	if grace != 0 && (grace < time.Second || grace > model.MaxTunnelSecretGrace) {
		return nil, model.Invalid("grace", "must be 0s (the previous secret is revoked at once) or between 1s and %s", hours(model.MaxTunnelSecretGrace))
	}
	secret, err := newClientSecret()
	if err != nil {
		return nil, err
	}
	var cut []TunnelWarning
	out, err := s.changeTunnel(ctx, id, version, func(t *tunnelEdit) (bool, error) {
		if t.AuthMode() == model.TunnelAuthKey {
			return false, model.Invalid("auth", "auth is %q: the tunnel has no secret", model.TunnelAuthKey)
		}
		if grace > 0 && t.InGrace(t.now) {
			return false, fmt.Errorf("%w until %s: end it first (POST /api/v1/tunnels/%s/end_secret_grace), or rotate with grace 0s, which revokes both. "+
				"Either cuts off the connectors that still use the previous secret, and so does the end of the grace. If the current secret was lost, move them to a key first: "+
				"register it (POST /api/v1/tunnels/%[3]s/keys), set auth to %[4]s, wait until GET /api/v1/tunnels/%[3]s shows no pending_edges, and restart them with it",
				ErrTunnelGraceActive, stamp(t.PreviousSecretExpiresAt), id, model.TunnelAuthSecretOrKey)
		}
		t.DropPreviousSecret()
		cut = nil
		if grace > 0 {
			t.PreviousSecretSHA256, t.PreviousSecretExpiresAt, t.PreviousSecretRev = t.SecretSHA256, t.now.Add(grace).UTC().Truncate(time.Second), t.rev
		} else {
			cut = t.before.cutSecret(t.before.Secret+t.before.SecretPrevious, "the revoked secret")
		}
		t.SecretSHA256 = sha256Hex(secret)
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	out.Secret, out.Warnings = secret, append(cut, out.Warnings...)
	args := []any{"grace", grace.String()}
	if grace > 0 {
		args = append(args, "previous_secret_expires_at", stamp(out.Tunnel.PreviousSecretExpiresAt))
	}
	s.logTunnel(ctx, "tunnel secret rotated", id, args...)
	return out, nil
}

// EndTunnelSecretGrace revokes the secret that the last rotation of tunnel
// id replaced, before its grace ends. Without one it changes nothing.
func (s *Service) EndTunnelSecretGrace(ctx context.Context, id string, version uint64) (*TunnelChange, error) {
	var cut []TunnelWarning
	out, err := s.changeTunnel(ctx, id, version, func(t *tunnelEdit) (bool, error) {
		if t.PreviousSecretSHA256 == "" {
			return false, nil
		}
		cut = t.before.cutSecret(t.before.SecretPrevious, "the previous secret")
		t.DropPreviousSecret()
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	out.Warnings = append(cut, out.Warnings...)
	if out.Rev != 0 {
		s.logTunnel(ctx, "tunnel secret grace ended", id)
	}
	return out, nil
}

// SetTunnelAuth sets what the connectors of tunnel id authenticate with
// (model.TunnelAuth...). Setting "key" needs a registered key and erases
// the tunnel's secrets, so leaving it issues a new one
// (TunnelChange.Secret).
func (s *Service) SetTunnelAuth(ctx context.Context, id string, version uint64, auth string) (*TunnelChange, error) {
	switch auth {
	case model.TunnelAuthSecret, model.TunnelAuthSecretOrKey, model.TunnelAuthKey:
	default:
		return nil, model.Invalid("auth", "must be %q, %q or %q", model.TunnelAuthSecret, model.TunnelAuthSecretOrKey, model.TunnelAuthKey)
	}
	fresh, err := newClientSecret()
	if err != nil {
		return nil, err
	}
	var (
		from, secret string
		cut          []TunnelWarning
	)
	out, err := s.changeTunnel(ctx, id, version, func(t *tunnelEdit) (bool, error) {
		from, secret, cut = t.AuthMode(), "", nil
		if from == auth {
			return false, nil
		}
		switch {
		case auth == model.TunnelAuthKey:
			if usableKeys(t.Tunnel) == 0 {
				return false, model.Invalid("auth", "no usable key is registered: register the connectors' public keys first (POST /api/v1/tunnels/%s/keys)", id)
			}
			t.SecretSHA256 = model.NoTunnelSecret
			t.DropPreviousSecret()
			cut = t.before.cutSecret(t.before.Secret+t.before.SecretPrevious, "a secret of the tunnel")
		case from == model.TunnelAuthKey:
			secret = fresh
			t.SecretSHA256 = sha256Hex(secret)
		}
		if auth == model.TunnelAuthSecret {
			cut = t.before.cutKey("a key", "a key", "auth accepts keys again")
		}
		t.Auth = auth
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	out.Secret, out.Warnings = secret, append(cut, out.Warnings...)
	if out.Rev != 0 {
		s.logTunnel(ctx, "tunnel auth changed", id, "from", from, "to", auth)
	}
	return out, nil
}

// ListTunnelKeys returns the public keys registered on tunnel id, sorted by
// ID.
func (s *Service) ListTunnelKeys(ctx context.Context, id string) ([]model.TunnelKey, error) {
	var out []model.TunnelKey
	err := s.store.View(ctx, func(tx store.Tx) error {
		t, err := store.Get[*model.Tunnel](tx, model.KindTunnel, id)
		if err == nil {
			out = slices.Clone(t.Keys)
		}
		return err
	})
	return out, err
}

// GetTunnelKey returns the public key keyID registered on tunnel id.
func (s *Service) GetTunnelKey(ctx context.Context, id, keyID string) (*model.TunnelKey, error) {
	keys, err := s.ListTunnelKeys(ctx, id)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		if keys[i].ID == keyID {
			return &keys[i], nil
		}
	}
	return nil, tunnelKeyNotFound(id, keyID)
}

func tunnelKeyNotFound(id, keyID string) error {
	return fmt.Errorf("%w: tunnel %s has no key %q", store.ErrNotFound, id, keyID)
}

// AddTunnelKey registers a connector's public key (PEM "PUBLIC KEY") on
// tunnel id, in any mode: keys may be registered before auth uses them. It
// returns the key as stored.
func (s *Service) AddTunnelKey(ctx context.Context, id string, version uint64, publicKeyPEM string) (*model.TunnelKey, *TunnelChange, error) {
	key, err := s.newTunnelKey(publicKeyPEM)
	if err != nil {
		return nil, nil, err
	}
	out, err := s.changeTunnel(ctx, id, version, func(t *tunnelEdit) (bool, error) {
		if t.Key(key.ID) != nil {
			return false, fmt.Errorf("%w: key %s is registered on tunnel %s", store.ErrExists, key.ID, id)
		}
		if len(t.Keys) >= model.MaxTunnelKeys {
			return false, model.Invalid("keys", "the tunnel has %d keys (the limit): delete one that is no longer used", model.MaxTunnelKeys)
		}
		key.CreatedAt = t.now.UTC().Truncate(time.Second)
		t.Keys = append(t.Keys, *key)
		return true, nil
	})
	if err != nil {
		return nil, nil, err
	}
	s.logTunnel(ctx, "tunnel key added", id, "key_id", key.ID, "alg", key.Alg, "fingerprint", key.Fingerprint)
	return key, out, nil
}

// newTunnelKey checks a public key someone wants to register.
func (s *Service) newTunnelKey(publicKeyPEM string) (*model.TunnelKey, error) {
	const field = "public_key_pem"
	if len(publicKeyPEM) > model.MaxTunnelKeyPEM {
		return nil, model.Invalid(field, "at most %d bytes", model.MaxTunnelKeyPEM)
	}
	pub, err := edgeconfig.ParseTunnelKeyPEM([]byte(publicKeyPEM))
	if err != nil {
		return nil, model.Invalid(field, "%v", err)
	}
	entry, err := edgeconfig.NewTunnelKey(pub)
	if err != nil {
		return nil, model.Invalid(field, "%v", err)
	}
	if slices.Contains(s.signer.keyIDs(), entry.ID) {
		return nil, model.Invalid(field, "key %s signs this control plane's configs: give the connector a key of its own (platform keygen -purpose connector)", entry.ID)
	}
	fingerprint, err := edgeconfig.PublicKeyFingerprint(pub.Alg, pub.Pub)
	if err != nil {
		return nil, model.Invalid(field, "%v", err)
	}
	normal, err := edgeconfig.EncodeTunnelKeyPEM(pub)
	if err != nil {
		return nil, model.Invalid(field, "%v", err)
	}
	return &model.TunnelKey{ID: entry.ID, Alg: entry.Alg, Fingerprint: fingerprint, PublicKeyPEM: string(normal)}, nil
}

// DeleteTunnelKey removes key keyID from tunnel id: connections that
// authenticated with it are detached. It is never refused, not even for
// the last key of a tunnel on auth "key".
func (s *Service) DeleteTunnelKey(ctx context.Context, id, keyID string, version uint64) (*TunnelChange, error) {
	var cut []TunnelWarning
	out, err := s.changeTunnel(ctx, id, version, func(t *tunnelEdit) (bool, error) {
		n := len(t.Keys)
		t.Keys = slices.DeleteFunc(slices.Clone(t.Keys), func(k model.TunnelKey) bool { return k.ID == keyID })
		if len(t.Keys) == n {
			return false, tunnelKeyNotFound(id, keyID)
		}
		cut = nil
		if t.AuthMode() != model.TunnelAuthSecret {
			what := "the deleted key"
			if n > 1 {
				what = fmt.Sprintf("one of the %d keys the tunnel had (edges do not report which)", n)
			}
			cut = t.before.cutKey(what, "the deleted key", "that key is registered again")
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if out.Tunnel.AuthMode() == model.TunnelAuthSecretOrKey {
		cut = append(cut, TunnelWarning{WarnTunnelSecretStillValid, "auth",
			"whoever holds the tunnel's secret still attaches a connector with it alone, without a key: to cut off a host, rotate the secret with grace 0s as well, or set auth to key"})
	}
	out.Warnings = append(cut, out.Warnings...)
	s.logTunnel(ctx, "tunnel key deleted", id, "key_id", keyID)
	return out, nil
}

// TunnelStatus returns tunnel id with its connections by credential and its
// warnings.
func (s *Service) TunnelStatus(ctx context.Context, id string) (*TunnelStatus, error) {
	var t *model.Tunnel
	if err := s.store.View(ctx, func(tx store.Tx) (err error) {
		t, err = store.Get[*model.Tunnel](tx, model.KindTunnel, id)
		return err
	}); err != nil {
		return nil, err
	}
	now, e := s.now(), s.tunnelEdges(t)
	return &TunnelStatus{Tunnel: t.View(now), Connections: e.connections(), Warnings: s.tunnelWarnings(t, e, now)}, nil
}

// usableKeys counts t's keys that edges are given.
func usableKeys(t *model.Tunnel) int {
	n := 0
	for _, k := range t.Keys {
		if _, err := compile.TunnelKeyEntry(k); err == nil {
			n++
		}
	}
	return n
}

// tunnelWarnings returns the warnings of the stored tunnel t at now, of
// which the live edges report e.
func (s *Service) tunnelWarnings(t *model.Tunnel, e tunnelEdges, now time.Time) []TunnelWarning {
	var out []TunnelWarning
	add := func(kind, field, format string, args ...any) {
		out = append(out, TunnelWarning{Kind: kind, Field: field, Message: fmt.Sprintf(format, args...)})
	}
	if t.InGrace(now) {
		in := ""
		if n := e.SecretPrevious; n > 0 {
			in = fmt.Sprintf(" (%s used it at the edges' last reports)", plural(n, "live connection"))
		}
		end := stamp(t.PreviousSecretExpiresAt)
		add(WarnTunnelPreviousSecretValid, "previous_secret_expires_at",
			"the previous secret still authenticates connectors until %s%s; if it may have leaked, revoke it now: POST /api/v1/tunnels/%s/end_secret_grace, or rotate with {\"grace\":\"0s\"}", end, in, t.ID)
		add(WarnTunnelGraceOldEdges, "previous_secret_expires_at",
			"edges of releases without rotation graces refuse the previous secret at once; the others accept it until %s", end)
	}
	signing := s.signer.keyIDs()
	for _, k := range t.Keys {
		if slices.Contains(signing, k.ID) {
			add(WarnTunnelKeySignsConfigs, "keys["+k.ID+"]", "the connector key %s also signs this control plane's configs: whoever has the connector's key file can sign configs for every edge. Give the connector a key of its own (platform keygen -purpose connector), delete this one here, and replace the config signing key", k.ID)
		}
		if _, err := compile.TunnelKeyEntry(k); err != nil {
			add(WarnTunnelKeyNotPublished, "keys["+k.ID+"]", "the stored key cannot be read, so edges do not get it (%v): delete it and register the connector's key again", err)
		}
	}
	switch t.AuthMode() {
	case model.TunnelAuthSecret:
		if len(t.Keys) > 0 {
			add(WarnTunnelKeysUnused, "auth", "auth is %q: registered keys are not used until it is %q or %q", model.TunnelAuthSecret, model.TunnelAuthSecretOrKey, model.TunnelAuthKey)
		}
	case model.TunnelAuthSecretOrKey:
		add(WarnTunnelKeyAuthOldEdges, "auth", "edges of releases without key authentication accept the tunnel's secret alone: a connector that has only a key cannot attach there")
	case model.TunnelAuthKey:
		if usableKeys(t) == 0 {
			add(WarnTunnelNoKeys, "keys", "auth is %q and no usable key is registered: no connector can attach", model.TunnelAuthKey)
		}
		add(WarnTunnelKeyAuthOldEdges, "auth", "edges of releases without key authentication refuse every connector of this tunnel: upgrade every edge first")
	}
	return append(out, s.edgeWarnings(t, e, now)...)
}

// stamp is t as the API writes times.
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// hours formats a whole number of hours.
func hours(d time.Duration) string { return fmt.Sprintf("%dh", d/time.Hour) }
