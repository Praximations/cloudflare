package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// The platform secret is 32 random bytes created once per store and kept
// as a system item. The compiler derives each zone's challenge-clearance
// key from it (compile.ChallengeKey), so every edge signs and accepts the
// same clearance cookies while the secret itself never leaves the control
// plane: it is not published, logged or returned by any API.
//
// A rotation (secret_rotation.go) keeps its state in the same item. Its
// member "secret" is always the secret edges sign with, which is all a
// control plane built before rotation support reads (it ignores the other
// members), so it keeps compiling valid configs from a document in any
// phase.

const (
	platformSecretItemID = "platform_secret"
	platformSecretLen    = 32
	// clientSecretLen is the number of random bytes in service token and
	// tunnel secrets (shown once, base64url without padding).
	clientSecretLen = 32
)

// platformSecret serializes the creation of the platform secret. It
// caches nothing: a rotation replaces the secret.
type platformSecret struct {
	mu sync.Mutex
}

// platformSecretData is the stored form (the system item's data). Only
// Secret existed before rotation support; the other members are omitted
// when empty, so a store that never rotated keeps the former document.
type platformSecretData struct {
	// Secret is the secret edges sign with (base64, std encoding).
	Secret string `json:"secret"`
	// SecretSince is when Secret became the signing secret: its creation,
	// or the phase change of the rotation that made it current. Documents
	// written before rotation support lack it; readers then use the
	// item's created_at.
	SecretSince time.Time `json:"secret_since,omitzero"`
	// NextSecret is the secret a rotation in phase accept introduces
	// (edges accept its keys); PreviousSecret is the one a rotation in
	// phase sign retires (edges still accept its keys). Base64.
	NextSecret     string `json:"next_secret,omitempty"`
	PreviousSecret string `json:"previous_secret,omitempty"`
	// Rotation is the rotation in progress; absent when none.
	Rotation *secretRotation `json:"rotation,omitempty"`
	// LastRotation is the most recent finished rotation (completed or
	// aborted).
	LastRotation *RotationRecord `json:"last_rotation,omitempty"`
	// LastCompleted is the most recent completed rotation when LastRotation
	// is a later, aborted one: edges may still accept the key it retired.
	LastCompleted *RotationRecord `json:"last_completed,omitempty"`
}

// lastCompleted returns the most recent completed rotation, or nil.
func (d *platformSecretData) lastCompleted() *RotationRecord {
	if l := d.LastRotation; l != nil && !l.CompletedAt.IsZero() {
		return l
	}
	return d.LastCompleted
}

// secretRotationFormat is the format of the rotation member this build
// reads and writes. A document of another format is not used: its
// configs carry the signing secret only (as a build without rotation
// support compiles them) and the rotation does not advance.
const secretRotationFormat = 1

// Rotation phases.
const (
	rotationPhaseAccept = "accept"
	rotationPhaseSign   = "sign"
)

// secretRotation is a rotation in progress. It holds no secret.
type secretRotation struct {
	Format     int       `json:"format"`
	ID         string    `json:"id"`
	Phase      string    `json:"phase"`
	StartedAt  time.Time `json:"started_at"`
	PhaseSince time.Time `json:"phase_since"`
	// PhaseRev is the revision that began the phase: the configs that
	// must reach every live edge before the next phase.
	PhaseRev uint64 `json:"phase_rev"`
	// SettledAt is since when phase sign's settled revision has been in
	// place on every live edge; RetireAt when the previous secret retires
	// (SettledAt plus the retire grace). Both are cleared when an edge
	// falls back to an older config before that.
	SettledAt time.Time `json:"settled_at,omitzero"`
	RetireAt  time.Time `json:"retire_at,omitzero"`
	// FellBackAt is when that first happened in this rotation.
	FellBackAt time.Time `json:"fell_back_at,omitzero"`
}

// RotationRecord describes a finished platform secret rotation.
type RotationRecord struct {
	ID          string    `json:"id"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at,omitzero"` // the previous secret retired
	AbortedAt   time.Time `json:"aborted_at,omitzero"`   // aborted in phase accept
	// Rev is the revision that ended the rotation. An edge refuses the
	// retired (or, aborted, the never used) key once it runs it.
	Rev uint64 `json:"rev,omitempty"`
}

// secretDoc is the decoded platform secret item.
type secretDoc struct {
	item   *model.SystemItem
	data   platformSecretData // Rotation nil when unreadable
	secret []byte
	since  time.Time // SecretSince, or the item's creation
	// next or prev: the other secret of a readable rotation.
	next, prev []byte
	// unreadable says why the rotation members cannot be used ("" when
	// they can). Configs then carry the signing secret only, the rotation
	// does not advance and no other one starts (alarm
	// platform_secret_rotation_unreadable).
	unreadable string
}

// rotation returns the rotation in progress, or nil (also when unreadable).
func (d *secretDoc) rotation() *secretRotation {
	if d.unreadable != "" {
		return nil
	}
	return d.data.Rotation
}

// challengeSecrets returns the secret edges sign with and those whose keys
// they also accept.
func (d *secretDoc) challengeSecrets() (sign []byte, accept [][]byte) {
	r := d.rotation()
	switch {
	case r == nil:
		return d.secret, nil
	case r.Phase == rotationPhaseAccept:
		return d.secret, [][]byte{d.next}
	default:
		return d.secret, [][]byte{d.prev}
	}
}

// decodeSecret decodes a stored secret, or returns nil.
func decodeSecret(s string) []byte {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) != platformSecretLen {
		return nil
	}
	return key
}

// readSecretDoc reads the platform secret item. The member "secret" is
// checked strictly, as before rotation support: an invalid one is an
// error (the publish fails, ConfigStatus.LastError). The rotation members
// are read leniently: a document this build cannot use (another format,
// an unknown phase, inconsistent members) is returned with unreadable set.
func readSecretDoc(tx store.Tx) (*secretDoc, error) {
	item, err := store.Get[*model.SystemItem](tx, model.KindSystem, platformSecretItemID)
	if err != nil {
		return nil, err
	}
	var base struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(item.Data, &base); err != nil {
		return nil, fmt.Errorf("control: decode platform secret: %w", err)
	}
	d := &secretDoc{item: item, secret: decodeSecret(base.Secret)}
	if d.secret == nil {
		return nil, fmt.Errorf("control: the stored platform secret is not %d base64 bytes", platformSecretLen)
	}
	d.since = item.CreatedAt
	if err := json.Unmarshal(item.Data, &d.data); err != nil {
		d.data = platformSecretData{Secret: base.Secret}
		d.unreadable = "the rotation members do not decode"
		return d, nil
	}
	if !d.data.SecretSince.IsZero() {
		d.since = d.data.SecretSince
	}
	d.unreadable = d.checkRotation()
	return d, nil
}

// checkRotation returns why the rotation members cannot be used, or "".
func (d *secretDoc) checkRotation() string {
	r, data := d.data.Rotation, &d.data
	if r == nil {
		if data.NextSecret != "" || data.PreviousSecret != "" {
			return "a rotation secret is stored without a rotation"
		}
		return ""
	}
	if r.Format != secretRotationFormat {
		return fmt.Sprintf("rotation format %d is not supported by this build (it reads %d)", r.Format, secretRotationFormat)
	}
	if r.ID == "" || r.StartedAt.IsZero() || r.PhaseSince.IsZero() || r.PhaseRev == 0 {
		return "the rotation lacks its id, start, phase start or phase revision"
	}
	switch r.Phase {
	case rotationPhaseAccept:
		if d.next = decodeSecret(data.NextSecret); d.next == nil || data.PreviousSecret != "" {
			return "phase accept needs a next secret of 32 base64 bytes and no previous one"
		}
		if !r.SettledAt.IsZero() || !r.RetireAt.IsZero() || !r.FellBackAt.IsZero() {
			return "phase accept has a settle, retire or fall back time"
		}
	case rotationPhaseSign:
		if d.prev = decodeSecret(data.PreviousSecret); d.prev == nil || data.NextSecret != "" {
			return "phase sign needs a previous secret of 32 base64 bytes and no next one"
		}
		if r.SettledAt.IsZero() != r.RetireAt.IsZero() {
			return "phase sign has a settle time without a retire time, or the reverse"
		}
	default:
		return fmt.Sprintf("unknown rotation phase %q", truncate(r.Phase, 32))
	}
	if bytes.Equal(d.secret, d.next) || bytes.Equal(d.secret, d.prev) {
		return "the rotation's other secret equals the signing secret"
	}
	return ""
}

// writeSecretDoc stores data as the item of d, compare-and-swap on the
// version d was read at. Members of the stored document this build does
// not know are kept.
func writeSecretDoc(tx store.Tx, d *secretDoc, data platformSecretData) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(d.item.Data, &members); err != nil || members == nil {
		members = map[string]json.RawMessage{}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var known map[string]json.RawMessage
	if err := json.Unmarshal(raw, &known); err != nil {
		return err
	}
	for _, k := range []string{"secret", "secret_since", "next_secret", "previous_secret", "rotation", "last_rotation", "last_completed"} {
		if v, ok := known[k]; ok {
			members[k] = v
		} else {
			delete(members, k)
		}
	}
	if raw, err = json.Marshal(members); err != nil {
		return err
	}
	item := *d.item
	item.Data = raw
	return store.Update(tx, model.KindSystem, &item)
}

// platformSecret returns the current signing secret, creating and storing
// it if the store has none. The result must not be modified.
func (s *Service) platformSecret(ctx context.Context) ([]byte, error) {
	var key []byte
	err := s.store.View(ctx, func(tx store.Tx) error {
		d, err := readSecretDoc(tx)
		if err == nil {
			key = d.secret
		}
		return err
	})
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	s.secret.mu.Lock()
	defer s.secret.mu.Unlock()
	var fresh [platformSecretLen]byte
	if _, err := rand.Read(fresh[:]); err != nil {
		return nil, fmt.Errorf("control: generate platform secret: %w", err)
	}
	created := false
	_, err = s.store.Update(ctx, func(tx store.Tx) error {
		d, err := readSecretDoc(tx)
		switch {
		case err == nil:
			key, created = d.secret, false
			return nil
		case !errors.Is(err, store.ErrNotFound):
			return err
		}
		raw, err := json.Marshal(platformSecretData{Secret: base64.StdEncoding.EncodeToString(fresh[:]), SecretSince: s.now()})
		if err != nil {
			return err
		}
		key, created = bytes.Clone(fresh[:]), true
		return store.Create(tx, model.KindSystem, &model.SystemItem{Meta: model.Meta{ID: platformSecretItemID}, Data: raw})
	})
	if err != nil {
		return nil, err
	}
	if created {
		s.log.Info("generated the platform secret")
	}
	return key, nil
}

// readPlatformSecret reads and checks the stored signing secret.
func readPlatformSecret(tx store.Tx) ([]byte, error) {
	d, err := readSecretDoc(tx)
	if err != nil {
		return nil, err
	}
	return d.secret, nil
}

// loadSecretInput sets the challenge secrets of the revision tx reads
// (called inside the publisher's input View, so that each compiled
// revision is a function of that revision alone). found is false when the
// store has no secret yet; the publisher then creates it.
func (s *Service) loadSecretInput(tx store.Tx, in *compile.Input) (found bool, err error) {
	s.secrets.noteInput(uint64(tx.Rev()))
	d, err := readSecretDoc(tx)
	if errors.Is(err, store.ErrNotFound) {
		in.Platform.Secret, in.Platform.AcceptSecrets = nil, nil
		return false, nil
	}
	if err != nil {
		return false, err
	}
	in.Platform.Secret, in.Platform.AcceptSecrets = d.challengeSecrets()
	return true, nil
}

// newClientSecret returns a secret for a service token or tunnel: 32
// random bytes, base64url without padding. Only its SHA-256 is stored
// (sha256Hex).
func newClientSecret() (string, error) {
	var b [clientSecretLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("control: generate secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
