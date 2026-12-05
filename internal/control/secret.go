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

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// The platform secret is 32 random bytes created once per store and kept
// as a system item. The compiler derives each zone's challenge-clearance
// key from it (compile.ChallengeKey), so every edge signs and accepts the
// same clearance cookies while the secret itself never leaves the control
// plane: it is not published, logged or returned by any API.

const (
	platformSecretItemID = "platform_secret"
	platformSecretLen    = 32
	// clientSecretLen is the number of random bytes in service token and
	// tunnel secrets (shown once, base64url without padding).
	clientSecretLen = 32
)

// platformSecret caches the platform secret once it has been read or
// created.
type platformSecret struct {
	mu  sync.Mutex
	key []byte
}

// platformSecretData is the stored form.
type platformSecretData struct {
	Secret string `json:"secret"` // base64 (std encoding)
}

// platformSecret returns the platform secret, creating and storing it if
// the store has none. The result must not be modified.
func (s *Service) platformSecret(ctx context.Context) ([]byte, error) {
	s.secret.mu.Lock()
	defer s.secret.mu.Unlock()
	if s.secret.key != nil {
		return s.secret.key, nil
	}
	var fresh [platformSecretLen]byte
	if _, err := rand.Read(fresh[:]); err != nil {
		return nil, fmt.Errorf("control: generate platform secret: %w", err)
	}
	var key []byte
	created := false
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		k, err := readPlatformSecret(tx)
		switch {
		case err == nil:
			key, created = k, false
			return nil
		case !errors.Is(err, store.ErrNotFound):
			return err
		}
		raw, err := json.Marshal(platformSecretData{Secret: base64.StdEncoding.EncodeToString(fresh[:])})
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
	s.secret.key = key
	return key, nil
}

// readPlatformSecret reads and checks the stored platform secret.
func readPlatformSecret(tx store.Tx) ([]byte, error) {
	item, err := store.Get[*model.SystemItem](tx, model.KindSystem, platformSecretItemID)
	if err != nil {
		return nil, err
	}
	var data platformSecretData
	if err := json.Unmarshal(item.Data, &data); err != nil {
		return nil, fmt.Errorf("control: decode platform secret: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(data.Secret)
	if err != nil || len(key) != platformSecretLen {
		return nil, fmt.Errorf("control: the stored platform secret is not %d base64 bytes", platformSecretLen)
	}
	return key, nil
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
