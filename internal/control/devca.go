package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Dev CA parameters.
const (
	devCAItemID     = "devca"
	devCACommonName = "Platform Dev CA"
	devCAValidity   = 10 * 365 * 24 * time.Hour
)

// devCAData is the JSON stored in the "devca" system item.
type devCAData struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

// EnsureDevCA loads the dev CA from the store, generating and persisting a
// new one (valid for ten years) on first use, and registers it as the
// "devca" issuer. Concurrent first calls agree on one CA.
func (s *Service) EnsureDevCA(ctx context.Context) (*certs.DevCA, error) {
	data, err := s.loadDevCA(ctx)
	if errors.Is(err, store.ErrNotFound) {
		data, err = s.createDevCA(ctx)
	}
	if err != nil {
		return nil, err
	}
	ca, err := certs.NewDevCA([]byte(data.CertPEM), []byte(data.KeyPEM), 0)
	if err != nil {
		return nil, fmt.Errorf("control: dev CA: %w", err)
	}
	s.RegisterIssuer(ca)
	return ca, nil
}

// DevCACertPEM returns the PEM certificate of the dev CA issuer that
// EnsureDevCA registered, or nil when the dev CA is not enabled. The
// certificate is public (clients that trust dev certificates need it, e.g.
// curl --cacert); its key never leaves the store. GET /api/v1/dev_ca serves
// it.
func (s *Service) DevCACertPEM() []byte {
	ca, ok := s.issuer(devCAIssuerName).(*certs.DevCA)
	if !ok || ca == nil {
		return nil
	}
	return ca.CertPEM()
}

// devCAIssuerName is the name the dev CA issuer registers under
// (certs.DevCA.Name).
const devCAIssuerName = "devca"

// loadDevCA reads the stored dev CA; store.ErrNotFound if there is none.
func (s *Service) loadDevCA(ctx context.Context) (devCAData, error) {
	var data devCAData
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		data, err = readDevCA(tx)
		return err
	})
	return data, err
}

// createDevCA generates a CA and stores it, unless another caller stored
// one first, in which case that one is returned.
func (s *Service) createDevCA(ctx context.Context) (devCAData, error) {
	certPEM, keyPEM, err := certs.GenerateCA(devCACommonName, devCAValidity)
	if err != nil {
		return devCAData{}, err
	}
	data := devCAData{CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
	raw, err := json.Marshal(data)
	if err != nil {
		return devCAData{}, err
	}
	created := false
	_, err = s.store.Update(ctx, func(tx store.Tx) error {
		existing, err := readDevCA(tx)
		switch {
		case err == nil:
			data, created = existing, false
			return nil
		case !errors.Is(err, store.ErrNotFound):
			return err
		}
		created = true
		return store.Create(tx, model.KindSystem, &model.SystemItem{Meta: model.Meta{ID: devCAItemID}, Data: raw})
	})
	if err != nil {
		return devCAData{}, err
	}
	if created {
		s.log.Info("generated a new dev CA")
	}
	return data, nil
}

// readDevCA reads and decodes the dev CA system item.
func readDevCA(tx store.Tx) (devCAData, error) {
	item, err := store.Get[*model.SystemItem](tx, model.KindSystem, devCAItemID)
	if err != nil {
		return devCAData{}, err
	}
	var data devCAData
	if err := json.Unmarshal(item.Data, &data); err != nil {
		return devCAData{}, fmt.Errorf("control: decode dev CA: %w", err)
	}
	return data, nil
}
