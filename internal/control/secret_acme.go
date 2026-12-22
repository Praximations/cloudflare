package control

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
)

// ACME account key rollover (certs/acme_rollover.go) as the API offers it,
// and the loop that resolves a pending account key left by an interrupted
// rollover. The loop runs apart from the rotation loop: its checks with the
// CA can take minutes, the rotation's steps must not wait for them.

const (
	// defaultACMEResolveTick is how often a pending account key is checked
	// with the CA.
	defaultACMEResolveTick = time.Minute
	// acmeResolveTimeout bounds one check.
	acmeResolveTimeout = 2 * time.Minute
)

// Errors of RolloverACMEAccountKey. They may be wrapped; test with
// errors.Is. ErrNotConfigured: no ACME issuer.
var (
	// ErrACMERolloverBusy: a rollover is running (HTTP 409
	// acme_rollover_in_progress).
	ErrACMERolloverBusy = errors.New("control: an ACME account key rollover is already running")
	// ErrACMERolloverUnavailable: the key cannot be rolled over (no key
	// file, a symbolic link, no account at the CA yet; HTTP 409
	// rollover_unavailable).
	ErrACMERolloverUnavailable = errors.New("control: ACME account key rollover is unavailable")
	// ErrACMERolloverUnresolved: the outcome is not known; the pending key
	// is kept and resolved with the CA (HTTP 503 acme_rollover_unresolved).
	ErrACMERolloverUnresolved = errors.New("control: the outcome of the ACME account key rollover is not known yet")
	// ErrACMERolloverRefused: the CA refused, or could not be asked;
	// nothing changed (HTTP 502 acme_ca_error).
	ErrACMERolloverRefused = errors.New("control: the ACME CA refused the account key rollover; nothing changed")
	// ErrACMEKeyChanged: the request expected another current key (HTTP
	// 409 acme_key_changed).
	ErrACMEKeyChanged = errors.New("control: the ACME account key is not the expected one")
)

// acmeAccountKeys is the account key part of the ACME issuer
// (*certs.ACMEIssuer).
type acmeAccountKeys interface {
	RolloverAccountKey(ctx context.Context, expectThumbprint string) (*certs.AccountRollover, error)
	ResolvePendingAccountKey(ctx context.Context) (pending bool, err error)
	AccountStatus() certs.AccountStatus
	AccountWarnings() []string
}

// acmeKeys returns the registered ACME issuer's account key operations,
// or nil.
func (s *Service) acmeKeys() acmeAccountKeys {
	k, _ := s.issuer("acme").(acmeAccountKeys)
	return k
}

// ACMERollover is the outcome of POST /api/v1/acme_account/rollover. It
// holds public facts only: no key, no key digest other than the RFC 7638
// thumbprints of public keys.
type ACMERollover struct {
	Outcome               string    `json:"outcome"` // "rolled_over"
	AccountURL            string    `json:"account_url"`
	KeyType               string    `json:"key_type"`
	KeyThumbprint         string    `json:"key_thumbprint"`
	PreviousKeyThumbprint string    `json:"previous_key_thumbprint"`
	At                    time.Time `json:"at"`
	Warnings              []string  `json:"warnings"`
}

// ACMEAccount is GET /api/v1/acme_account. It holds public facts only.
type ACMEAccount struct {
	// Configured: an ACME issuer is registered; the other members are
	// empty without one.
	Configured bool `json:"configured"`
	// AccountURL is the account's URL at the CA, "" until known (the first
	// issuance or rollover learns it).
	AccountURL    string `json:"account_url,omitempty"`
	KeyType       string `json:"key_type,omitempty"`
	KeyThumbprint string `json:"key_thumbprint,omitempty"`
	// RolloverAvailable: the key was loaded from a file
	// (-acme-account-key-file), which a rollover replaces.
	RolloverAvailable bool `json:"rollover_available"`
	// Pending: a rollover's outcome is not known yet; the pending key is
	// kept next to the key file and no account is registered meanwhile.
	Pending         bool       `json:"pending"`
	UnresolvedSince *time.Time `json:"unresolved_since,omitempty"`
	UnresolvedError string     `json:"unresolved_error,omitempty"`
	// LastRollover is this process's last completed rollover.
	LastRollover *ACMELastRollover `json:"last_rollover,omitempty"`
}

// ACMELastRollover is a completed rollover.
type ACMELastRollover struct {
	At                    time.Time `json:"at"`
	PreviousKeyThumbprint string    `json:"previous_key_thumbprint"`
}

// ACMEAccountStatus describes the ACME account.
func (s *Service) ACMEAccountStatus() ACMEAccount {
	k := s.acmeKeys()
	if k == nil {
		return ACMEAccount{}
	}
	st := k.AccountStatus()
	out := ACMEAccount{
		Configured: true, AccountURL: st.AccountURL, KeyType: st.KeyType, KeyThumbprint: st.KeyThumbprint,
		RolloverAvailable: st.KeyFile != "", Pending: st.Pending, UnresolvedError: st.Unresolved,
	}
	if !st.UnresolvedSince.IsZero() {
		t := st.UnresolvedSince.UTC()
		out.UnresolvedSince = &t
	}
	if r := st.LastRollover; r != nil {
		out.LastRollover = &ACMELastRollover{At: r.At.UTC(), PreviousKeyThumbprint: r.PreviousKeyThumbprint}
	}
	return out
}

// RolloverACMEAccountKey replaces the ACME account key. expectThumbprint,
// if not "", must be the current key's thumbprint (ErrACMEKeyChanged
// otherwise), which makes a retried request safe. Errors wrap
// ErrNotConfigured, ErrACMERolloverBusy, ErrACMERolloverUnavailable,
// ErrACMERolloverUnresolved, ErrACMERolloverRefused or ErrACMEKeyChanged,
// or are the context's.
func (s *Service) RolloverACMEAccountKey(ctx context.Context, expectThumbprint string) (*ACMERollover, error) {
	k := s.acmeKeys()
	if k == nil {
		return nil, fmt.Errorf("%w: no ACME issuer is configured (-acme-directory)", ErrNotConfigured)
	}
	r, err := k.RolloverAccountKey(ctx, expectThumbprint)
	if err != nil {
		return nil, mapACMEError(err)
	}
	return &ACMERollover{
		Outcome: "rolled_over", AccountURL: r.AccountURL, KeyType: r.KeyType, KeyThumbprint: r.KeyThumbprint,
		PreviousKeyThumbprint: r.PreviousKeyThumbprint, At: r.At.UTC(), Warnings: append([]string{}, r.Warnings...),
	}, nil
}

// acmeError keeps the issuer's message under a control sentinel.
type acmeError struct {
	kind error
	err  error
}

func (e *acmeError) Error() string { return e.err.Error() }

func (e *acmeError) Is(target error) bool { return target == e.kind }

func (e *acmeError) Unwrap() error { return e.err }

// mapACMEError maps the issuer's rollover errors to control sentinels.
func mapACMEError(err error) error {
	var refusedErr *certs.RolloverRefusedError
	var changed *certs.KeyChangedError
	switch {
	case errors.Is(err, certs.ErrRolloverBusy):
		return &acmeError{ErrACMERolloverBusy, err}
	case errors.Is(err, certs.ErrRolloverUnavailable):
		return &acmeError{ErrACMERolloverUnavailable, err}
	case errors.Is(err, certs.ErrRolloverUnresolved):
		return &acmeError{ErrACMERolloverUnresolved, err}
	case errors.As(err, &changed):
		return &acmeError{ErrACMEKeyChanged, err}
	case errors.As(err, &refusedErr):
		return &acmeError{ErrACMERolloverRefused, err}
	}
	return err
}

// runACMEAccount resolves a pending ACME account key (an interrupted or
// ambiguous rollover) until ctx ends: at start, then every acmeTick while
// one is pending. Issuances check it too, but only when one is due.
func (s *Service) runACMEAccount(ctx context.Context) {
	t := time.NewTicker(s.secrets.acmeTick)
	defer t.Stop()
	for {
		if k := s.acmeKeys(); k != nil && k.AccountStatus().Pending {
			rctx, cancel := context.WithTimeout(ctx, acmeResolveTimeout)
			_, _ = k.ResolvePendingAccountKey(rctx) // the issuer logs and records the outcome
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// acmeAccountWarnings is the ACME account's ConfigStatus alarm
// (acme_account_key_rollover_unresolved).
func (s *Service) acmeAccountWarnings() []string {
	k := s.acmeKeys()
	if k == nil {
		return nil
	}
	out := k.AccountWarnings()
	for i, w := range out {
		out[i] = truncate(w, maxLastErrorLen)
	}
	return out
}
