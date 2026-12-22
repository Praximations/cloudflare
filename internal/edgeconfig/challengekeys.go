package edgeconfig

import (
	"encoding/json"
	"errors"
	"time"
)

// Challenge keys during a platform secret rotation.
//
// Policy.ChallengeKey is the key a zone's edges sign challenges and
// clearance cookies with, and edges built before rotation support verify
// with it alone. While the control plane rotates the platform secret, a
// zone also has accept-only keys: edges verify challenge answers and
// clearance cookies with the sign key and then with them, but never sign
// with them. They ride in the zone's BotConfig.Version, which every edge
// decodes and digests but which older edges never interpret, as the
// extension line
//
//	"challenge-keys/1 " + {"accept":["<base64 key>"]}
//
// (ParseExtLines). An older edge therefore accepts the config and only
// re-challenges visitors whose clearance was signed with a key it does not
// sign with; it never accepts a clearance it cannot verify.

const (
	// ChallengeClearanceTTL is the lifetime of a clearance cookie
	// (bot.ClearanceTTL is this constant).
	ChallengeClearanceTTL = 30 * time.Minute
	// ChallengeSolveTTL is how long an issued challenge can be solved
	// (bot.ChallengeTTL is this constant).
	ChallengeSolveTTL = 5 * time.Minute
	// MaxChallengeAcceptKeys bounds the accept-only keys of one zone: a
	// rotation needs one (the next key, then the previous one).
	MaxChallengeAcceptKeys = 1

	// ChallengeKeysExt is the extension name of the accept-only keys.
	ChallengeKeysExt = "challenge-keys"
	// challengeKeysMajor is the extension version this build reads and
	// writes.
	challengeKeysMajor = 1
	// maxChallengeKeysExt bounds the extension body, in bytes.
	maxChallengeKeysExt = 1024
)

// Errors of ChallengeAccept and SetChallengeAccept. They are fixed texts
// that never include the value, which holds key material.
var (
	ErrChallengeKeysVersion = errors.New("edgeconfig: challenge-key extension: unsupported version")
	ErrChallengeKeysSyntax  = errors.New("edgeconfig: challenge-key extension: malformed")
	ErrChallengeKeysTooLong = errors.New("edgeconfig: challenge-key extension: too long")
	ErrChallengeKeysTooMany = errors.New("edgeconfig: challenge-key extension: too many keys")
)

// challengeKeysBody is the extension's JSON body. Members this build does
// not know are ignored.
type challengeKeysBody struct {
	Accept []string `json:"accept"`
}

// VersionName returns the scorer version without extension lines (the
// Version up to its first '\n'). It is "" for a nil b. Use it wherever the
// version is shown: the extension lines carry key material.
func (b *BotConfig) VersionName() string {
	if b == nil {
		return ""
	}
	name, _ := ParseExtLines(b.Version)
	return name
}

// ChallengeAccept returns the zone's accept-only challenge keys, each base64
// like Policy.ChallengeKey. It returns nil, nil when there is no
// challenge-keys extension (or b is nil). Extension lines of other names are
// ignored.
func (b *BotConfig) ChallengeAccept() ([]string, error) {
	if b == nil {
		return nil, nil
	}
	_, exts := ParseExtLines(b.Version)
	var found *Ext
	for i := range exts {
		if exts[i].Name != ChallengeKeysExt {
			continue
		}
		if found != nil {
			return nil, ErrChallengeKeysSyntax // twice: ambiguous
		}
		found = &exts[i]
	}
	if found == nil {
		return nil, nil
	}
	if found.Major != challengeKeysMajor {
		return nil, ErrChallengeKeysVersion
	}
	if len(found.Body) > maxChallengeKeysExt {
		return nil, ErrChallengeKeysTooLong
	}
	var body challengeKeysBody
	if err := json.Unmarshal([]byte(found.Body), &body); err != nil {
		return nil, ErrChallengeKeysSyntax
	}
	if len(body.Accept) > MaxChallengeAcceptKeys {
		return nil, ErrChallengeKeysTooMany
	}
	for _, k := range body.Accept {
		if k == "" {
			return nil, ErrChallengeKeysSyntax
		}
	}
	if len(body.Accept) == 0 {
		return nil, nil
	}
	return body.Accept, nil
}

// SetChallengeAccept replaces the challenge-keys extension of b with keys
// (base64, like Policy.ChallengeKey). No keys removes it, leaving the
// Version byte for byte as it was before any extension was set. Other
// extension lines are kept. It fails, leaving b unchanged, for a nil b, more
// than MaxChallengeAcceptKeys keys, an empty key or an extension over its
// size limit.
func (b *BotConfig) SetChallengeAccept(keys []string) error {
	if b == nil {
		return errors.New("edgeconfig: challenge-key extension: the zone has no bot config to carry it")
	}
	if len(keys) > MaxChallengeAcceptKeys {
		return ErrChallengeKeysTooMany
	}
	for _, k := range keys {
		if k == "" {
			return ErrChallengeKeysSyntax
		}
	}
	name, exts := ParseExtLines(b.Version)
	kept := exts[:0:0]
	for _, e := range exts {
		if e.Name != ChallengeKeysExt {
			kept = append(kept, e)
		}
	}
	if len(keys) > 0 {
		raw, err := json.Marshal(challengeKeysBody{Accept: keys})
		if err != nil {
			return ErrChallengeKeysSyntax
		}
		if len(raw) > maxChallengeKeysExt {
			return ErrChallengeKeysTooLong
		}
		kept = append(kept, Ext{Name: ChallengeKeysExt, Major: challengeKeysMajor, Body: string(raw)})
	}
	b.Version = formatExtLines(name, kept)
	return nil
}
