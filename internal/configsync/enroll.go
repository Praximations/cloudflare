package configsync

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Node enrollment and identity (contract C3), client side. An edge enrolls
// once with a join token and receives an Identity: its node ID (which it
// then uses as its edge ID) and a bearer token for the poll and feed
// endpoints. The token expires; the edge rotates it at half-life with
// Rotate, authenticated by the current token. The server side lives in the
// control plane; this package only holds the wire protocol so that edges
// never import control-plane packages.
//
// A rotation's answer can be lost (a timeout, a crash before the edge saved
// it). The previous token therefore keeps working until the new one is
// first used, for at most the control plane's rotate grace, and a retry
// with it answers the same identity. The retry must carry the request ID
// the rotation was sent with (RotateRequest.RequestID): the edge draws it
// (NewRotateRequestID) and saves it with its identity
// (Identity.RotateRequestID) before it sends the rotation, so that it can
// retry with it after a restart too, and the control plane keeps only its
// SHA-256. Whoever holds the previous token without the request ID gets
// nothing. Rotations without a request ID (older edges) are still
// answered, and so are their retries, unbound to the original request.
//
// An expired or revoked identity blocks config fetch and status reporting,
// never serving: the edge keeps serving its last-known-good config.
const (
	// EnrollPath is the URL path of the enrollment endpoint:
	// POST EnrollRequest -> 201 Identity.
	EnrollPath = "/edge/v1/enroll"
	// RotatePath is the URL path of the token rotation endpoint:
	// POST RotateRequest with "Authorization: Bearer <current token>" ->
	// 200 Identity with a new token. The previous token keeps working
	// until the new one is first used (bounded by the control plane's
	// rotate grace); presenting it again meanwhile, with the same
	// RotateRequest.RequestID, is a retry and answers the same identity.
	RotatePath = "/edge/v1/rotate"
	// MaxEnrollBody bounds enrollment and rotation request bodies.
	MaxEnrollBody = 64 << 10
	// MaxTokenLen bounds join and node tokens.
	MaxTokenLen = 512
	// MaxRequestIDLen bounds RotateRequest.RequestID and
	// Identity.RotateRequestID, in bytes.
	MaxRequestIDLen = 128

	maxIdentityBody   = 64 << 10
	defaultEnrollWait = 30 * time.Second
)

// EnrollRequest is the body of POST EnrollPath. Region, Provider and Cell
// default to the join token's defaults when empty; Labels are merged over
// the token's default labels.
type EnrollRequest struct {
	JoinToken string            `json:"join_token"`
	Name      string            `json:"name"`
	Region    string            `json:"region,omitempty"`
	Provider  string            `json:"provider,omitempty"`
	Cell      string            `json:"cell,omitempty"`
	Addrs     []string          `json:"addrs,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	Version   string            `json:"version,omitempty"` // edge software version
}

// RotateRequest is the body of POST RotatePath.
type RotateRequest struct {
	EdgeID string `json:"edge_id"`
	// RequestID binds the rotation to its sender: a random value
	// (NewRotateRequestID, at most MaxRequestIDLen bytes) that the edge
	// saved before sending. A retry with the previous token is answered
	// only if it carries the same RequestID as the rotation it retries.
	// Empty for older edges, whose retries are answered unbound.
	RequestID string `json:"request_id,omitempty"`
}

// Identity is what an edge persists after enrolling: its node ID (also its
// edge ID) and its current bearer token.
type Identity struct {
	NodeID    string    `json:"node_id"`
	Token     string    `json:"token"`
	IssuedAt  time.Time `json:"issued_at,omitzero"`
	ExpiresAt time.Time `json:"expires_at"`
	// RotateRequestID is set, by the edge only, while a rotation of Token
	// may have been sent without its answer being saved: the request ID
	// it was (or is about to be) sent with, which Rotate sends again. It
	// is saved before the rotation is sent, so a restart retries with it.
	// The control plane never sets it.
	RotateRequestID string `json:"rotate_request_id,omitempty"`
}

// NewRotateRequestID returns a fresh random request ID for a rotation (32
// random bytes, base64url without padding).
func NewRotateRequestID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("configsync: rotation request ID: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// RotateAfter returns when the edge should rotate its token: at half-life,
// halfway between IssuedAt and ExpiresAt. Without IssuedAt it is one day
// before ExpiresAt.
func (id *Identity) RotateAfter() time.Time {
	if id.IssuedAt.IsZero() || !id.IssuedAt.Before(id.ExpiresAt) {
		return id.ExpiresAt.Add(-24 * time.Hour)
	}
	return id.IssuedAt.Add(id.ExpiresAt.Sub(id.IssuedAt) / 2)
}

// check validates an identity received from the server or read from disk.
func (id *Identity) check() error {
	if err := CheckEdgeID(id.NodeID); err != nil {
		return fmt.Errorf("configsync: identity: %w", err)
	}
	if id.Token == "" || len(id.Token) > MaxTokenLen {
		return fmt.Errorf("configsync: identity: token must be 1-%d bytes", MaxTokenLen)
	}
	if id.ExpiresAt.IsZero() {
		return errors.New("configsync: identity: expires_at is required")
	}
	if len(id.RotateRequestID) > MaxRequestIDLen {
		return fmt.Errorf("configsync: identity: rotate_request_id must be at most %d bytes", MaxRequestIDLen)
	}
	return nil
}

// StatusError is a non-success HTTP answer from the enrollment or rotation
// endpoint. 401 means the join token or node token was refused (re-enroll
// or re-provision); 429 and 5xx are worth retrying later.
type StatusError struct {
	Op         string // "enroll" or "rotate"
	StatusCode int
	Message    string // server message, truncated
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("configsync: %s: unexpected status %d: %s", e.Op, e.StatusCode, e.Message)
}

// ClientOption adjusts Enroll and Rotate.
type ClientOption func(*clientOptions)

type clientOptions struct {
	allowInsecure bool
}

// AllowInsecureHTTP permits plain http:// to non-loopback hosts. Tokens
// then travel in clear text; use it only on trusted networks.
func AllowInsecureHTTP() ClientOption {
	return func(o *clientOptions) { o.allowInsecure = true }
}

// Enroll exchanges a join token for an Identity. client may be nil.
// Redirects are never followed. Without a deadline on ctx, the exchange is
// bounded to 30s.
func Enroll(ctx context.Context, client *http.Client, baseURL string, req EnrollRequest, opts ...ClientOption) (*Identity, error) {
	if req.JoinToken == "" || len(req.JoinToken) > MaxTokenLen {
		return nil, fmt.Errorf("configsync: enroll: join token must be 1-%d bytes", MaxTokenLen)
	}
	return postIdentity(ctx, client, baseURL, EnrollPath, "enroll", "", req, opts)
}

// Rotate exchanges the current identity's token for a new one, sending
// id.RotateRequestID as the request ID. client may be nil. The previous
// token keeps working until the new one is first used (within the control
// plane's rotate grace), and calling Rotate again with the same id (token
// and RotateRequestID) meanwhile answers the same new identity. A caller
// that may lose the answer (a crash, a timeout) sets id.RotateRequestID to
// a NewRotateRequestID and saves the identity before calling Rotate, so it
// can retry after a restart: without the request ID the control plane
// refuses a retry of a rotation that was sent with one. The identity
// returned has no RotateRequestID.
func Rotate(ctx context.Context, client *http.Client, baseURL string, id Identity, opts ...ClientOption) (*Identity, error) {
	if err := id.check(); err != nil {
		return nil, err
	}
	req := RotateRequest{EdgeID: id.NodeID, RequestID: id.RotateRequestID}
	out, err := postIdentity(ctx, client, baseURL, RotatePath, "rotate", id.Token, req, opts)
	if err != nil {
		return nil, err
	}
	if out.NodeID != id.NodeID {
		return nil, fmt.Errorf("configsync: rotate: server returned an identity for node %q, not %q", out.NodeID, id.NodeID)
	}
	out.RotateRequestID = "" // the new token has no rotation pending
	return out, nil
}

// postIdentity POSTs body as JSON to baseURL+path and decodes the Identity
// in a 200 or 201 answer.
func postIdentity(ctx context.Context, client *http.Client, baseURL, path, op, bearer string, body any, opts []ClientOption) (*Identity, error) {
	var o clientOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("configsync: %s: invalid base URL: %w", op, err)
	}
	if err := checkBaseURL(base, o.allowInsecure); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("configsync: %s: encode: %w", op, err)
	}
	if len(raw) > MaxEnrollBody {
		return nil, fmt.Errorf("configsync: %s: request exceeds %d bytes", op, MaxEnrollBody)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultEnrollWait)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.JoinPath(path).String(), bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("configsync: %s: build request: %w", op, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	c := http.Client{}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("configsync: %s: %w", op, clipError(err))
	}
	defer drainClose(resp.Body)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, &StatusError{Op: op, StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(msg))}
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return nil, fmt.Errorf("configsync: %s: unexpected content type %q", op, clipText(resp.Header.Get("Content-Type"), maxErrorBody))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxIdentityBody+1))
	if err != nil {
		return nil, fmt.Errorf("configsync: %s: read response: %w", op, clipError(err))
	}
	if len(b) > maxIdentityBody {
		return nil, fmt.Errorf("configsync: %s: response exceeds %d bytes", op, maxIdentityBody)
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return nil, fmt.Errorf("configsync: %s: decode response: %w", op, clipError(err))
	}
	if err := id.check(); err != nil {
		return nil, err
	}
	return &id, nil
}

// SaveIdentity atomically writes id to path as JSON with mode 0600: a
// crash leaves either the old file or the new one.
func SaveIdentity(path string, id *Identity) (err error) {
	if id == nil {
		return errors.New("configsync: save identity: nil identity")
	}
	if err := id.check(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return fmt.Errorf("configsync: save identity: %w", err)
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("configsync: save identity: %w", err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return fmt.Errorf("configsync: save identity: %w", err)
	}
	if _, err = f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("configsync: save identity: %w", err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("configsync: save identity: %w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("configsync: save identity: %w", err)
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("configsync: save identity: %w", err)
	}
	syncDir(dir)
	return nil
}

// LoadIdentity reads an identity written by SaveIdentity. A missing file
// is reported with an error satisfying errors.Is(err, fs.ErrNotExist).
func LoadIdentity(path string) (*Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("configsync: load identity: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxIdentityBody+1))
	if err != nil {
		return nil, fmt.Errorf("configsync: load identity: %w", err)
	}
	if len(b) > maxIdentityBody {
		return nil, fmt.Errorf("configsync: load identity %s: file exceeds %d bytes", path, maxIdentityBody)
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return nil, fmt.Errorf("configsync: load identity %s: %w", path, err)
	}
	if err := id.check(); err != nil {
		return nil, err
	}
	return &id, nil
}
