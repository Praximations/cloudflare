package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ExecProvider adapts any infrastructure provider through an external
// command, so operators can plug in a cloud's CLI (or a small script around
// it) without SDK dependencies in the platform.
//
// The command is run without a shell as Command[0] with Command[1:] plus one
// operation argument, "list", "create" or "destroy". The request is JSON on
// stdin; the response is JSON on stdout. A non-zero exit status is a
// failure, reported with the first 1 KiB of stderr.
//
//	list     stdin  {}
//	         stdout {"instances":[Instance, ...]}
//	create   stdin  {"spec":{"region":"...","size":"...","labels":{...},"bootstrap":"..."}}
//	         stdout {"instance":Instance}
//	destroy  stdin  {"id":"..."}
//	         stdout anything (ignored)
//
// Instance is {"id","provider","region","size","addrs":["ip",...],
// "state":"pending|running|stopping|terminated","labels":{...},
// "created":"RFC 3339"}; "provider" is overwritten with the provider's
// name. Output beyond MaxExecOutput, unknown states and more than
// MaxInstances instances are errors. The bootstrap payload travels only on
// stdin (never on the command line) and is redacted from error messages;
// the command must not echo it.
type ExecProvider struct {
	// ProviderName is returned by Name. Required.
	ProviderName string
	// Command is the program and its leading arguments. Required.
	Command []string
	// Env holds extra "KEY=value" environment variables, added to the
	// control plane's environment.
	Env []string
	// Timeout bounds each invocation. Default 2m.
	Timeout time.Duration
}

// MaxExecOutput bounds the stdout of one invocation.
const MaxExecOutput = 1 << 20

const (
	defaultExecTimeout = 2 * time.Minute
	maxExecStderr      = 1 << 10
	// execWaitDelay bounds how long Wait waits for the output pipes after
	// the process was killed (a child may still hold them open).
	execWaitDelay = time.Second
)

// Name implements Provider.
func (p *ExecProvider) Name() string { return p.ProviderName }

// List implements Provider.
func (p *ExecProvider) List(ctx context.Context) ([]Instance, error) {
	out, err := p.run(ctx, "list", struct{}{}, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Instances []Instance `json:"instances"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("fleet: %s list: decode output: %w", p.ProviderName, err)
	}
	if len(resp.Instances) > MaxInstances {
		return nil, fmt.Errorf("fleet: %s list: %d instances (limit %d)", p.ProviderName, len(resp.Instances), MaxInstances)
	}
	for i := range resp.Instances {
		in := &resp.Instances[i]
		in.Provider = p.ProviderName
		if err := checkInstance(in); err != nil {
			return nil, fmt.Errorf("fleet: %s list: %w", p.ProviderName, err)
		}
	}
	return resp.Instances, nil
}

// Create implements Provider.
func (p *ExecProvider) Create(ctx context.Context, spec Spec) (Instance, error) {
	out, err := p.run(ctx, "create", struct {
		Spec Spec `json:"spec"`
	}{spec}, spec.Bootstrap)
	if err != nil {
		return Instance{}, err
	}
	var resp struct {
		Instance *Instance `json:"instance"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return Instance{}, fmt.Errorf("fleet: %s create: decode output: %w", p.ProviderName, err)
	}
	if resp.Instance == nil {
		return Instance{}, fmt.Errorf("fleet: %s create: output has no instance", p.ProviderName)
	}
	in := *resp.Instance
	in.Provider = p.ProviderName
	if err := checkInstance(&in); err != nil {
		return Instance{}, fmt.Errorf("fleet: %s create: %w", p.ProviderName, err)
	}
	return in, nil
}

// Destroy implements Provider.
func (p *ExecProvider) Destroy(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("fleet: %s destroy: empty instance ID", p.ProviderName)
	}
	_, err := p.run(ctx, "destroy", struct {
		ID string `json:"id"`
	}{id}, "")
	return err
}

// run executes the command for op with in as JSON on stdin and returns its
// stdout. secret, if not empty, is redacted from error messages.
func (p *ExecProvider) run(ctx context.Context, op string, in any, secret string) ([]byte, error) {
	if len(p.Command) == 0 || p.Command[0] == "" {
		return nil, fmt.Errorf("fleet: %s %s: no command configured", p.ProviderName, op)
	}
	stdin, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("fleet: %s %s: encode request: %w", p.ProviderName, op, err)
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultExecTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := append(append([]string(nil), p.Command[1:]...), op)
	cmd := exec.CommandContext(ctx, p.Command[0], args...)
	if len(p.Env) > 0 {
		cmd.Env = append(os.Environ(), p.Env...)
	}
	stdout := &capWriter{max: MaxExecOutput}
	stderr := &capWriter{max: maxExecStderr}
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = execWaitDelay

	err = cmd.Run()
	switch {
	case ctx.Err() != nil:
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("fleet: %s %s: timed out", p.ProviderName, op)
		}
		return nil, fmt.Errorf("fleet: %s %s: %w", p.ProviderName, op, ctx.Err())
	case err != nil:
		msg := redact(strings.TrimSpace(stderr.buf.String()), secret)
		return nil, fmt.Errorf("fleet: %s %s: %v: %s", p.ProviderName, op, err, msg)
	case stdout.overflow:
		return nil, fmt.Errorf("fleet: %s %s: output exceeds %d bytes", p.ProviderName, op, MaxExecOutput)
	}
	return stdout.buf.Bytes(), nil
}

// capWriter keeps the first max bytes written to it and discards the rest,
// so a chatty command can neither exhaust memory nor block on a full pipe.
type capWriter struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room < len(p) {
		w.overflow = true
		if room > 0 {
			w.buf.Write(p[:room])
		}
		return len(p), nil
	}
	w.buf.Write(p)
	return len(p), nil
}

// redact removes secret from msg, both verbatim and in its JSON-escaped
// form (as a command echoing its stdin would print it).
func redact(msg, secret string) string {
	if secret == "" {
		return msg
	}
	msg = strings.ReplaceAll(msg, secret, "[redacted]")
	if b, err := json.Marshal(secret); err == nil && len(b) > 2 {
		msg = strings.ReplaceAll(msg, string(b[1:len(b)-1]), "[redacted]")
	}
	return msg
}
