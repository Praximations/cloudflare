package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeProviderEnv selects the fake provider behaviour when the test binary
// is re-executed as an ExecProvider command.
const fakeProviderEnv = "FLEET_FAKE_PROVIDER"

// TestMain lets the test binary act as an ExecProvider command: with
// FLEET_FAKE_PROVIDER set it serves one operation (os.Args[1]) and exits.
func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeProviderEnv); mode != "" {
		os.Exit(fakeProvider(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeProvider implements the ExecProvider protocol for tests.
func fakeProvider(mode string, args []string) int {
	if len(args) != 1 {
		fmt.Fprintf(os.Stderr, "want exactly one operation, got %q", args)
		return 2
	}
	in, _ := io.ReadAll(os.Stdin)
	switch mode {
	case "sleep":
		time.Sleep(time.Minute)
		return 0
	case "big":
		chunk := strings.Repeat("x", 64<<10)
		for range (MaxExecOutput / len(chunk)) + 2 {
			fmt.Print(chunk)
		}
		return 0
	case "fail":
		fmt.Fprintf(os.Stderr, "quota exceeded for %s", in)
		return 3
	case "echotoken":
		// A wrapper that prints only the part of the request it choked on.
		var req struct {
			Spec Spec `json:"spec"`
		}
		_ = json.Unmarshal(in, &req)
		for _, line := range strings.Split(req.Spec.Bootstrap, "\n") {
			if strings.Contains(line, "--token") {
				fmt.Fprintf(os.Stderr, "cannot parse line %q", line)
			}
		}
		return 3
	case "garbage":
		fmt.Print("not json")
		return 0
	case "badstate":
		fmt.Print(`{"instances":[{"id":"i1","region":"r","state":"exploded"}]}`)
		return 0
	}
	switch args[0] {
	case "list":
		if strings.TrimSpace(string(in)) != "{}" {
			fmt.Fprintf(os.Stderr, "list: unexpected stdin %q", in)
			return 2
		}
		fmt.Print(`{"instances":[
			{"id":"i1","provider":"liar","region":"r1","size":"s","addrs":["192.0.2.1","2001:db8::1"],"state":"running","labels":{"k":"v"},"created":"2026-01-01T00:00:00Z"},
			{"id":"i2","region":"r1","state":"pending"}]}`)
	case "create":
		var req struct {
			Spec Spec `json:"spec"`
		}
		if err := json.Unmarshal(in, &req); err != nil || req.Spec.Bootstrap == "" {
			fmt.Fprintf(os.Stderr, "create: bad stdin %q", in)
			return 2
		}
		fmt.Printf(`{"instance":{"id":"new-%s","region":%q,"size":%q,"state":"pending"}}`, req.Spec.Region, req.Spec.Region, req.Spec.Size)
	case "destroy":
		var req struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(in, &req); err != nil || req.ID != "i1" {
			fmt.Fprintf(os.Stderr, "destroy: unknown instance in %q", in)
			return 4
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown operation %q", args[0])
		return 2
	}
	return 0
}

// fakeExec returns an ExecProvider that runs this test binary in mode.
func fakeExec(t *testing.T, mode string) *ExecProvider {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return &ExecProvider{
		ProviderName: "fake",
		Command:      []string{exe},
		// GORACE: a race-enabled child otherwise sleeps 1s before exiting.
		Env:     []string{fakeProviderEnv + "=" + mode, "GORACE=atexit_sleep_ms=0"},
		Timeout: 10 * time.Second,
	}
}

func TestExecProviderList(t *testing.T) {
	p := fakeExec(t, "ok")
	got, err := p.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("List = %+v", got)
	}
	i1 := got[0]
	if i1.ID != "i1" || i1.Provider != "fake" || i1.Region != "r1" || i1.State != StateRunning ||
		len(i1.Addrs) != 2 || i1.Addrs[1].String() != "2001:db8::1" || i1.Labels["k"] != "v" || i1.Created.IsZero() {
		t.Errorf("instance 1 = %+v", i1)
	}
	if got[1].Provider != "fake" || got[1].State != StatePending {
		t.Errorf("instance 2 = %+v", got[1])
	}
	var _ Provider = p
}

func TestExecProviderCreateAndDestroy(t *testing.T) {
	p := fakeExec(t, "ok")
	in, err := p.Create(context.Background(), Spec{Region: "r9", Size: "m", Bootstrap: "#cloud-config\njoin: jt_x.secret"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if in.ID != "new-r9" || in.Provider != "fake" || in.Size != "m" || in.State != StatePending {
		t.Fatalf("Create = %+v", in)
	}
	if err := p.Destroy(context.Background(), "i1"); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	err = p.Destroy(context.Background(), "nope")
	if err == nil || !strings.Contains(err.Error(), "exit status 4") || !strings.Contains(err.Error(), "unknown instance") {
		t.Fatalf("Destroy(unknown) = %v, want exit status 4 with stderr", err)
	}
	if err := p.Destroy(context.Background(), ""); err == nil {
		t.Fatal("Destroy with an empty ID succeeded")
	}
}

func TestExecProviderFailures(t *testing.T) {
	const secret = "#cloud-config\njoin: jt_abc.SUPERSECRET"
	// A bootstrap longer than the stderr excerpt, with the join token near
	// the start: the excerpt holds the token but not the whole payload.
	long := "#cloud-config\nruncmd:\n - edge enroll --token jt_abc.SUPERSECRET\n" +
		strings.Repeat("# padding line to make the payload larger than the excerpt\n", 50)
	tests := []struct {
		name    string
		mode    string
		timeout time.Duration
		op      func(p *ExecProvider) error
		wantErr string
	}{
		{"timeout", "sleep", 200 * time.Millisecond, listOp, "timed out"},
		{"oversized output", "big", 0, listOp, "exceeds"},
		{"exit status", "fail", 0, listOp, "exit status 3"},
		{"garbage output", "garbage", 0, listOp, "decode"},
		{"unknown state", "badstate", 0, listOp, "unknown state"},
		{"garbage create output", "garbage", 0, func(p *ExecProvider) error {
			_, err := p.Create(context.Background(), Spec{Region: "r", Bootstrap: "x"})
			return err
		}, "decode"},
		{"bootstrap redacted from errors", "fail", 0, func(p *ExecProvider) error {
			_, err := p.Create(context.Background(), Spec{Region: "r", Bootstrap: secret})
			return err
		}, "[redacted]"},
		{"long bootstrap redacted from errors", "fail", 0, func(p *ExecProvider) error {
			_, err := p.Create(context.Background(), Spec{Region: "r", Bootstrap: long})
			return err
		}, "[redacted]"},
		{"join token redacted when echoed alone", "echotoken", 0, func(p *ExecProvider) error {
			_, err := p.Create(context.Background(), Spec{Region: "r", Bootstrap: long})
			return err
		}, "--token [redacted]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := fakeExec(t, tt.mode)
			if tt.timeout > 0 {
				p.Timeout = tt.timeout
			}
			start := time.Now()
			err := tt.op(p)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), "SUPERSECRET") {
				t.Fatalf("error leaks the bootstrap payload: %v", err)
			}
			if d := time.Since(start); d > 8*time.Second {
				t.Fatalf("took %v; the timeout did not bound the run", d)
			}
		})
	}
}

func TestRedactStderr(t *testing.T) {
	secret := strings.Repeat("s", 40) + "jt_abc.SECRETPART" + strings.Repeat("t", 3000)
	tests := []struct {
		name     string
		stderr   string
		overflow bool
		secret   string
		want     string // exact result, or "" to only check for leaks
	}{
		{name: "no secret", stderr: "  plain failure \n", want: "plain failure"},
		{name: "verbatim", stderr: "a " + secret + " b", secret: secret, want: "a [redacted] b"},
		{name: "json escaped", stderr: `x "a\nb" y`, secret: "a\nb", want: "x \"[redacted]\" y"},
		{name: "join token pattern", stderr: "bad token jt_k3x.Ab-c_9 here", want: "bad token [redacted] here"},
		{
			// Complete copies shrink to a marker each, so the copy cut off
			// by the capture limit would land inside the excerpt.
			name:     "copy cut by the capture limit",
			stderr:   strings.Repeat(secret, 3) + secret[:2000],
			overflow: true,
			secret:   secret,
			want:     "[redacted]",
		},
		{
			name: "cut copy behind leading space and join tokens",
			// Leading space is trimmed and each realistic join token shrinks
			// to a marker, pulling the cut copy towards the excerpt.
			stderr:   strings.Repeat(" ", 200) + strings.Repeat("jt_"+strings.Repeat("k", 20)+"."+strings.Repeat("Q", 43)+" ", 20) + secret[:2000],
			overflow: true,
			secret:   secret,
		},
		{
			name:     "long output truncated after redaction",
			stderr:   "jt_a.SECRET " + strings.Repeat("x", 4000),
			overflow: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := redactStderr([]byte(tt.stderr), tt.overflow, tt.secret)
			if tt.want != "" && got != tt.want {
				t.Fatalf("redactStderr = %q, want %q", got, tt.want)
			}
			if len(got) > maxExecStderr {
				t.Fatalf("excerpt is %d bytes, want at most %d", len(got), maxExecStderr)
			}
			for _, leak := range []string{"SECRET", "sssssssss", "ttttttttt"} {
				if strings.Contains(got, leak) {
					t.Fatalf("excerpt leaks %q: %q", leak, got)
				}
			}
		})
	}
}

// A timeout kills the whole process group: a wrapper script's children
// must not finish the operation after ExecProvider reported a timeout.
func TestExecProviderTimeoutKillsChildren(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process groups are unix-only")
	}
	marker := filepath.Join(t.TempDir(), "done")
	p := &ExecProvider{
		ProviderName: "sh",
		Command:      []string{"/bin/sh", "-c", `/bin/sh -c 'sleep 1; touch "$MARKER"'; true`},
		Env:          []string{"MARKER=" + marker},
		Timeout:      200 * time.Millisecond,
	}
	if _, err := p.List(context.Background()); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("List = %v, want a timeout", err)
	}
	time.Sleep(1500 * time.Millisecond) // past the child's sleep
	if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a child of the timed-out command kept running (marker: %v)", err)
	}
}

func listOp(p *ExecProvider) error {
	_, err := p.List(context.Background())
	return err
}

func TestExecProviderMisconfigured(t *testing.T) {
	if _, err := (&ExecProvider{ProviderName: "x"}).List(context.Background()); err == nil {
		t.Fatal("List without a command succeeded")
	}
	p := &ExecProvider{ProviderName: "x", Command: []string{"/nonexistent/fleet-provider"}}
	if _, err := p.List(context.Background()); err == nil {
		t.Fatal("List with a missing binary succeeded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fakeExec(t, "ok").List(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("List with a canceled context = %v", err)
	}
}

func TestCapWriter(t *testing.T) {
	w := &capWriter{max: 5}
	for _, s := range []string{"abc", "def", "gh"} {
		if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", s, n, err)
		}
	}
	if w.buf.String() != "abcde" || !w.overflow {
		t.Fatalf("buf = %q overflow = %v", w.buf.String(), w.overflow)
	}
}
