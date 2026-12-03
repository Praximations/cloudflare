package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
