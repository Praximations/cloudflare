package fleet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestStaticProvider(t *testing.T) {
	src := []Instance{{ID: "a", Provider: "ignored", Region: "r", State: StateRunning,
		Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Labels: map[string]string{"k": "v"}}}
	p := &StaticProvider{ProviderName: "manual", Instances: src}
	got, err := p.List(context.Background())
	if err != nil || len(got) != 1 || got[0].Provider != "manual" || got[0].ID != "a" {
		t.Fatalf("List = %+v, %v", got, err)
	}
	got[0].Labels["k"] = "changed"
	got[0].Addrs[0] = netip.MustParseAddr("192.0.2.9")
	if src[0].Labels["k"] != "v" || src[0].Addrs[0].String() != "192.0.2.1" || src[0].Provider != "ignored" {
		t.Fatal("List shares memory with or modifies the configured instances")
	}
	if _, err := p.Create(context.Background(), Spec{}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Create = %v, want ErrUnsupported", err)
	}
	if err := p.Destroy(context.Background(), "a"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Destroy = %v, want ErrUnsupported", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.List(ctx); err == nil {
		t.Error("List with a canceled context succeeded")
	}
	var _ Provider = p
}

func TestSpecStringRedactsBootstrap(t *testing.T) {
	s := Spec{Region: "r", Size: "m", Bootstrap: "join: jt_x.SECRET"}
	for _, out := range []string{s.String(), fmt.Sprint(s), fmt.Sprintf("%v", s)} {
		if strings.Contains(out, "SECRET") || !strings.Contains(out, "[redacted]") {
			t.Errorf("formatted spec = %q", out)
		}
	}
}

func TestPlannerConfigValidate(t *testing.T) {
	a := &StaticProvider{ProviderName: "a"}
	tests := []struct {
		name string
		cfg  PlannerConfig
		ok   bool
	}{
		{"empty", PlannerConfig{}, true},
		{"one", PlannerConfig{Providers: []Provider{a}}, true},
		{"nil provider", PlannerConfig{Providers: []Provider{nil}}, false},
		{"unnamed", PlannerConfig{Providers: []Provider{&StaticProvider{}}}, false},
		{"duplicate", PlannerConfig{Providers: []Provider{a, &StaticProvider{ProviderName: "a"}}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Validate = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestCheckInstance(t *testing.T) {
	ok := Instance{ID: "i", Region: "r", State: StateRunning}
	tests := []struct {
		name string
		mod  func(*Instance)
		ok   bool
	}{
		{"ok", func(*Instance) {}, true},
		{"no id", func(i *Instance) { i.ID = "" }, false},
		{"long id", func(i *Instance) { i.ID = strings.Repeat("x", maxInstanceField+1) }, false},
		{"long region", func(i *Instance) { i.Region = strings.Repeat("x", maxInstanceField+1) }, false},
		{"bad state", func(i *Instance) { i.State = "" }, false},
		{"too many labels", func(i *Instance) {
			i.Labels = map[string]string{}
			for n := range maxInstanceLabels + 1 {
				i.Labels[fmt.Sprint(n)] = ""
			}
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := ok
			tt.mod(&in)
			if err := checkInstance(&in); (err == nil) != tt.ok {
				t.Fatalf("checkInstance = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}
