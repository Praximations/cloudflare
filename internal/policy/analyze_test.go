package policy

import (
	"fmt"
	"testing"
)

func TestAnalyze(t *testing.T) {
	r := func(phase, id, action, expr string) AnalyzedRule {
		return AnalyzedRule{Phase: phase, ID: id, Action: action, Program: mustCompile(t, expr)}
	}
	tests := []struct {
		name  string
		rules []AnalyzedRule
		want  []string // "kind rule<-related"
	}{
		{
			name: "clean",
			rules: []AnalyzedRule{
				r("firewall", "a", "block", `ip.src in $bad_ips`),
				r("firewall", "b", "challenge", `bot.score < 10`),
			},
		},
		{
			name: "duplicate ignores spacing, parens and set order",
			rules: []AnalyzedRule{
				r("firewall", "a", "block", `http.host == "x" and ip.src in {1.2.3.4 5.6.7.8}`),
				r("firewall", "b", "log", `(http.host=="x") && ip.src in {5.6.7.8, 1.2.3.4}`),
				r("firewall", "c", "block", `http.host == "y"`),
				r("firewall", "d", "block", `http.host == "x" and ip.src in {1.2.3.4 5.6.7.8}`),
			},
			want: []string{"duplicate b<-a", "duplicate d<-a"},
		},
		{
			name: "same expression in different phases is fine",
			rules: []AnalyzedRule{
				r("access", "a", "log", `ssl`),
				r("firewall", "b", "log", `ssl`),
			},
		},
		{
			name: "unconditional block shadows the rest of the pipeline",
			rules: []AnalyzedRule{
				r("firewall", "a", "log", `ssl`),
				r("firewall", "b", "block", `true`),
				r("firewall", "c", "block", `ip.src in $bad_ips`),
				r("ratelimit", "d", "rate_limit", `ssl`),
				r("cache", "e", "cache", `ssl`),
			},
			want: []string{"shadowed c<-b", "shadowed d<-b", "shadowed e<-b"},
		},
		{
			name: "unconditional allow skips the phase and later security phases, not cache",
			rules: []AnalyzedRule{
				r("access", "a", "allow", `ssl or true`),
				r("access", "b", "block", `ssl`),
				r("firewall", "c", "block", `ssl`),
				r("firewall_managed", "d", "execute", `true`),
				r("ratelimit", "e", "rate_limit", `ssl`),
				r("cache", "f", "cache", `ssl`),
			},
			want: []string{"shadowed b<-a", "shadowed c<-a", "shadowed d<-a", "shadowed e<-a"},
		},
		{
			name: "allow in the cache phase only ends that phase",
			rules: []AnalyzedRule{
				r("cache", "a", "allow", `true`),
				r("cache", "b", "cache", `ssl`),
			},
			want: []string{"shadowed b<-a"},
		},
		{
			name: "conditional, simulated, challenge and log rules shadow nothing",
			rules: []AnalyzedRule{
				r("firewall", "a", "block", `ssl`),
				{Phase: "firewall", ID: "b", Action: "block", Simulate: true, Program: mustCompile(t, `true`)},
				r("firewall", "c", "challenge", `1 == 1`),
				r("firewall", "d", "log", `not false`),
				r("firewall", "e", "skip", `2 > 1`),
				r("firewall", "f", "block", `ip.src in $bad_ips`),
				r("firewall", "g", "block", `ssl and false`),
				r("firewall", "h", "block", `bot.verified`),
			},
		},
		{
			name: "phases are analysed in pipeline order regardless of input order",
			rules: []AnalyzedRule{
				r("cache", "c", "cache", `ssl`),
				r("firewall", "b", "block", `bot.verified`),
				r("access", "a", "block", `1 == 1`),
			},
			want: []string{"shadowed b<-a", "shadowed c<-a"},
		},
		{
			name: "nil programs are ignored; shadowed rules do not shadow",
			rules: []AnalyzedRule{
				{Phase: "firewall", ID: "x", Action: "block"},
				r("firewall", "a", "block", `true`),
				r("firewall", "b", "block", `true`),
			},
			want: []string{"duplicate b<-a", "shadowed b<-a"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, f := range Analyze(tc.rules) {
				got = append(got, fmt.Sprintf("%s %s<-%s", f.Kind, f.RuleID, f.Related))
				if f.Message == "" || f.Phase == "" {
					t.Errorf("incomplete finding %+v", f)
				}
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("Analyze = %v, want %v", got, tc.want)
			}
		})
	}
	if Analyze(nil) != nil {
		t.Error("Analyze(nil) should be empty")
	}
}
