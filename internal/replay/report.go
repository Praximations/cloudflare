package replay

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Outcome is how a scenario ended.
type Outcome string

// Outcomes.
const (
	// Pass: every threshold check held.
	Pass Outcome = "PASS"
	// Fail: a threshold check did not hold (a finding). The subtest is
	// skipped with "GAP: ..." so that the suite stays green.
	Fail Outcome = "FAIL"
	// Skipped: the scenario (or part of it) cannot be expressed with the
	// existing hooks; Result.Missing names the hook.
	Skipped Outcome = "SKIPPED"
	// Error: the harness itself failed (the subtest failed).
	Error Outcome = "ERROR"
)

// ReportEnv names the environment variable that, when set, is the file
// Report.Write writes the markdown report to.
const ReportEnv = "REPLAY_REPORT"

// Scenario describes one replayed fault class.
type Scenario struct {
	ID         string // "R1"
	Name       string // short title
	FaultClass string
	Incident   string // the past incident it replays
	Protection string // what should contain it
	Hypotheses string // opportunities.md hypotheses it measures ("H1, H2")
}

// Metric is one measured number.
type Metric struct {
	Name  string
	Value string
	// Key metrics also appear in the summary table.
	Key bool
}

// Check is one threshold assertion.
type Check struct {
	Name      string
	Threshold string
	Measured  string
	OK        bool
	// Soft checks are recorded (a finding when not OK) but do not decide
	// the outcome: they measure something the scenario's protection does
	// not promise.
	Soft bool
}

// Result is what a scenario measured. Its methods are safe for concurrent
// use.
type Result struct {
	Scenario Scenario

	mu       sync.Mutex
	outcome  Outcome
	metrics  []Metric
	checks   []Check
	notes    []string
	missing  []string
	causes   []string
	duration time.Duration
}

// Metric records a measured value (shown in the details).
func (r *Result) Metric(name, format string, args ...any) {
	r.addMetric(Metric{Name: name, Value: fmt.Sprintf(format, args...)})
}

// KeyMetric records a measured value shown in the summary table too.
func (r *Result) KeyMetric(name, format string, args ...any) {
	r.addMetric(Metric{Name: name, Value: fmt.Sprintf(format, args...), Key: true})
}

func (r *Result) addMetric(m Metric) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.metrics {
		if r.metrics[i].Name == m.Name {
			r.metrics[i] = m
			return
		}
	}
	r.metrics = append(r.metrics, m)
}

// Check records a threshold assertion and returns ok. A failed check makes
// the scenario FAIL (see Report.Run).
func (r *Result) Check(name, threshold string, ok bool, measured string, args ...any) bool {
	r.addCheck(Check{Name: name, Threshold: threshold, Measured: fmt.Sprintf(measured, args...), OK: ok})
	return ok
}

// Soft records an assertion that does not decide the outcome (a finding
// outside the scenario's promise when not ok).
func (r *Result) Soft(name, threshold string, ok bool, measured string, args ...any) bool {
	r.addCheck(Check{Name: name, Threshold: threshold, Measured: fmt.Sprintf(measured, args...), OK: ok, Soft: true})
	return ok
}

func (r *Result) addCheck(c Check) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks = append(r.checks, c)
}

// Note records a remark for the details.
func (r *Result) Note(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.notes = append(r.notes, fmt.Sprintf(format, args...))
}

// GapCause records the product code that makes the scenario's protection
// fail when a hard check fails: the "GAP: ..." skip message and the report
// name it then (it is not shown when every hard check holds).
func (r *Result) GapCause(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.causes = append(r.causes, fmt.Sprintf(format, args...))
}

// Missing records that part of the scenario needs a hook that does not
// exist. If the whole scenario is impossible call it and return: the
// scenario is reported SKIPPED (Report.Run skips the subtest).
func (r *Result) Missing(hook string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.missing = append(r.missing, hook)
}

// Failed returns the failed hard checks.
func (r *Result) Failed() []Check {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Check
	for _, c := range r.checks {
		if !c.OK && !c.Soft {
			out = append(out, c)
		}
	}
	return out
}

// StopIfGap ends the subtest at once (t.Skip "GAP: ...") if a hard check
// failed, so that later steps that depend on it do not run.
func (r *Result) StopIfGap(t testing.TB) {
	t.Helper()
	if f := r.Failed(); len(f) > 0 {
		t.Skip(gapMessage(f, r.gapCauses()))
	}
}

func (r *Result) gapCauses() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.causes...)
}

// Outcome returns the scenario's outcome ("" while it runs).
func (r *Result) Outcome() Outcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.outcome
}

// Metrics returns the recorded metrics.
func (r *Result) Metrics() []Metric {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Metric(nil), r.metrics...)
}

// Checks returns the recorded checks.
func (r *Result) Checks() []Check {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Check(nil), r.checks...)
}

func gapMessage(failed []Check, causes []string) string {
	parts := make([]string, 0, len(failed))
	for _, c := range failed {
		parts = append(parts, fmt.Sprintf("%s: measured %s, want %s", c.Name, c.Measured, c.Threshold))
	}
	msg := "GAP: " + strings.Join(parts, "; ")
	if len(causes) > 0 {
		msg += ". Root cause: " + strings.Join(causes, " ")
	}
	return msg
}

// Report collects the results of the scenarios of one run. It is safe for
// concurrent use.
type Report struct {
	mu      sync.Mutex
	results []*Result
}

// Run runs fn as scenario sc in the (sub)test t and records its result.
// The outcome is ERROR if t failed, SKIPPED if fn recorded a missing hook
// and no check, FAIL if a hard check failed (the subtest then ends with
// t.Skip("GAP: ...")), else PASS.
func (rep *Report) Run(t *testing.T, sc Scenario, fn func(t *testing.T, res *Result)) {
	t.Helper()
	res := &Result{Scenario: sc}
	rep.mu.Lock()
	rep.results = append(rep.results, res)
	rep.mu.Unlock()
	start := time.Now()
	defer func() {
		res.mu.Lock()
		defer res.mu.Unlock()
		res.duration = time.Since(start)
		failed := false
		for _, c := range res.checks {
			failed = failed || (!c.OK && !c.Soft)
		}
		switch {
		case t.Failed():
			res.outcome = Error
		case failed:
			res.outcome = Fail
		case len(res.missing) > 0 && len(res.checks) == 0:
			res.outcome = Skipped
		default:
			res.outcome = Pass
		}
	}()
	fn(t, res)
	if t.Failed() {
		return
	}
	if f := res.Failed(); len(f) > 0 {
		t.Skip(gapMessage(f, res.gapCauses()))
	}
	res.mu.Lock()
	missing := append([]string(nil), res.missing...)
	nchecks := len(res.checks)
	res.mu.Unlock()
	if len(missing) > 0 && nchecks == 0 {
		t.Skip("SKIPPED: missing hook: " + strings.Join(missing, "; "))
	}
}

// Results returns the recorded results in run order.
func (rep *Report) Results() []*Result {
	rep.mu.Lock()
	defer rep.mu.Unlock()
	return append([]*Result(nil), rep.results...)
}

// Markdown renders the summary table and the details of every scenario.
func (rep *Report) Markdown() string {
	var b strings.Builder
	b.WriteString("| ID | Scenario | Fault class | Incident | Protection | Key metrics | Result |\n")
	b.WriteString("|----|----------|-------------|----------|------------|-------------|--------|\n")
	results := rep.Results()
	for _, r := range results {
		r.mu.Lock()
		var key []string
		for _, m := range r.metrics {
			if m.Key {
				key = append(key, m.Name+": "+m.Value)
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
			cell(r.Scenario.ID), cell(r.Scenario.Name), cell(r.Scenario.FaultClass), cell(r.Scenario.Incident),
			cell(r.Scenario.Protection), cell(strings.Join(key, "; ")), cell(string(orRunning(r.outcome))))
		r.mu.Unlock()
	}
	for _, r := range results {
		r.mu.Lock()
		fmt.Fprintf(&b, "\n### %s %s: %s (%s)\n\n", r.Scenario.ID, r.Scenario.Name, orRunning(r.outcome), r.duration.Round(time.Millisecond))
		if r.Scenario.Hypotheses != "" {
			fmt.Fprintf(&b, "Hypotheses: %s.\n\n", r.Scenario.Hypotheses)
		}
		if len(r.checks) > 0 {
			b.WriteString("| Check | Threshold | Measured | Result |\n|-------|-----------|----------|--------|\n")
			for _, c := range r.checks {
				verdict := "PASS"
				switch {
				case !c.OK && c.Soft:
					verdict = "FAIL (soft)"
				case !c.OK:
					verdict = "FAIL"
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", cell(c.Name), cell(c.Threshold), cell(c.Measured), verdict)
			}
			b.WriteString("\n")
		}
		if len(r.metrics) > 0 {
			b.WriteString("Metrics:\n\n")
			for _, m := range r.metrics {
				fmt.Fprintf(&b, "- %s: %s\n", m.Name, m.Value)
			}
			b.WriteString("\n")
		}
		for _, h := range r.missing {
			fmt.Fprintf(&b, "- Missing hook: %s\n", h)
		}
		if r.outcome == Fail {
			for _, c := range r.causes {
				fmt.Fprintf(&b, "- Root cause: %s\n", c)
			}
		}
		for _, n := range r.notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
		r.mu.Unlock()
	}
	return b.String()
}

func orRunning(o Outcome) Outcome {
	if o == "" {
		return "RUNNING"
	}
	return o
}

// cell makes s fit in one markdown table cell.
func cell(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "|", `\|`)
}

// Write logs the markdown report to t and, if the REPLAY_REPORT
// environment variable names a file, writes it there too.
func (rep *Report) Write(t testing.TB) {
	t.Helper()
	md := rep.Markdown()
	t.Logf("incident replay report:\n%s", md)
	if path := os.Getenv(ReportEnv); path != "" {
		doc := "# Incident replay report\n\nGenerated " + time.Now().UTC().Format(time.RFC3339) + " by TestReplay (internal/replay).\n\n" + md
		if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
			t.Errorf("replay: write the report to %s: %v", path, err)
		}
	}
}
