package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// fieldsOf returns the sorted, de-duplicated field names of a validation
// error. It fails the test if err is not a *ValidationError.
func fieldsOf(t *testing.T, err error) []string {
	t.Helper()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error %v (%T) is not a *ValidationError", err, err)
	}
	var out []string
	for _, fe := range ve.Errors {
		if !slices.Contains(out, fe.Field) {
			out = append(out, fe.Field)
		}
	}
	sort.Strings(out)
	return out
}

// checkFields asserts that err is nil when no fields are wanted, and
// otherwise a *ValidationError for exactly the wanted fields.
func checkFields(t *testing.T, err error, want ...string) {
	t.Helper()
	if len(want) == 0 {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("want errors for %v, got nil", want)
	}
	want = slices.Clone(want)
	sort.Strings(want)
	if got := fieldsOf(t, err); !slices.Equal(got, want) {
		t.Fatalf("error fields = %v, want %v (%v)", got, want, err)
	}
}

func TestNewID(t *testing.T) {
	re := regexp.MustCompile(`^([a-z]{2})_[a-z2-7]{20}$`)
	for _, p := range []string{PrefixZone, PrefixRecord, PrefixRoute, PrefixPool, PrefixCertificate, PrefixChallenge} {
		id := NewID(p)
		m := re.FindStringSubmatch(id)
		if m == nil || m[1] != p {
			t.Errorf("NewID(%q) = %q, want %s_ + 20 base32 chars", p, id, p)
		}
	}
	const n = 10000
	seen := make(map[string]bool, n)
	for i := 0; i < n; i++ {
		id := NewID("x")
		if seen[id] {
			t.Fatalf("duplicate ID %q after %d IDs", id, i)
		}
		seen[id] = true
	}
}

func TestValidationErrorBasics(t *testing.T) {
	var nilVE *ValidationError
	if nilVE.Err() != nil {
		t.Error("nil receiver Err() != nil")
	}
	if got := nilVE.Error(); got != "validation failed" {
		t.Errorf("nil Error() = %q", got)
	}

	ve := &ValidationError{}
	if ve.Err() != nil {
		t.Error("empty ValidationError.Err() != nil")
	}
	ve.Add("name", "bad %s", "thing")
	ve.Add("", "general problem")
	if ve.Err() != ve {
		t.Error("Err() should return the receiver once errors exist")
	}
	if got, want := ve.Error(), "validation failed: name: bad thing; general problem"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}

	err := Invalid("ttl", "must be %d", 5)
	checkFields(t, err, "ttl")
	if !strings.Contains(err.Error(), "ttl: must be 5") {
		t.Errorf("Invalid error = %q", err)
	}
}

func TestValidationErrorMerge(t *testing.T) {
	inner := func() *ValidationError {
		return &ValidationError{Errors: []FieldError{{Field: "ssl_mode", Message: "bad"}, {Field: "", Message: "whole"}}}
	}
	var typedNil *ValidationError
	tests := []struct {
		name   string
		prefix string
		err    error
		want   []FieldError
	}{
		{"nil", "settings", nil, nil},
		{"typed nil", "settings", typedNil, nil},
		{"empty validation error", "settings", &ValidationError{}, nil},
		{"prefixed", "settings", inner(), []FieldError{{"settings.ssl_mode", "bad"}, {"settings", "whole"}}},
		{"no prefix", "", inner(), []FieldError{{"ssl_mode", "bad"}, {"", "whole"}}},
		{"wrapped", "s", fmt.Errorf("ctx: %w", inner()), []FieldError{{"s.ssl_mode", "bad"}, {"s", "whole"}}},
		{"plain error", "health_check", errors.New("boom"), []FieldError{{"health_check", "boom"}}},
		{"plain error no prefix", "", errors.New("boom"), []FieldError{{"", "boom"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ve := &ValidationError{}
			ve.Merge(tc.prefix, tc.err)
			if !slices.Equal(ve.Errors, tc.want) {
				t.Errorf("Errors = %+v, want %+v", ve.Errors, tc.want)
			}
		})
	}
}

func TestDurationJSON(t *testing.T) {
	type wrapper struct {
		D Duration  `json:"d"`
		O *Duration `json:"o,omitempty"`
	}
	in := wrapper{D: Duration(90 * time.Second)}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"d":"1m30s"}` {
		t.Errorf("Marshal = %s", b)
	}
	var out wrapper
	if err := json.Unmarshal(b, &out); err != nil || out != in {
		t.Errorf("round trip = %+v, %v", out, err)
	}
	if out.D.D() != 90*time.Second {
		t.Errorf("D() = %v", out.D.D())
	}

	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{`{"d":"10s"}`, 10 * time.Second, false},
		{`{"d":"250ms"}`, 250 * time.Millisecond, false},
		{`{"d":"1h2m"}`, time.Hour + 2*time.Minute, false},
		{`{"d":"0s"}`, 0, false},
		{`{"d":"abc"}`, 0, true},
		{`{"d":"10"}`, 0, true},
		{`{"d":10}`, 0, true},
		{`{"d":""}`, 0, true},
	}
	for _, tc := range tests {
		var w wrapper
		err := json.Unmarshal([]byte(tc.in), &w)
		if (err != nil) != tc.wantErr || (!tc.wantErr && w.D.D() != tc.want) {
			t.Errorf("Unmarshal(%s) = %v, %v; want %v, err=%v", tc.in, w.D.D(), err, tc.want, tc.wantErr)
		}
	}

	// Zero durations are omitted by omitempty in real types.
	b, err = json.Marshal(HealthCheck{Type: "tcp"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "interval") || strings.Contains(string(b), "timeout") {
		t.Errorf("zero durations not omitted: %s", b)
	}
}

func TestSystemItem(t *testing.T) {
	s := &SystemItem{Data: json.RawMessage(`{"k":1}`)}
	checkFields(t, s.Validate(), "id")
	s.ID = "epoch"
	checkFields(t, s.Validate())
	if s.ScopeID() != "" {
		t.Errorf("ScopeID = %q", s.ScopeID())
	}
	if s.GetMeta() != &s.Meta {
		t.Error("GetMeta does not return the embedded Meta")
	}
}
