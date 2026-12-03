package health

import "testing"

func TestMachine(t *testing.T) {
	const (
		U = stateUnknown
		H = stateHealthy
		D = stateUnhealthy
	)
	tests := []struct {
		name       string
		rise, fall int
		outcomes   string // '+' success, '-' failure
		want       []state
		changes    []bool
	}{
		{"unknown to healthy after rise", 2, 3, "++", []state{U, H}, []bool{false, true}},
		{"unknown to unhealthy after fall", 2, 3, "---", []state{U, U, D}, []bool{false, false, true}},
		{"failure resets success streak", 2, 3, "+-+", []state{U, U, U}, []bool{false, false, false}},
		{"success resets failure streak", 2, 2, "-+-++", []state{U, U, U, U, H}, []bool{false, false, false, false, true}},
		{"healthy to unhealthy after fall", 1, 2, "+--", []state{H, H, D}, []bool{true, false, true}},
		{"unhealthy to healthy after rise", 3, 1, "-+++", []state{D, D, D, H}, []bool{true, false, false, true}},
		{"stays healthy", 1, 1, "+++", []state{H, H, H}, []bool{true, false, false}},
		{"stays unhealthy", 1, 1, "---", []state{D, D, D}, []bool{true, false, false}},
		{"flap with rise/fall 1", 1, 1, "+-+-", []state{H, D, H, D}, []bool{true, true, true, true}},
		{"zero rise/fall treated as 1", 0, 0, "+-", []state{H, D}, []bool{true, true}},
		{"interrupted fall streak", 1, 3, "+--+---", []state{H, H, H, H, H, H, D}, []bool{true, false, false, false, false, false, true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m machine
			for i, c := range tt.outcomes {
				changed := m.observe(c == '+', tt.rise, tt.fall)
				if m.state != tt.want[i] || changed != tt.changes[i] {
					t.Fatalf("step %d (%c): state=%v changed=%v, want %v %v", i, c, m.state, changed, tt.want[i], tt.changes[i])
				}
			}
		})
	}
}

func TestStateString(t *testing.T) {
	for s, want := range map[state]string{stateUnknown: "unknown", stateHealthy: "healthy", stateUnhealthy: "unhealthy", state(42): "unknown"} {
		if got := s.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", s, got, want)
		}
	}
}
