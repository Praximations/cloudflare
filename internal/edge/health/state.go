// Package health implements origin health for the edge:
//
//   - Checker: active probes (http, https, tcp), one goroutine per monitored
//     origin, with a rise/fall state machine.
//   - Outliers: passive health ("outlier detection") driven by the outcome of
//     real proxied requests, with temporary, capped ejection.
//
// Both key their state by the stable origin key ("<pool id>/<origin name>")
// so it survives config swaps, and both are read on the request hot path
// without taking locks.
package health

// state is the health state of one actively monitored origin.
type state int32

const (
	stateUnknown state = iota
	stateHealthy
	stateUnhealthy
)

func (s state) String() string {
	switch s {
	case stateHealthy:
		return "healthy"
	case stateUnhealthy:
		return "unhealthy"
	default:
		return "unknown"
	}
}

// machine is the rise/fall state machine of one origin. It is owned by the
// origin's probe goroutine; the published state is copied into an atomic.
//
// unknown   -> healthy   after rise consecutive successes
// unknown   -> unhealthy after fall consecutive failures
// healthy   -> unhealthy after fall consecutive failures
// unhealthy -> healthy   after rise consecutive successes
//
// An outcome opposite to the current streak resets that streak.
type machine struct {
	state state
	succ  int // consecutive successes while not healthy
	fail  int // consecutive failures while not unhealthy
}

// observe applies one probe outcome and reports whether the state changed.
func (m *machine) observe(ok bool, rise, fall int) bool {
	if rise < 1 {
		rise = 1
	}
	if fall < 1 {
		fall = 1
	}
	if ok {
		m.fail = 0
		if m.state == stateHealthy {
			return false
		}
		m.succ++
		if m.succ >= rise {
			m.state = stateHealthy
			m.succ = 0
			return true
		}
		return false
	}
	m.succ = 0
	if m.state == stateUnhealthy {
		return false
	}
	m.fail++
	if m.fail >= fall {
		m.state = stateUnhealthy
		m.fail = 0
		return true
	}
	return false
}
