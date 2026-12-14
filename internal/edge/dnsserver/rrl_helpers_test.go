package dnsserver

// Helpers of the replay test (rrl_replay_test.go), kept apart so that the
// replay can run against the server as it was before RRL (go test
// -overlay with a shim of this file): see the revert proof in the
// package's change notes.

// replayRate and replaySlip are the RRL settings of the replay: the
// edge's defaults (edge.DefaultDNSRRLRate, edge.DefaultDNSRRLSlip).
const replayRate, replaySlip = 20, 2

// newReplayServer returns a Server with the edge's default defenses.
func newReplayServer(view func() *View) *Server {
	return NewServer(view, Options{
		Logger:      quietLogger(),
		RRL:         RRLOptions{Rate: replayRate, Slip: replaySlip},
		Cookies:     CookieOptions{Enabled: true},
		UDPInFlight: 4096,
	})
}

// rrlCounts returns the responses RRL dropped and slipped.
func rrlCounts(s *Server) (dropped, slipped uint64) {
	st := s.Stats()
	return st.RRLDropped, st.RRLSlipped
}
