package edge

import "net/http"

// Before the edge exists. An edge that has to enroll (a join token, no
// saved identity) does so before New: the composition root (assemble)
// serves the admin listener meanwhile with an enrollment status server
// (/livez, /readyz 503, /metrics, /status) and hands the listener to
// AdminHandler's server once the edge runs. These are its hooks.

// AlarmEnrollmentFailedPrefix + class: the enrollment status server's
// alarm while the most recent enrollment attempt failed, by class of
// failure: kex_refused (ControlKexOptions.Require: the control plane, or
// a TLS proxy in front of it, refused the hybrid handshake; with
// AlarmControlKexRefused), certificate, tls, proxy, dns, connect,
// timeout, http_status (429 or 5xx) or other. The edge itself never
// raises it: it exists once enrollment succeeded.
const AlarmEnrollmentFailedPrefix = "enrollment_failed:"

// ViaEdgeProxy reports whether a request carries the headers every edge
// proxy hop adds (CDN-Loop, X-Edge-Request-ID, X-Edge-Client-IP): an
// admin server refuses it (403), as AdminHandler does.
func ViaEdgeProxy(h http.Header) bool { return viaEdgeProxy(h) }
