package control

import (
	"crypto/fips140"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// fipsState returns crypto/fips140's view of this process.
func fipsState() (enabled, enforced bool, version string) {
	return fips140.Enabled(), fips140.Enforced(), fips140.Version()
}

// godebugSetting is one crypto GODEBUG setting of Go 1.27.5
// (internal/godebugs). judge rates a value other than the default; the
// item's reason says what the value changes in this process.
type godebugSetting struct {
	name     string
	defaults []string // values that keep the default behaviour ("" always does)
	judge    func(v string) (status, quantum, reason string)
}

// godebugRemoved lists crypto settings Go has removed (no effect any more),
// with the release that removed them.
var godebugRemoved = map[string]string{
	"x509sha1": "1.24", "tlskyber": "1.24",
	"tlsunsafeekm": "1.27", "tlsrsakex": "1.27", "tls3des": "1.27", "tls10server": "1.27", "x509keypairleaf": "1.27",
}

// godebugCryptoPrefixes: unknown settings with these prefixes are reported
// (as having no effect); other unknown settings are not crypto's.
var godebugCryptoPrefixes = []string{"tls", "x509", "crypto", "fips", "rsa", "ecdsa", "ed25519", "mlkem", "mldsa", "hpke", "sha"}

func fixed(status, quantum, reason string) func(string) (string, string, string) {
	return func(string) (string, string, string) { return status, quantum, reason }
}

// godebugSettings are the crypto settings of Go 1.27.5 (fips140 is the
// fips140 item's, not a godebug:* one).
var godebugSettings = []godebugSetting{
	{"cryptocustomrand", []string{"0"}, fixed(CryptoWarn, "",
		"crypto functions use the random source their caller passes (the pre-Go 1.26 behaviour): a predictable source makes keys and signatures predictable")},
	{"dataindependenttiming", []string{"0"}, fixed(CryptoOK, "",
		"the processor's data-independent timing mode is on (DIT/DOIT where supported)")},
	{"fips140ems", []string{"1"}, fixed(CryptoWarn, "",
		"in FIPS 140-3 mode, TLS sessions without the Extended Master Secret are resumed")},
	{"rsa1024min", []string{"1"}, fixed(CryptoWarn, QuantumClassical,
		"RSA keys under 1024 bits are accepted, below current minimums")},
	{"tlsauth", []string{"all"}, fixed(CryptoWarn, "",
		"this process refuses ECDSA P-256 certificates (pq: every non-ML-DSA one): an ECDSA P-256 -tls-cert-file and ACME servers with such certificates fail the handshake")},
	{"tlsdemote256ecc", []string{"1"}, fixed(CryptoOK, "",
		"X25519 and P-256 are preferred over P-384 and P-521 among the classical groups; the hybrid groups still come first")},
	{"tlskex", []string{"all"}, func(v string) (string, string, string) {
		switch v {
		case "pq":
			return CryptoOK, QuantumHybrid, "this process negotiates post-quantum groups only (hybrids and ML-KEM): peers without one fail the handshake"
		case "no256ecc":
			return CryptoOK, "", "this process refuses X25519 and P-256: only P-384, P-521 and post-quantum groups are negotiated"
		}
		return CryptoWarn, "", "an unknown value: Go panics at the first TLS handshake"
	}},
	{"tlsmaxrsasize", []string{"8192"}, func(v string) (string, string, string) {
		return CryptoOK, QuantumClassical, "the largest RSA key accepted in TLS handshakes is " + v + " bits"
	}},
	{"tlsmlkem", []string{"1"}, fixed(CryptoWarn, QuantumClassical,
		"the TLS defaults offer no post-quantum hybrid (X25519MLKEM768): links left at prefer are not post-quantum; require links keep the hybrid")},
	{"tlssecpmlkem", []string{"1"}, fixed(CryptoOK, "",
		"SecP256r1MLKEM768 and SecP384r1MLKEM1024 are not offered by default; X25519MLKEM768 still is")},
	{"tlssha1", []string{"0"}, fixed(CryptoWarn, "",
		"SHA-1 signatures (collisions are practical) are accepted in TLS 1.2 handshakes")},
	{"x509negativeserial", []string{"0"}, fixed(CryptoOK, "",
		"certificates with negative serial numbers are accepted")},
	{"x509rsacrt", []string{"1"}, fixed(CryptoOK, "",
		"RSA private keys are parsed with the pre-Go 1.24 handling of their CRT values")},
	{"x509sha256skid", []string{"1"}, fixed(CryptoOK, "",
		"new certificates get SHA-1 subject key IDs (the pre-Go 1.25 behaviour)")},
	{"x509sslcertoverrideplatform", []string{"1"}, fixed(CryptoOK, "",
		"SSL_CERT_FILE and SSL_CERT_DIR do not replace the platform verifier (Windows and macOS)")},
	{"x509usefallbackroots", []string{"0"}, fixed(CryptoOK, "",
		"the bundled fallback roots are used even where system roots exist")},
	{"x509usepolicies", []string{"1"}, fixed(CryptoOK, "",
		"certificate policies are verified the pre-Go 1.24 way")},
}

// godebugValues resolves the effective GODEBUG settings the way
// internal/godebug does: the environment first, then the binary's
// DefaultGODEBUG; within each the last occurrence of a name wins; text
// after '#' is a bisect pattern, not part of the value. It returns the
// value of every named setting and whether it came from the environment.
func godebugValues(env, def string) map[string]godebugValue {
	out := map[string]godebugValue{}
	for _, src := range []struct {
		s       string
		fromEnv bool
	}{{env, true}, {def, false}} {
		parts := strings.Split(src.s, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			name, val, ok := strings.Cut(parts[i], "=")
			if !ok {
				continue
			}
			if _, done := out[name]; done {
				continue
			}
			val, _, _ = strings.Cut(val, "#")
			out[name] = godebugValue{value: val, fromEnv: src.fromEnv}
		}
	}
	return out
}

type godebugValue struct {
	value   string
	fromEnv bool
}

// toolchain adds the Go toolchain, FIPS 140-3 mode and crypto GODEBUG
// items of the process that builds the report: in the live report the
// control plane itself (section toolchain); offline the process that ran
// the report (section report_process, used_for says so).
func (b *cryptoBuilder) toolchain() {
	p := b.src.process
	section, prefix := "toolchain", ""
	if b.src.source == CryptoSourceOffline {
		section, prefix = "report_process", offlineProcessPrefix
	}
	b.add(CryptoItem{Section: section, Name: "go_toolchain", Algorithm: "Go", Params: p.goVersion + " " + p.goos + "/" + p.goarch,
		UsedFor: prefix + "every algorithm here is the Go standard library's (crypto/tls, crypto/x509, crypto/mldsa, crypto/ed25519)",
		Status:  CryptoOK, Reason: "the Go release this binary was built with; its defaults apply unless a godebug:* item says otherwise"})

	fips := CryptoItem{Section: section, Name: "fips140", Algorithm: "FIPS 140-3 mode", UsedFor: prefix + "the Go Cryptographic Module's mode",
		Status: CryptoOK}
	module := "module " + p.fipsVersion
	if p.gofips140 != "" && p.gofips140 != "off" {
		module += ", GOFIPS140=" + p.gofips140
	}
	switch {
	case p.fipsEnforced:
		fips.Params = "only (" + module + ")"
		fips.Status = CryptoWarn
		fips.Reason = "GODEBUG fips140=only: algorithms the module does not approve return errors or panic; check every algorithm in this report against the module's approved list"
	case p.fipsEnabled:
		fips.Params = "on (" + module + ")"
		fips.Reason = "FIPS 140-3 mode is on"
	default:
		fips.Params = "off (" + module + ")"
		fips.Reason = "FIPS 140-3 mode is off (GODEBUG fips140=on enables it)"
	}
	b.add(fips)

	values := godebugValues(p.godebugEnv, p.godebugDefault)
	var items []CryptoItem
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		if name == "fips140" {
			continue // the fips140 item
		}
		from := "the binary's default (DefaultGODEBUG)"
		if v.fromEnv {
			from = "the GODEBUG environment variable"
		}
		it := CryptoItem{Section: section, Name: "godebug:" + name, Params: name + "=" + v.value,
			UsedFor: prefix + "GODEBUG setting, from " + from}
		i := slices.IndexFunc(godebugSettings, func(s godebugSetting) bool { return s.name == name })
		switch {
		case i >= 0:
			s := godebugSettings[i]
			if v.value == "" || slices.Contains(s.defaults, v.value) {
				continue
			}
			it.Status, it.Quantum, it.Reason = s.judge(v.value)
		case godebugRemoved[name] != "":
			it.Status = CryptoWarn
			it.Reason = fmt.Sprintf("removed in Go %s: the setting has no effect", godebugRemoved[name])
		case slices.ContainsFunc(godebugCryptoPrefixes, func(pre string) bool { return strings.HasPrefix(name, pre) }):
			it.Status = CryptoWarn
			it.Reason = "not a GODEBUG setting of this Go release: it has no effect"
		default:
			continue // not crypto's
		}
		items = append(items, it)
	}
	for i, it := range items {
		if i == maxCryptoGodebug {
			b.note("%d more crypto GODEBUG settings are not listed", len(items)-maxCryptoGodebug)
			break
		}
		b.add(it)
	}
}

// offlineProcessPrefix starts used_for of the offline report's
// process-scoped items.
const offlineProcessPrefix = "this report process (matches the control plane only when run with its binary and environment): "
