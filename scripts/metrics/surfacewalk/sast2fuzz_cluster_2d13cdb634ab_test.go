// sast2fuzz-derived harness (alerts 659fbe101825, c80d0c391308, 76111fa0898e,
// c0dd1f9eeb34 -- cluster 2d13cdb634ab): CodeQL flagged probe()'s outbound
// GET (startup.go:59/61/65, go/keyorix-ssrf-unvalidated-outbound-request)
// and probeClient's InsecureSkipVerify (startup.go:52,
// go/disabled-certificate-check).
//
// This is scripts/metrics/surfacewalk, a dev-only measurement CLI the
// operator runs by hand against a server binary they themselves started
// (see package main, measureStartup's doc comment). Confirmed by grep:
// probe() has exactly one call site (oneStart, itself only called from
// measureStartup's loop), and measureStartup calls requireLoopbackURL(p.URL)
// before that loop and returns on its error -- an existing table test
// (TestRequireLoopbackURL) already covers the documented accept/reject
// cases, and probeClient's own doc comment and #nosec/nosemgrep annotations
// already explain why skipping verification is accepted here: the server
// under test is a throwaway with a self-signed cert, reachable only on
// loopback.
//
// probe() itself has NO internal gate -- confirmed by fuzzing it directly
// first: called with an injected no-real-network RoundTripper, it attempts
// a request to whatever host it is given, non-loopback included, with zero
// resistance. That is a true property, but not exploitable today: the only
// caller always gates first. Shipping that as a regression test would be
// permanently red for an expected, already-mitigated-elsewhere property (the
// same judgment call as alert e30db6e3958b's harness), so this harness
// instead fuzzes the actual control that keeps this safe --
// requireLoopbackURL -- which is reachable with no process spawn, no global
// shared state, and no real network call of any kind.
//
// Oracle: requireLoopbackURL must never ACCEPT (return nil for) a string
// whose host an independent judgment does not consider loopback (exact
// "localhost", or a literal IP that net.ParseIP(...).IsLoopback() accepts).
// Rejecting something safe is not a bug; accepting something unsafe is.
//
// classify will show all four beacons as not-reached: they live inside
// probe()/probeClient, which this harness deliberately never calls (to
// avoid shipping either a permanently-failing test on an unexploitable
// property, or a fuzz harness that makes real network/TLS calls). It
// exercises requireLoopbackURL instead -- the actual control -- by design.
//
// Reach:
//
//	go test ./scripts/metrics/surfacewalk -run '^FuzzSASTCluster_2d13cdb634ab$/' -v
//
//sast2fuzz:beacon id=659fbe101825 kind=ssrf file=scripts/metrics/surfacewalk/startup.go line=59 rules=codeql:go/keyorix-ssrf-unvalidated-outbound-request
//sast2fuzz:beacon id=c80d0c391308 kind=ssrf file=scripts/metrics/surfacewalk/startup.go line=61 rules=codeql:go/keyorix-ssrf-unvalidated-outbound-request
//sast2fuzz:beacon id=76111fa0898e kind=ssrf file=scripts/metrics/surfacewalk/startup.go line=65 rules=codeql:go/keyorix-ssrf-unvalidated-outbound-request
//sast2fuzz:beacon id=c0dd1f9eeb34 kind=crypto file=scripts/metrics/surfacewalk/startup.go line=52 rules=codeql:go/disabled-certificate-check
package main

import (
	"net"
	"net/url"
	"strings"
	"testing"
)

func FuzzSASTCluster_2d13cdb634ab(f *testing.F) {
	// Seeds: generic hostile shapes, not taken from any alert.
	f.Add("localhost")
	f.Add("LOCALHOST")
	f.Add("LocalHost")
	f.Add("127.0.0.1")
	f.Add("127.1")
	f.Add("[::1]")
	f.Add("0.0.0.0")
	f.Add("169.254.169.254")
	f.Add("100.64.0.1")
	f.Add("example.com")
	f.Add("localhost.evil.com")
	f.Add("evil.com.localhost")
	f.Add("localhost.")
	f.Add("localhost:8080/health")
	f.Add("http://localhost/")
	f.Add("https://127.0.0.1:8443/health")
	f.Add("http://[::1]:9999/x")
	f.Add("http://u@evil@localhost/")
	f.Add("")
	f.Add("://localhost")
	f.Add("\x00localhost")

	f.Fuzz(func(t *testing.T, raw string) {
		err := requireLoopbackURL(raw)
		accepted := err == nil

		// Independent judgment of loopback-ness, derived the same way
		// requireLoopbackURL itself derives its host (default to http://
		// when there is no scheme), so this flags only a genuine
		// accept-when-unsafe divergence, not a parsing difference.
		withScheme := raw
		if !strings.Contains(raw, "://") {
			withScheme = "http://" + raw
		}
		u, perr := url.Parse(withScheme)
		if perr != nil {
			if accepted {
				t.Fatalf("sast2fuzz-oracle alert=659fbe101825/c80d0c391308/76111fa0898e/c0dd1f9eeb34: requireLoopbackURL accepted %q, which does not even parse as a URL", raw)
			}
			return
		}
		host := u.Hostname()
		isLoopback := host == "localhost"
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			isLoopback = true
		}
		if accepted && !isLoopback {
			t.Fatalf("sast2fuzz-oracle alert=659fbe101825/c80d0c391308/76111fa0898e/c0dd1f9eeb34: requireLoopbackURL accepted %q (host %q), not loopback by an independent check -- probe() would be reached with InsecureSkipVerify against a non-loopback target", raw, host)
		}
	})
}
