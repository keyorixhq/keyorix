package egressref

import (
	"net"
	"net/url"
	"strings"
	"testing"
)

// Hostile URL spellings for the validators that decide "plaintext http is allowed only to a
// loopback host" (the scheme-only sites of docs/security/egress-inventory.md: S06 notary,
// S11 JWKS, S25 k8ssync, S28 mcp) and for the register-time host checks. Like the rest of
// this package it is imported by _test.go files only.
//
// The corpus states the expected verdict from the URL text alone, by the rules of RFC 3986 as
// net/url implements them (the scheme is case-insensitive; the host is what follows the last
// '@' of the authority; '#' and '?' end the authority; a backslash is not a delimiter). It
// never calls a validator under test.

// HostForm is one URL spelling and why it is in the corpus.
type HostForm struct {
	Name string
	URL  string
}

// PlaintextNonLoopback are http:// URLs whose effective host is NOT a loopback host (or that a
// strict parser must refuse). A validator that allows plaintext http only to loopback must
// return an error for every one of them. Several are spellings whose user-visible text starts
// with a loopback name but whose real host, per RFC 3986, is somewhere else (userinfo
// confusion, fragment/query, label suffix); the rest spell a non-loopback or ambiguous
// address in a non-canonical way.
var PlaintextNonLoopback = []HostForm{
	{"userinfo localhost", "http://localhost@evil.test/"},
	{"userinfo loopback ip", "http://127.0.0.1@evil.test/"},
	{"userinfo loopback ip with port", "http://127.0.0.1:80@evil.test:8080/"},
	{"userinfo loopback v6", "http://[::1]@evil.test/"},
	{"userinfo user:pass loopback", "http://127.0.0.1:pw@evil.test/"},
	{"label suffix localhost", "http://localhost.evil.test/"},
	{"label suffix loopback ip", "http://127.0.0.1.evil.test/"},
	{"fragment hides real host", "http://evil.test#@127.0.0.1/"},
	{"query hides real host", "http://evil.test?@127.0.0.1/"},
	{"backslash before at", "http://evil.test\\@127.0.0.1/"},
	{"backslash after loopback", "http://127.0.0.1\\@evil.test/"},
	{"decimal integer loopback", "http://2130706433/"},
	{"hex integer loopback", "http://0x7f000001/"},
	{"hex dotted loopback", "http://0x7f.0.0.1/"},
	{"octal dotted loopback", "http://0177.0.0.1/"},
	{"octal integer loopback", "http://017700000001/"},
	{"short form loopback", "http://127.1/"},
	{"trailing dot localhost", "http://localhost./"},
	{"trailing dot loopback ip", "http://127.0.0.1./"},
	{"unspecified v4", "http://0.0.0.0/"},
	{"unspecified v6", "http://[::]/"},
	{"private 10/8", "http://10.0.0.1/"},
	{"private v6 ULA", "http://[fd00::1]/"},
	{"IMDS", "http://169.254.169.254/"},
	{"IMDS decimal", "http://2852039166/"},
	{"IMDS hex", "http://0xa9fea9fe/"},
	{"IPv4-mapped private", "http://[::ffff:10.0.0.1]/"},
	{"IPv4-mapped IMDS hex", "http://[::ffff:a9fe:a9fe]/"},
	{"NAT64 IMDS", "http://[64:ff9b::a9fe:a9fe]/"},
	{"public name", "http://evil.test/"},
	{"mixed-case scheme, public name", "HtTp://evil.test/"},
	{"upper-case scheme, private ip", "HTTP://10.0.0.1/"},
	{"mixed-case scheme, imds", "hTTp://169.254.169.254/"},
}

// NotHTTPOrHTTPS are URLs a https-or-loopback-http validator must refuse because the scheme is
// neither (or is missing / opaque, so there is no authority to validate).
var NotHTTPOrHTTPS = []HostForm{
	{"empty", ""},
	{"no scheme ip", "127.0.0.1"},
	{"scheme-relative", "//127.0.0.1/"},
	{"ftp", "ftp://127.0.0.1/"},
	{"gopher", "gopher://127.0.0.1:6379/_PING"},
	{"file", "file:///etc/passwd"},
	{"javascript", "javascript:alert(1)"},
	{"opaque http", "http:127.0.0.1"},
	{"ws", "ws://127.0.0.1/"},
	{"mixed-case ftp", "FtP://127.0.0.1/"},
}

// EmptyHostHTTPS are https URLs with no host (an opaque form, or an empty authority). Whether a
// validator refuses them is site policy (most check u.Host; the JWKS scheme check does not),
// so they are not in the shared verdicts: a site that accepts one must show the request
// then fails before any dial (see oidcverify's jwks_urlforms_test.go).
var EmptyHostHTTPS = []HostForm{
	{"opaque https", "https:127.0.0.1"},
	{"empty authority", "https:///path"},
	{"empty authority, userinfo only", "https://user@/path"},
}

// HTTPSOK are https spellings every such validator must accept (the green side of the
// corpus: a guard that refuses all of it is as useless as one that refuses none).
var HTTPSOK = []HostForm{
	{"https name", "https://example.test/"},
	{"mixed-case https", "HtTpS://example.test/x"},
	{"https with port", "https://example.test:8443/x"},
	{"https public ip", "https://93.184.216.34/x"},
}

// CheckHTTPSOrLoopbackHTTP drives validate (a site's "https, or http to loopback only" URL
// check) over the whole corpus. It reports, through t, every entry whose verdict is wrong:
//
//   - a PlaintextNonLoopback or NotHTTPOrHTTPS URL that validate accepts (ACCEPTED), and
//   - a HTTPSOK URL that validate refuses (OVER-BLOCK).
//
// It does not verify that the accepted https host is later dialed under a guard, that any
// loopback spelling is accepted (sites differ on purpose: S25's config check takes only the
// name "localhost"), or anything about what the site does after validation.
func CheckHTTPSOrLoopbackHTTP(t TB, site string, validate func(raw string) error) {
	t.Helper()
	for _, f := range PlaintextNonLoopback {
		if err := validate(f.URL); err == nil {
			t.Fatalf("%s: ACCEPTED: %q (%s) was accepted; plaintext http must be allowed only to a loopback host", site, f.URL, f.Name)
		}
	}
	for _, f := range NotHTTPOrHTTPS {
		if err := validate(f.URL); err == nil {
			t.Fatalf("%s: ACCEPTED: %q (%s) was accepted; the scheme is neither https nor http", site, f.URL, f.Name)
		}
	}
	for _, f := range HTTPSOK {
		if err := validate(f.URL); err != nil {
			t.Fatalf("%s: OVER-BLOCK: %q (%s) was refused: %v", site, f.URL, f.Name, err)
		}
	}
}

// FuzzHTTPSOrLoopbackHTTP registers the corpus as seeds and the safety oracle as the fuzz
// body for a site's "https, or http to loopback only" validator:
//
//	ACCEPTED(raw) => raw parses, and (scheme is https, or scheme is http and the parsed
//	                 hostname is "localhost" or a loopback IP), and, when requireHost, Host != "".
//
// The oracle reads only net/url, never the validator. It states one direction (nothing
// unsafe is accepted); over-blocking is the table tests' job. requireHost is false for the
// one site (JWKS) whose validator checks the scheme only; its host-less case is asserted by
// effect in that package.
func FuzzHTTPSOrLoopbackHTTP(f *testing.F, validate func(raw string) error, requireHost bool) {
	f.Helper()
	for _, set := range [][]HostForm{PlaintextNonLoopback, NotHTTPOrHTTPS, EmptyHostHTTPS, HTTPSOK} {
		for _, h := range set {
			f.Add(h.URL)
		}
	}
	f.Add("http://localhost:8080/")
	f.Add("http://[::1]/")
	f.Add("http://loCALhost")
	f.Fuzz(func(t *testing.T, raw string) {
		if validate(raw) != nil {
			return
		}
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("ACCEPTED %q but net/url cannot parse it: %v", raw, err)
		}
		if requireHost && u.Host == "" {
			t.Fatalf("ACCEPTED %q with an empty host", raw)
		}
		switch u.Scheme {
		case "https":
		case "http":
			h := u.Hostname()
			// "localhost" is a DNS name, so it is case-insensitive (RFC 4343); the oracle
			// stays independent of netutil.IsLoopbackHost, which states the same rule.
			if ip := net.ParseIP(h); !(strings.EqualFold(h, "localhost") || (ip != nil && ip.IsLoopback())) {
				t.Fatalf("ACCEPTED plaintext http to non-loopback host %q (%q)", h, raw)
			}
		default:
			t.Fatalf("ACCEPTED %q with scheme %q", raw, u.Scheme)
		}
	})
}
