package webauthnparse

import (
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
)

// ceremony_origin_test.go pins what the two ceremony fuzz oracles
// (ceremony_fuzz_test.go) accept as "the relying party's origin": the configured
// origin up to ASCII letter case, and nothing else. The oracle used to compare
// byte-exactly, so a client-data origin such as "https://localhosT" (the same
// origin: scheme and host are case-insensitive) was reported as a credential
// created from a foreign origin. It is not one.

// TestFzOriginAllowed: ASCII case differences are the same origin; every other
// difference stays a violation, including a look-alike host written with a
// non-ASCII letter.
func TestFzOriginAllowed(t *testing.T) {
	// The reason the fold is ASCII-only: Unicode simple folding equates a
	// different (non-ASCII) host with fzOrigin, and the oracle must keep flagging it.
	if !strings.EqualFold("https://localhoſt", fzOrigin) {
		t.Fatal("premise: strings.EqualFold should equate U+017F with s, the look-alike the ASCII-only fold must keep flagging")
	}
	for _, tc := range []struct {
		origin string
		want   bool
		why    string
	}{
		{fzOrigin, true, "exact"},
		{"https://localhosT", true, "one host letter upper-cased"},
		{"https://LocalHost", true, "mixed-case host"},
		{"HTTPS://LOCALHOST", true, "upper-case scheme and host"},
		{"https://localhoſt", false, "non-ASCII look-alike for s"},
		{"https://localhost/", false, "trailing slash"},
		{"https://localhost/path", false, "path"},
		{"https://user@localhost", false, "userinfo"},
		{"https://localhost:8443", false, "other port"},
		{"https://localhost:443", false, "explicit default port is not byte-for-byte the same string"},
		{"https://localhost.", false, "trailing dot"},
		{"http://localhost", false, "other scheme"},
		{"https://localhos", false, "prefix"},
		{"https://localhostt", false, "extra letter"},
		{"", false, "empty"},
	} {
		if got := fzOriginAllowed(tc.origin); got != tc.want {
			t.Errorf("fzOriginAllowed(%q) = %v, want %v (%s)", tc.origin, got, tc.want, tc.why)
		}
	}
}

// TestCeremonyOracles_ASCIICaseOriginIsNotAViolation drives the real library with
// ceremonies whose client data carries a case-variant origin and applies the
// oracle's origin test to whatever the library accepts. It is the invariant the
// two fuzz targets check, on hand-built input: a credential or login the library
// accepts must have an origin the oracle allows. The corpus entries
// testdata/fuzz/*/ascii-case-origin run the same inputs through the fuzz targets.
func TestCeremonyOracles_ASCIICaseOriginIsNotAViolation(t *testing.T) {
	rp := fzRP(t)
	for _, origin := range []string{"https://localhosT", "https://LocalHost", "HTTPS://LOCALHOST"} {
		t.Run(origin, func(t *testing.T) {
			pcc, err := protocol.ParseCredentialCreationResponseBytes(registrationSeedsFor(t, origin)[0])
			if err != nil {
				t.Fatalf("registration does not parse: %v", err)
			}
			if _, err := rp.CreateCredential(fzUser{}, fzSession(), pcc); err != nil {
				t.Logf("library rejects this registration origin (%v): the oracle is not reached", err)
			} else if got := pcc.Response.CollectedClientData.Origin; !fzOriginAllowed(got) {
				t.Errorf("library created a credential from origin %q and the oracle flags it", got)
			}

			pcr, err := protocol.ParseCredentialRequestResponseBytes(assertionSeedFor(t, origin))
			if err != nil {
				t.Fatalf("assertion does not parse: %v", err)
			}
			if _, err := rp.ValidateLogin(fzStoredUser(t), fzSession(), pcr); err != nil {
				t.Logf("library rejects this login origin (%v): the oracle is not reached", err)
			} else if got := pcr.Response.CollectedClientData.Origin; !fzOriginAllowed(got) {
				t.Errorf("library accepted a login from origin %q and the oracle flags it", got)
			}
		})
	}
}
