// evaluate_fuzz_test.go — FINISH-SPLIT step 2 (docs/cli-split-inventory.md §7 PR 10): a fuzz
// target on the moved verifier, matching pkg/bundleverify's existing fuzzers. Evaluate now
// parses a token string handed to it by the thin CLI's `license install`/`status --license`
// commands (an arbitrary operator-supplied file, no server-side pre-validation) as well as
// the server's own Gate -- exactly the kind of untrusted-input boundary this repo's fuzz
// corpus targets. The one invariant that matters: Evaluate must never panic, and must never
// return a state that grants features (Grants() == true) for a token it could not verify.
package licenseverify

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// canonical maps every spelling Evaluate treats as one token (surrounding whitespace,
// non-zero trailing padding bits in a base64 part) to a single string, so the harness
// compares what Evaluate verifies rather than the raw bytes of the input. A token that
// does not split into two decodable parts is its own canonical form.
func canonical(token string) string {
	t := strings.TrimSpace(token)
	a, b, ok := strings.Cut(t, ".")
	if !ok {
		return t
	}
	pa, errA := dec(a)
	pb, errB := dec(b)
	if errA != nil || errB != nil {
		return t
	}
	return enc(pa) + "." + enc(pb)
}

const b64alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func FuzzEvaluate(f *testing.F) {
	reg := trust.NewRegistry()
	pub, priv, err := trust.GenerateKey()
	if err != nil {
		f.Fatalf("generate seed keypair: %v", err)
	}
	if err := reg.Add(trust.PurposeLicense, "lic-1", pub); err != nil {
		f.Fatalf("register seed key: %v", err)
	}
	_, otherPriv, err := trust.GenerateKey()
	if err != nil {
		f.Fatalf("generate foreign keypair: %v", err)
	}

	// The clock, grace window and deployment are pinned so every seed has a fixed,
	// independently stated verdict; a saved crasher replays the same way.
	const grace = 14 * 24 * time.Hour
	const deployment = "dep-1"
	ref := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// want records, for each token the harness signed, the state it must evaluate to
	// ("" means it must not grant). Any other token must not grant at all.
	want := map[string]State{}
	issue := func(l License, key ed25519.PrivateKey, st State) string {
		l.Licensee, l.IssuedAt, l.KeyID = "acme", ref, "lic-1"
		// Every seed carries a feature, so a state that must not grant can be seen
		// leaking it.
		if len(l.Features) == 0 {
			l.Features = []string{FeatureAirgapUpdates}
		}
		tok, ierr := Issue(l, key)
		if ierr != nil {
			f.Fatalf("issue seed token: %v", ierr)
		}
		want[canonical(tok)] = st
		f.Add(tok)
		return tok
	}
	valid := issue(License{Plan: "enterprise", Features: []string{FeatureAirgapUpdates}, NotAfter: ref.Add(90 * 24 * time.Hour)}, priv, StateActive)
	issue(License{NotAfter: ref.Add(24 * time.Hour)}, priv, StateExpiringSoon)                          // inside the expiring-soon window
	issue(License{NotAfter: ref.Add(-24 * time.Hour)}, priv, StateExpiringSoon)                         // expired, inside the grace period
	issue(License{NotAfter: ref.Add(-grace - time.Hour)}, priv, StateExpired)                           // past grace
	issue(License{NotAfter: ref.Add(-grace - 400*24*time.Hour)}, priv, StateExpired)                    // long expired
	issue(License{NotAfter: ref.Add(90 * 24 * time.Hour), DeploymentID: deployment}, priv, StateActive) // bound to this deployment
	issue(License{NotAfter: ref.Add(90 * 24 * time.Hour), DeploymentID: "dep-2"}, priv, StateInvalid)   // bound to another one
	issue(License{NotAfter: ref.Add(90 * 24 * time.Hour)}, otherPriv, StateInvalid)                     // signed by a key we do not trust
	// A token whose signature is damaged, and one whose payload no longer matches it.
	if i := strings.LastIndex(valid, "."); i > 0 && len(valid) > i+2 {
		// Flip a real bit of the decoded signature. Editing the last base64 character is
		// not enough: it carries 4 padding bits, and the lenient decoder ignores a change
		// confined to them, so about one key in four turned this seed into the valid token.
		sig, derr := dec(valid[i+1:])
		if derr != nil {
			f.Fatalf("decode seed signature: %v", derr)
		}
		sig[0] ^= 0x01
		bad := valid[:i+1] + enc(sig)
		want[canonical(bad)] = StateInvalid
		f.Add(bad)
		swapped := valid[i+1:] + "." + valid[:i]
		want[canonical(swapped)] = StateInvalid
		f.Add(swapped)
	}

	// Spellings of the valid token that Evaluate also accepts: surrounding whitespace, and
	// the last signature character with its (unused) padding bits set. Both must evaluate
	// like the token itself; canonical() maps them onto it.
	f.Add(" \n" + valid + "\t")
	if pos := strings.IndexByte(b64alphabet, valid[len(valid)-1]); pos >= 0 && pos&1 == 0 {
		f.Add(valid[:len(valid)-1] + string(b64alphabet[pos|1]))
	}

	f.Add("")
	f.Add("not-a-token")
	f.Add("..")
	f.Add(valid + ".")
	f.Add("a." + valid)

	f.Fuzz(func(t *testing.T, token string) {
		st := Evaluate(token, reg, deployment, ref, grace)
		if st.Grants() && st.State != StateActive && st.State != StateExpiringSoon {
			t.Fatalf("Grants() true for state %q, which should never grant", st.State)
		}
		// A status that does not grant must not carry the licence's features either:
		// HasFeature checks the state first today, but a caller reading Features directly
		// would otherwise see an expired or invalid licence's entitlements.
		if !st.Grants() && len(st.Features) != 0 {
			t.Fatalf("state %q does not grant but exposes features %v", st.State, st.Features)
		}
		if w, known := want[canonical(token)]; known {
			if st.State != w {
				t.Fatalf("a token the harness signed evaluated to %q (%s), want %q", st.State, st.Reason, w)
			}
			return
		}
		// Only a token the harness signed may ever validate against this registry;
		// anything else reaching Active/ExpiringSoon would mean a signature check
		// was bypassed.
		if st.Grants() {
			t.Fatalf("token %q (not signed by the harness) evaluated to a feature-granting state %q", token, st.State)
		}
	})
}
