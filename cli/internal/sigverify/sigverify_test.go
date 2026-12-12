package sigverify

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/cli/internal/sigverify/sigtest"
)

func without(cs []check, names ...string) []check {
	var out []check
	for _, c := range cs {
		if !slices.Contains(names, c.name) {
			out = append(out, c)
		}
	}
	return out
}

// failing runs every check on its own and returns the names of those that refuse.
func failing(st *state) []string {
	var out []string
	for _, c := range checks {
		if c.fn(st) != nil {
			out = append(out, c.name)
		}
	}
	return out
}

func buildCase(t *testing.T, c sigtest.Case) (*sigtest.Fixture, Policy) {
	t.Helper()
	f, err := sigtest.Build(c.Options)
	if err != nil {
		t.Fatalf("build fixture: %v", err)
	}
	if c.Mutate != nil {
		c.Mutate(f)
	}
	id, iss := c.Policy()
	return f, Policy{Identity: id, Issuer: iss}
}

// TestVerdictTable runs the shared verdict table: each bundle is accepted or refused with
// its expected reason, the checks that refuse it are exactly the listed ones (so each
// negative case of the brief fails for one reason only), and with those checks removed
// the same bundle is accepted, which proves the listed checks are what stops it (red
// proof by test-local mutation of the check list, no production edit).
func TestVerdictTable(t *testing.T) {
	for _, c := range sigtest.Cases() {
		t.Run(c.Name, func(t *testing.T) {
			f, pol := buildCase(t, c)
			digest := sha256.Sum256(f.Artifact)
			res, err := VerifyDigest(digest, f.BundleJSON(), f.RootJSON(), pol)

			if c.Reason == "" {
				if err != nil {
					t.Fatalf("refused a valid bundle: %v", err)
				}
				if res.Identity != pol.Identity || !res.SignedAt.Equal(time.Unix(f.Bundle.VerificationMaterial.TlogEntries[0].IntegratedTime, 0)) ||
					res.LogIndex != f.Bundle.VerificationMaterial.TlogEntries[0].LogIndex {
					t.Fatalf("result = %+v", res)
				}
			} else {
				var ve *Error
				if !errors.As(err, &ve) {
					t.Fatalf("accepted or untyped error: res=%+v err=%v", res, err)
				}
				if string(ve.Reason) != c.Reason {
					t.Fatalf("reason = %s (%s), want %s", ve.Reason, ve.Msg, c.Reason)
				}
			}

			st, err := prepare(digest, f.BundleJSON(), f.RootJSON(), pol)
			if err != nil {
				t.Fatalf("prepare: %v", err)
			}
			if got := failing(st); !slices.Equal(got, c.Fails) {
				t.Fatalf("failing checks = %v, want exactly %v", got, c.Fails)
			}
			if len(c.Fails) > 0 {
				if err := run(st, without(checks, c.Fails...)); err != nil {
					t.Fatalf("red proof: with %v removed the bundle is still refused (%v), so they are not what stops it", c.Fails, err)
				}
			}
		})
	}
}

// The brief's negative cases must each be refused by exactly one check.
func TestBriefNegativesFailOneCheck(t *testing.T) {
	brief := map[string]bool{"wrong-identity": true, "wrong-issuer": true, "certificate-time": true, "bad-inclusion-proof": true,
		"bad-checkpoint": true, "artifact-mismatch": true, "sct": true, "wrong-eku": true}
	seen := map[string]bool{}
	for _, c := range sigtest.Cases() {
		if brief[c.Reason] && len(c.Fails) == 1 {
			seen[c.Reason] = true
		}
	}
	for r := range brief {
		if !seen[r] {
			t.Errorf("no single-check negative case for %s", r)
		}
	}
}

// TestPublicGoodBundle verifies a real production bundle: cosign v3.0.6's
// cosign-darwin-amd64.sigstore.json (Rekor v1 entry with SET, inclusion proof and
// checkpoint; Fulcio certificate with an embedded SCT) against the public-good trusted
// root, which also lists a Rekor v2 Ed25519 log this verifier cannot use. Provenance in
// testdata/README.md.
func TestPublicGoodBundle(t *testing.T) {
	bundle := readTestdata(t, "cosign-v3.0.6-darwin-amd64.sigstore.json")
	root := readTestdata(t, "public-good-trusted-root.json")
	// sha256 of cosign-darwin-amd64 v3.0.6, from that release's cosign_checksums.txt.
	var digest [32]byte
	if _, err := hex.Decode(digest[:], []byte("4c3e7af8372d3ca3296e62fa56f23fcbb5721cc6ac1827900d398f110d7cd280")); err != nil {
		t.Fatal(err)
	}
	pol := Policy{Identity: "keyless@projectsigstore.iam.gserviceaccount.com", Issuer: "https://accounts.google.com"}

	res, err := VerifyDigest(digest, bundle, root, pol)
	if err != nil {
		t.Fatalf("refused the real bundle: %v", err)
	}
	if res.LogIndex != 1244821640 || res.SignedAt.Unix() != 1775512744 {
		t.Fatalf("result = %+v", res)
	}

	refuse := func(name string, d [32]byte, p Policy, want Reason) {
		t.Helper()
		_, err := VerifyDigest(d, bundle, root, p)
		var ve *Error
		if !errors.As(err, &ve) || ve.Reason != want {
			t.Errorf("%s: err = %v, want reason %s", name, err, want)
		}
	}
	other := digest
	other[0] ^= 1
	refuse("other file", other, pol, ReasonArtifactMismatch)
	refuse("other identity", digest, Policy{Identity: "keyless@projectsigstore.iam.gserviceaccount.co", Issuer: pol.Issuer}, ReasonIdentity)
	refuse("other issuer", digest, Policy{Identity: pol.Identity, Issuer: GitHubActionsIssuer}, ReasonIssuer)
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestVerifyInputs covers Verify's file handling: every unusable input is a typed refusal.
func TestVerifyInputs(t *testing.T) {
	f, err := sigtest.Build(sigtest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	art := write("checksums.txt", f.Artifact)
	bun := write("checksums.txt.sigstore.json", f.BundleJSON())
	root := write("trusted_root.json", f.RootJSON())
	ok := Options{ArtifactPath: art, BundlePath: bun, TrustedRootPath: root, Identity: sigtest.DefaultSAN, Issuer: sigtest.DefaultIssuer}
	if _, err := Verify(ok); err != nil {
		t.Fatalf("valid files refused: %v", err)
	}
	keyBundle := write("key.json", []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"publicKey":{"hint":"k"}},"messageSignature":{"signature":"AA=="}}`))
	dsse := write("dsse.json", []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"certificate":{"rawBytes":"`+
		base64.StdEncoding.EncodeToString(f.Leaf.Raw)+`"}},"dsseEnvelope":{"payload":"e30="}}`))
	oldMedia := write("old.json", []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.0"}`))
	// A symlink to the bundle is followed (Kubernetes Secret volumes are symlinks).
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(bun, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(Options{ArtifactPath: art, BundlePath: link, TrustedRootPath: root, Identity: sigtest.DefaultSAN, Issuer: sigtest.DefaultIssuer}); err != nil {
		t.Fatalf("symlinked bundle refused: %v", err)
	}
	big := write("big.json", make([]byte, maxBundleSize+1))

	for _, tc := range []struct {
		name string
		mod  func(*Options)
		want Reason
	}{
		{"no identity", func(o *Options) { o.Identity = "" }, ReasonInput},
		{"no issuer", func(o *Options) { o.Issuer = "" }, ReasonInput},
		{"artifact missing", func(o *Options) { o.ArtifactPath = filepath.Join(dir, "nope") }, ReasonInput},
		{"bundle missing", func(o *Options) { o.BundlePath = filepath.Join(dir, "nope.json") }, ReasonBundleMissing},
		{"bundle too large", func(o *Options) { o.BundlePath = big }, ReasonBundleInvalid},
		{"bundle not JSON", func(o *Options) { o.BundlePath = art }, ReasonBundleInvalid},
		{"bundle signed with a bare key", func(o *Options) { o.BundlePath = keyBundle }, ReasonBundleInvalid},
		{"bundle holds a DSSE attestation", func(o *Options) { o.BundlePath = dsse }, ReasonBundleInvalid},
		{"unsupported bundle media type", func(o *Options) { o.BundlePath = oldMedia }, ReasonBundleInvalid},
		{"no trusted root", func(o *Options) { o.TrustedRootPath = "" }, ReasonRootInvalid},
		{"trusted root not JSON", func(o *Options) { o.TrustedRootPath = art }, ReasonRootInvalid},
		{"trusted root is the bundle", func(o *Options) { o.TrustedRootPath = bun }, ReasonRootInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := ok
			tc.mod(&o)
			_, err := Verify(o)
			var ve *Error
			if !errors.As(err, &ve) || ve.Reason != tc.want {
				t.Fatalf("err = %v, want reason %s", err, tc.want)
			}
		})
	}
}

// TestStaleRootNamesWindows: a root without the issuing CA says so and lists its windows.
func TestStaleRootNamesWindows(t *testing.T) {
	f, err := sigtest.Build(sigtest.Options{UntrustedCA: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyDigest(sha256.Sum256(f.Artifact), f.BundleJSON(), f.RootJSON(), Policy{sigtest.DefaultSAN, sigtest.DefaultIssuer})
	var ve *Error
	if !errors.As(err, &ve) || ve.Reason != ReasonRootStale || len(ve.Detail) < 2 {
		t.Fatalf("err = %#v", err)
	}
}
