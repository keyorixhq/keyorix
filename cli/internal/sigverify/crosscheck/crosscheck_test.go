// Package crosscheck runs the shared verdict table (sigtest.Cases) and the real
// public-good bundle through both sigverify and sigstore-go and requires the same verdict,
// except where a case is marked as a deliberate difference (sigverify stricter). It is
// its own module so sigstore-go stays out of the cli module and the keyorix binary; run it
// with `cd cli/internal/sigverify/crosscheck && GOWORK=off go test ./...`.
package crosscheck

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/sigverify"
	"github.com/keyorixhq/keyorix/cli/internal/sigverify/sigtest"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// sigstoreGo verifies with the policy cosign verify-blob applies to a keyless bundle: one
// SCT, one transparency-log entry, its integrated time as the observer timestamp, and
// exact (non-regex) identity and issuer.
func sigstoreGo(digest [32]byte, bundleJSON, rootJSON []byte, identity, issuer string) error {
	tr, err := root.NewTrustedRootFromJSON(rootJSON)
	if err != nil {
		return err
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return err
	}
	v, err := verify.NewVerifier(tr, verify.WithSignedCertificateTimestamps(1), verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		return err
	}
	id, err := verify.NewShortCertificateIdentity(issuer, "", identity, "")
	if err != nil {
		return err
	}
	_, err = v.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest[:]), verify.WithCertificateIdentity(id)))
	return err
}

func TestVerdictsMatchSigstoreGo(t *testing.T) {
	for _, c := range sigtest.Cases() {
		t.Run(c.Name, func(t *testing.T) {
			f, err := sigtest.Build(c.Options)
			if err != nil {
				t.Fatal(err)
			}
			if c.Mutate != nil {
				c.Mutate(f)
			}
			id, iss := c.Policy()
			digest := sha256.Sum256(f.Artifact)
			_, mine := sigverify.VerifyDigest(digest, f.BundleJSON(), f.RootJSON(), sigverify.Policy{Identity: id, Issuer: iss})
			theirs := sigstoreGo(digest, f.BundleJSON(), f.RootJSON(), id, iss)

			if (mine == nil) != (c.Reason == "") {
				t.Fatalf("sigverify: err = %v, want reason %q", mine, c.Reason)
			}
			wantTheirs := c.Reason == "" || c.SigstoreGoAccepts
			if (theirs == nil) != wantTheirs {
				t.Fatalf("sigstore-go: err = %v, want accepted=%v (sigverify: %v)", theirs, wantTheirs, mine)
			}
			t.Logf("sigverify: %v | sigstore-go: %v", mine, theirs)
		})
	}
}

func TestPublicGoodBundleMatchesSigstoreGo(t *testing.T) {
	dir := filepath.Join("..", "testdata")
	bundleJSON, err := os.ReadFile(filepath.Join(dir, "cosign-v3.0.6-darwin-amd64.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := os.ReadFile(filepath.Join(dir, "public-good-trusted-root.json"))
	if err != nil {
		t.Fatal(err)
	}
	var digest [32]byte
	if _, err := hex.Decode(digest[:], []byte("4c3e7af8372d3ca3296e62fa56f23fcbb5721cc6ac1827900d398f110d7cd280")); err != nil {
		t.Fatal(err)
	}
	const id, iss = "keyless@projectsigstore.iam.gserviceaccount.com", "https://accounts.google.com"
	for _, tc := range []struct {
		name     string
		digest   [32]byte
		id, iss  string
		accepted bool
	}{
		{"real bundle", digest, id, iss, true},
		{"other file", func() [32]byte { d := digest; d[31] ^= 1; return d }(), id, iss, false},
		{"other identity", digest, "keyless@projectsigstore.iam.gserviceaccount.co", iss, false},
		{"other issuer", digest, id, sigverify.GitHubActionsIssuer, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, mine := sigverify.VerifyDigest(tc.digest, bundleJSON, rootJSON, sigverify.Policy{Identity: tc.id, Issuer: tc.iss})
			theirs := sigstoreGo(tc.digest, bundleJSON, rootJSON, tc.id, tc.iss)
			if (mine == nil) != tc.accepted || (theirs == nil) != tc.accepted {
				t.Fatalf("want accepted=%v; sigverify: %v; sigstore-go: %v", tc.accepted, mine, theirs)
			}
		})
	}
}
