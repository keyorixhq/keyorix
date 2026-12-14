package sigverify

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/sigverify/sigtest"
)

// VerifyArtifact checks the signature over the bytes it is given and never reads
// opts.ArtifactPath, so a caller that keeps using those bytes uses exactly what was signed.
func TestVerifyArtifact(t *testing.T) {
	f, err := sigtest.Build(sigtest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bun := filepath.Join(dir, "checksums.txt.sigstore.json")
	root := filepath.Join(dir, "trusted_root.json")
	if err := os.WriteFile(bun, f.BundleJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root, f.RootJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	// ArtifactPath names a file that does not exist: it must not be read.
	opts := Options{ArtifactPath: filepath.Join(dir, "absent"), BundlePath: bun, TrustedRootPath: root, Identity: sigtest.DefaultSAN, Issuer: sigtest.DefaultIssuer}

	if _, err := VerifyArtifact(f.Artifact, opts); err != nil {
		t.Fatalf("signed bytes refused: %v", err)
	}
	other := append([]byte(nil), f.Artifact...)
	other[0] ^= 1
	if _, err := VerifyArtifact(other, opts); reasonOf(err) != ReasonArtifactMismatch {
		t.Fatalf("bytes the signature does not cover: want %s, got %v", ReasonArtifactMismatch, err)
	}
	if _, err := VerifyArtifact(make([]byte, maxArtifactSize+1), opts); reasonOf(err) != ReasonInput {
		t.Fatalf("oversized artifact: want %s, got %v", ReasonInput, err)
	}
}

func reasonOf(err error) Reason {
	if se, ok := errors.AsType[*Error](err); ok {
		return se.Reason
	}
	return ""
}
