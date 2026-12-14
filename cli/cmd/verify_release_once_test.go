package cmd

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/sigverify/sigtest"
	"github.com/keyorixhq/keyorix/internal/releaseverify"
)

// TestVerifyReleaseCommand_ChecksumsABASwap is issue #5536: checksums.txt is swapped
// A-B-A around the file check. The signature check and any later re-read see the signed
// list (A); the file check sees a list (B) that vouches for attacker content. The command
// must compare the files with the list the signature covers, so the attacker file is a
// mismatch and nothing is reported as verified.
func TestVerifyReleaseCommand_ChecksumsABASwap(t *testing.T) {
	const victim, evil = "keyorix_linux_amd64", "attacker build"
	dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
	if err := os.WriteFile(filepath.Join(dir, victim), []byte(evil), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "checksums.txt")
	signed, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var swapped strings.Builder
	for l := range strings.Lines(string(signed)) {
		if strings.HasSuffix(l, "  "+victim+"\n") {
			l = fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(evil)), victim)
		}
		swapped.WriteString(l)
	}
	verifyReleaseFiles = func(manifest []byte, d string) (*releaseverify.Result, error) {
		if err := os.WriteFile(p, []byte(swapped.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(p, signed, 0o600); err != nil {
				t.Fatal(err)
			}
		}()
		return releaseverify.VerifyManifest(manifest, d)
	}

	code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
	if code != exitFailure {
		t.Errorf("exit %d, want %d (stderr %q)", code, exitFailure, errs)
	}
	if strings.Contains(out, "ok        "+victim+"\n") || strings.Contains(out, "SIGNATURE VERIFIED") || strings.Contains(out, "CHECKSUMS OK") {
		t.Errorf("attacker content for %s was reported as verified:\n%s", victim, out)
	}
	if !strings.Contains(out, "MISMATCH  "+victim+": ") || !strings.Contains(errs, "NOT VERIFIED: 1 mismatch") {
		t.Errorf("want %s reported as a mismatch against the signed list; stderr %q\n%s", victim, errs, out)
	}
}
