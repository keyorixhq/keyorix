//go:build !windows

package dast_test

import (
	"os/exec"
	"testing"
)

// check-release-archive-checksums.sh is the guard: no Dockerfile in the repo downloads a release archive
// (.zip, .tar.gz, .tgz, ...) with wget or curl without a sha256sum -c / shasum -a 256 -c before the
// archive is used (scripts/dast/Dockerfile.scanner unzipped the nuclei release unchecked). These subtests
// make `go test ./...` run it. No network: it only reads the Dockerfiles.

func runGuard(t *testing.T, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	out, err := exec.Command("bash", append([]string{"./check-release-archive-checksums.sh"}, args...)...).CombinedOutput() //nolint:gosec // repo-local guard script
	if err != nil {
		t.Fatalf("check-release-archive-checksums.sh %v: %v\n%s", args, err, out)
	}
	t.Logf("%s", out)
}

// TestNoUnverifiedReleaseArchiveDownloadInDockerfiles scans every tracked Dockerfile of the repo.
func TestNoUnverifiedReleaseArchiveDownloadInDockerfiles(t *testing.T) {
	runGuard(t)
}

// TestReleaseArchiveGuardSelfTest proves the guard is red on a download with no check, a check after the
// unpack, a check in a later RUN and an ADD without --checksum, and green on the verified forms, so a
// green scan above means something.
func TestReleaseArchiveGuardSelfTest(t *testing.T) {
	runGuard(t, "--self-test")
}
