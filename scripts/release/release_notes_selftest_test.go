package release_test

import "testing"

// release-notes-selftest.sh renders release bodies for fixture repositories, including (case 8,
// TRUST-FP-RELEASE-1) the trust key fingerprint block that must equal the reference file the
// release check reads. Nothing else ran it, so a change to release-notes.sh or to the block went
// unchecked; this makes `go test ./scripts/release` run it. No network: it builds its own repos.
func TestReleaseNotesSelfTest(t *testing.T) {
	requireTools(t)
	runSelfTest(t, "./release-notes-selftest.sh")
}
