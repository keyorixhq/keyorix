package release_test

import (
	"os/exec"
	"testing"
)

// The release docs quote the schema epoch and SBOM counts that the code and the Makefile produce.
// scripts/release/check-release-numbers.sh compares them; these tests make `go test ./...` run it,
// so a bump of currentSchemaEpoch that leaves the epoch table in docs/operator/upgrade-rollback.md
// behind fails the PR that bumps it instead of the release gate weeks later.

const numbersScript = "./check-release-numbers.sh"

// TestReleaseNumbersMatchCodeGuard runs the check on this tree: the main row of the epoch table must
// equal currentSchemaEpoch (and the SBOM counts must equal the Makefile's).
func TestReleaseNumbersMatchCodeGuard(t *testing.T) {
	out, err := exec.Command("bash", numbersScript).CombinedOutput()
	if err != nil {
		t.Fatalf("check-release-numbers.sh failed: %v\n%s", err, out)
	}
}

// TestReleaseNumbersSelfTestGuard runs the script's own red/green calibration, including the case that
// plants a wrong epoch in the main row and expects the check to fail.
func TestReleaseNumbersSelfTestGuard(t *testing.T) {
	out, err := exec.Command("bash", numbersScript, "--self-test").CombinedOutput()
	if err != nil {
		t.Fatalf("check-release-numbers.sh --self-test failed: %v\n%s", err, out)
	}
}
