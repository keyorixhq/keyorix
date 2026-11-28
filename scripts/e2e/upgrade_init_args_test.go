//go:build e2e

package e2e

import (
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var finalReleaseTag = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

// The default upgrade-from tag must be a published FINAL release: a release
// candidate has no release asset on the public download URL the harness uses,
// and the test would skip instead of upgrading anything. Whether it is the
// previous minor's last patch (docs/UPGRADING.md §1a) depends on the newest
// tag, which this test cannot assert without failing every release day on
// main; it only logs the comparison when the checkout has tags. That freshness
// is therefore NOT machine-checked: move the constant when a minor ships.
func TestDefaultUpgradeFromReleaseTag(t *testing.T) {
	if !finalReleaseTag.MatchString(defaultUpgradeFromReleaseTag) {
		t.Fatalf("defaultUpgradeFromReleaseTag = %q: want a final release tag vMAJOR.MINOR.PATCH (no -rc/-beta suffix)", defaultUpgradeFromReleaseTag)
	}
	if !finalReleaseTag.MatchString(defaultMixedVersionOldTag) {
		t.Fatalf("defaultMixedVersionOldTag = %q: want a final release tag vMAJOR.MINOR.PATCH", defaultMixedVersionOldTag)
	}
	out, err := exec.Command("git", "tag", "--list", "--sort=-v:refname", "v[0-9]*.[0-9]*.[0-9]*").Output() // #nosec G204 -- fixed argv
	if err != nil {
		t.Logf("git tags unavailable (%v); not comparing the default with the newest release", err)
		return
	}
	var latest string
	for _, tag := range strings.Fields(string(out)) {
		if finalReleaseTag.MatchString(tag) {
			latest = tag
			break
		}
	}
	if latest == "" {
		t.Logf("no release tags in this checkout (shallow clone?); not comparing the default with the newest release")
		return
	}
	t.Logf("default upgrade-from tag %s, newest final release tag %s", defaultUpgradeFromReleaseTag, latest)
}

// The upgrade leg provisions with the OLD release binary, over plain HTTP. A
// binary with --dev writes the TLS baseline without it (v0.96.3 does), so the
// flag must be passed whenever the binary advertises it, and only then (a
// release that predates the flag rejects an unknown one).
func TestInitArgsForHelp(t *testing.T) {
	const cfg = "./keyorix.yaml"
	withDev := "Usage:\n  keyorix-server admin init [flags]\n\nFlags:\n      --dev   Write the relaxed DEV-ONLY config\n  -h, --help  help for init\n"
	noDev := "Usage:\n  keyorix-server admin init [flags]\n\nFlags:\n  -h, --help  help for init\n"

	if got, want := initArgsForHelp(withDev, cfg), []string{"init", "--dev", "--config", cfg}; !reflect.DeepEqual(got, want) {
		t.Errorf("binary with --dev: got %v, want %v", got, want)
	}
	if got, want := initArgsForHelp(noDev, cfg), []string{"init", "--config", cfg}; !reflect.DeepEqual(got, want) {
		t.Errorf("binary without --dev: got %v, want %v", got, want)
	}
}
