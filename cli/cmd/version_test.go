package cmd

import (
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/cliversion"
)

// The first line is parsed by scripts and must not change; the second line names the commit
// so a tester can state exactly which binary they run.
func TestVersionOutputFormat(t *testing.T) {
	out := captureStdout(t, func() {
		if err := versionCmd.RunE(versionCmd, nil); err != nil {
			t.Fatalf("version: %v", err)
		}
	})
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d: %q", len(lines), out)
	}
	first := regexp.MustCompile(`^keyorix \S+ \(targets API version \d+\)$`)
	if !first.MatchString(lines[0]) {
		t.Fatalf("first line changed shape: %q", lines[0])
	}
	second := regexp.MustCompile(`^commit: (none|[0-9a-f]{7,40}(-dirty)?)$`)
	if !second.MatchString(lines[1]) {
		t.Fatalf("second line = %q, want \"commit: <hex>[-dirty]\" or \"commit: none\"", lines[1])
	}
	if lines[1] != "commit: "+cliversion.Commit() {
		t.Fatalf("second line %q does not report cliversion.Commit() = %q", lines[1], cliversion.Commit())
	}
}
