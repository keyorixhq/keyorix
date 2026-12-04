package cliversion

import (
	"os"
	"strings"
	"testing"
)

// TestMakefileCLIInjectsCommit guards the release path: `make release` modifies a tracked
// file (server/webui/dist/index.html) before the CLI builds, so the Go toolchain's
// vcs.modified stamp reads "dirty" on every published binary. The CLI build must therefore
// inject the commit with -X, like the server does, instead of relying on the vcs.* fallback.
// It checks the Makefile text only: it does not build, and does not prove the -X path is
// the one a given target uses beyond CLI_VERSION_LDFLAGS, which every CLI build shares.
func TestMakefileCLIInjectsCommit(t *testing.T) {
	data, err := os.ReadFile("../../../Makefile")
	if err != nil {
		t.Fatalf("read root Makefile: %v", err)
	}
	var line string
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "CLI_VERSION_LDFLAGS") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("CLI_VERSION_LDFLAGS not found in the root Makefile")
	}
	const want = "github.com/keyorixhq/keyorix/cli/internal/cliversion.commit=$(GIT_COMMIT)"
	if !strings.Contains(line, want) {
		t.Fatalf("CLI_VERSION_LDFLAGS must contain -X %s so release binaries do not report -dirty; got: %s", want, line)
	}
}
