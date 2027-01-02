package release_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// serverBuildFiles are the files that build a server binary we ship or size:
// the release and local build targets, the container image, the edge
// cross-build and both footprint guards. A server build in them without the
// grpcnotrace tag still works, it is just several MB larger (gRPC then links
// golang.org/x/net/trace, whose html/template keeps the linker from dropping
// unused methods), so nothing else would notice.
var serverBuildFiles = []string{
	"Makefile",
	"server/Dockerfile",
	"scripts/edge/cross-build.sh",
	"scripts/ci/footprint-check.sh",
	"server/edge_footprint_test.go",
	"scripts/airgap-proof/prepare-connected.sh",
	"scripts/metrics/complexity.sh",
}

// serverBuildLine matches one command that builds or inventories ./server:
// `go build ... ./server`, a cyclonedx-gomod SBOM of `-main server`, and the
// cross-build and footprint component rows that name ./server.
var serverBuildLine = regexp.MustCompile(`go build .*\./server\b|cyclonedx-gomod app .*-main server\b|"server(-airgap)?\|\.\|\./server\||"(full|airgap)": +`)

// TestShippedServerBuildsUseGRPCNoTrace fails when a server build in
// serverBuildFiles lacks the grpcnotrace tag (directly, or through the
// Makefile's SERVER_TAGS / SERVER_AIRGAP_TAGS).
func TestShippedServerBuildsUseGRPCNoTrace(t *testing.T) {
	root := repoRoot(t)
	found := 0
	for _, f := range serverBuildFiles {
		b, err := os.ReadFile(filepath.Join(root, f)) // #nosec G304 -- fixed list of repo files
		if err != nil {
			t.Fatalf("%s: %v (the list of server build files is stale)", f, err)
		}
		n := 0
		for i, line := range joinContinuations(string(b)) {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || !serverBuildLine.MatchString(line) {
				continue
			}
			n++
			if !strings.Contains(line, "grpcnotrace") && !strings.Contains(line, "$(SERVER_TAGS)") && !strings.Contains(line, "$(SERVER_AIRGAP_TAGS)") {
				t.Errorf("%s:%d builds the server without the grpcnotrace tag:\n  %s", f, i+1, trimmed)
			}
		}
		if n == 0 {
			t.Errorf("%s: no server build line found; the pattern or the list is stale", f)
		}
		found += n
	}
	t.Logf("%d server build lines checked", found)
}

// joinContinuations splits text into lines, joining a line that ends in a
// backslash with the next (the Dockerfile's go build spans two lines). The
// index of each result is the line number of its first physical line.
func joinContinuations(text string) map[int]string {
	out := map[int]string{}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		start, line := i, lines[i]
		for strings.HasSuffix(strings.TrimRight(line, " \t"), "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(strings.TrimRight(line, " \t"), "\\") + " " + strings.TrimSpace(lines[i])
		}
		out[start] = line
	}
	return out
}
