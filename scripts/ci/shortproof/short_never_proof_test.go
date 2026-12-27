package shortproof_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// -short is a session convenience, never a proof (server/faultops
// INV-FAULTOPS-short-is-not-proof). The heaviest server/faultops security
// sweeps skip under testing.Short(), so every CI leg that is meant to prove
// something must run them in full: scripts/ci-test-legs.sh (the shard legs),
// scripts/ci/run-guards.sh (the guard preflight) and the test-suite job of
// .github/workflows/ci.yml must never pass -short to go test.
//
// The one place CI does use -short on purpose is the pull_request quick tier
// (jobs test-quick-root and test-quick-cli in ci.yml): fast feedback that the
// merge queue's test-suite run re-proves in full before anything reaches main.
// Those two jobs are the only exemption, named below; a -short anywhere else in
// ci.yml, and any -short in the two scripts, fails.
//
// This lives in its own package on purpose: scripts/ci takes over ten minutes
// to test, so a file added there makes the SonarCloud PR coverage step (go test
// -timeout 600s on every changed package) time out, and starve server/faultops
// running beside it.
//
// What this does NOT cover: a -short supplied indirectly (an environment
// variable such as GOFLAGS, a variable expanded from another file) or a new
// workflow file under .github/workflows/. It reads the three files as text.

var shortFlagRe = regexp.MustCompile(`(^|[\s"'=:])--?(test\.)?short(=\S+)?($|[\s"'])`)

var ciYmlJobRe = regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*$`)

// shortExemptJobs are the ci.yml jobs allowed to run go test -short.
var shortExemptJobs = map[string]bool{
	"test-quick-root": true,
	"test-quick-cli":  true,
}

// shortFlagFindings returns "file:line: text" for every non-comment line of
// text that carries a -short flag. With jobAware set, text is a workflow file
// and lines inside an exempt job are skipped.
func shortFlagFindings(name, text string, jobAware bool) []string {
	var out []string
	job := ""
	for i, line := range strings.Split(text, "\n") {
		if jobAware {
			if m := ciYmlJobRe.FindStringSubmatch(line); m != nil {
				job = m[1]
			}
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if !shortFlagRe.MatchString(line) {
			continue
		}
		if jobAware && shortExemptJobs[job] {
			continue
		}
		out = append(out, name+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
	}
	return out
}

func TestShortNeverPassedByProofLegs(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	files := []struct {
		rel      string
		jobAware bool
		mustHave string // liveness: the file still has the thing this guard is about
	}{
		{"scripts/ci-test-legs.sh", false, "go test"},
		{"scripts/ci/run-guards.sh", false, "go test"},
		{".github/workflows/ci.yml", true, "\n  test-suite:"},
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, f.rel))
		if err != nil {
			t.Fatalf("read %s: %v (the guard cannot silently stop covering it)", f.rel, err)
		}
		text := string(b)
		if !strings.Contains(text, f.mustHave) {
			t.Fatalf("%s no longer contains %q: update this guard, do not let it go vacuous", f.rel, f.mustHave)
		}
		for _, fnd := range shortFlagFindings(f.rel, text, f.jobAware) {
			t.Errorf("-short passed to go test where the full run is the proof (INV-FAULTOPS-short-is-not-proof): %s", fnd)
		}
	}
}

// Calibration: the detector must be red on the shapes a planted -short takes
// and green on the quick-tier exemption and on comments.
func TestShortNeverPassedByProofLegs_Calibration(t *testing.T) {
	red := map[string]string{
		"bare":        "  go test -short ./server/faultops",
		"double dash": "go test --short ./x",
		"test. form":  "go test -test.short ./x",
		"value form":  "go test -short=true ./x",
		"quoted":      `go test "-short" ./x`,
		"in a var":    `GOTEST_FLAGS="-count=1 -short"`,
	}
	for name, line := range red {
		if got := shortFlagFindings("x.sh", line, false); len(got) != 1 {
			t.Errorf("%s: want 1 finding for %q, got %v", name, line, got)
		}
	}
	green := map[string]string{
		"comment":      "# the quick tier runs go test -short",
		"other flag":   "go test -shortcut ./x",
		"other flag 2": "git diff --shortstat",
		"no flag":      "go test -count=1 ./x",
	}
	for name, line := range green {
		if got := shortFlagFindings("x.sh", line, false); len(got) != 0 {
			t.Errorf("%s: want no finding for %q, got %v", name, line, got)
		}
	}

	yml := "jobs:\n" +
		"  test-quick-root:\n" +
		"    steps:\n" +
		"      - run: go test -short ./a\n" +
		"  test-suite:\n" +
		"    steps:\n" +
		"      - run: go test -short ./b\n"
	got := shortFlagFindings("ci.yml", yml, true)
	if len(got) != 1 || !strings.Contains(got[0], "./b") {
		t.Errorf("ci.yml: want exactly the test-suite line flagged, got %v", got)
	}
}
