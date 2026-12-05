package authzdiff

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestFuzzAuthzDiffSharesTheCalibrationShard fails when the CI packer
// (scripts/ci-test-legs.sh, weighted_shard_assignment over this package's
// authzdiff-N legs) puts FuzzAuthzDiff or TestResguardAuthzRedGreen in a
// different leg, i.e. a different test process, from TestResguardAuthzCalibrate.
//
// Why: FuzzAuthzDiff's seed#0 is checked against the absolute alloc budget in
// testdata/resguard-authz-diff.json, and under -race the first authz comparisons
// of a fresh process allocate about 1.5x that budget (seed#0 alone in a process:
// alloc_bytes=58809576 budget=38582624). It passes only once the calibration
// sweep has run in the same process before it (Fuzz* targets run after every
// Test*). #5093 re-weighted the package and the packer split the two, which
// failed authzdiff-1 in the merge queue twice (runs 47304489086, 47314141692).
// TestResguardAuthzRedGreen reuses the sweep (calibrateAuthz runs once per
// binary); apart from it the sweep would run twice.
//
// It feeds the packer the package's declared top-level Test*/Fuzz* names, the
// set `go test -list '^(Test|Fuzz)'` prints for the leg filter. What it does NOT
// verify: the -race alloc figure itself, or that a Test* added later keeps the
// first-process cost under the budget; only the shared-process placement.
func TestFuzzAuthzDiffSharesTheCalibrationShard(t *testing.T) {
	names := declaredTopLevelTests(t)
	for _, want := range []string{"FuzzAuthzDiff", "TestResguardAuthzCalibrate", "TestResguardAuthzRedGreen"} {
		if !slices.Contains(names, want) {
			t.Fatalf("%s is not declared in this package any more; update this guard and scripts/ci-test-legs.sh shard_colocations together", want)
		}
	}
	shard := packAuthzdiffLegs(t, names)
	anchor := shard["TestResguardAuthzCalibrate"]
	for _, follower := range []string{"FuzzAuthzDiff", "TestResguardAuthzRedGreen"} {
		if got := shard[follower]; got != anchor {
			t.Errorf("CI packs %s into authzdiff-%s but TestResguardAuthzCalibrate into authzdiff-%s: "+
				"they must share one test process (see scripts/ci-test-legs.sh shard_colocations)", follower, got, anchor)
		}
	}
	if t.Failed() {
		return
	}
	t.Logf("authzdiff-%s runs TestResguardAuthzCalibrate, TestResguardAuthzRedGreen and FuzzAuthzDiff (%d tests packed)", anchor, len(shard))
}

// declaredTopLevelTests lists the Test*/Fuzz* functions of this package's
// *_test.go files that `go test -list` reports: a testing.T or testing.F
// parameter, a name that is the prefix alone or continues with a non-lowercase
// letter, and never TestMain.
func declaredTopLevelTests(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob *_test.go: %v (%d files)", err, len(files))
	}
	decl := regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)(?:[^a-z(]\w*)?)\(\w+ \*testing\.[TF]\)`)
	var names []string
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range decl.FindAllStringSubmatch(string(src), -1) {
			if m[1] != "TestMain" {
				names = append(names, m[1])
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// packAuthzdiffLegs runs the CI packer for this package's sharded legs and
// returns test name -> shard.
func packAuthzdiffLegs(t *testing.T, names []string) map[string]string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	const script = `set -euo pipefail
source scripts/ci-test-legs.sh
read -r fn _ n preload <<<"$(leg_shard_spec authzdiff-1)"
LC_ALL=C sort -u | weighted_shard_assignment "$("$fn")" "$n" "$preload"`
	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = root
	cmd.Stdin = strings.NewReader(strings.Join(names, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("scripts/ci-test-legs.sh packer: %v\n%s", err, out)
	}
	shard := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		s, name, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("packer line %q is not <shard>TAB<name>", line)
		}
		shard[name] = s
	}
	if len(shard) != len(names) {
		t.Fatalf("packer placed %d of %d tests:\n%s", len(shard), len(names), out)
	}
	return shard
}
