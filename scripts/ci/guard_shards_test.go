package ci_test

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// These tests cover the split of the repo-guards job into legs
// (CI-REPOGUARDS-SPLIT-1): scripts/ci/run-guards.sh --shard I/N on the real tree,
// and scripts/ci/guard-shards.py check, the completeness proof the repo-guards
// aggregate job runs over every leg's plan. A fake `go` on PATH passes `go list`
// to the real toolchain and records `go test` without running it, so the plans
// carry the "ran" lines the real script writes from the package list it hands to
// go test, not lines synthesised from the plan.

const guardShards = 3

const fakeGo = `#!/usr/bin/env bash
if [ "$1" = test ]; then echo "fake go test: $*"; exit 0; fi
exec "$REAL_GO" "$@"
`

// shardPlans runs run-guards.sh for shards 1..n of n (and once unsharded) with
// the fake go and returns the plan files by shard number (0 = unsharded).
func shardPlans(t *testing.T, n int) map[int]string {
	t.Helper()
	// The toolchain binary itself, not whatever `go` is on PATH: a wrapper that
	// looks `go` up on PATH again would find the fake and loop.
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skip("no go toolchain on PATH")
	}
	realGo := filepath.Join(strings.TrimSpace(string(goroot)), "bin", "go")
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3 on PATH")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGo), 0o755); err != nil { //nolint:gosec // test helper script
		t.Fatal(err)
	}
	dir := t.TempDir()
	plans := map[int]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i <= n; i++ {
		wg.Go(func() {
			plan := filepath.Join(dir, "plan-"+strconv.Itoa(i)+".tsv")
			args := []string{"scripts/ci/run-guards.sh", "--plan", plan}
			if i > 0 {
				args = append(args, "--shard", strconv.Itoa(i)+"/"+strconv.Itoa(n))
			}
			cmd := exec.Command("bash", args...) //nolint:gosec // this repo's own script
			cmd.Dir = filepath.Join("..", "..")
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "REAL_GO="+realGo, "KNOWN_FLAKE_RERUN=")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Errorf("run-guards.sh %v: %v\n%s", args[1:], err, out)
				return
			}
			mu.Lock()
			plans[i] = plan
			mu.Unlock()
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	return plans
}

func readLines(t *testing.T, path, kind string) []string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // a plan file this test wrote
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for l := range strings.Lines(string(data)) {
		if strings.HasPrefix(l, kind+"\t") {
			out = append(out, strings.TrimSuffix(l, "\n"))
		}
	}
	return out
}

func runCheck(t *testing.T, plans map[int]string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	for i, p := range plans {
		if i == 0 {
			continue
		}
		data, err := os.ReadFile(p) //nolint:gosec // a plan file this test wrote
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "repo-guards-plan-"+strconv.Itoa(i)+".tsv"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("python3", "guard-shards.py", "check", dir).CombinedOutput() //nolint:gosec // this repo's own script
	return string(out), err
}

// mutate rewrites shard i's plan through f into a new file and returns a copy of
// plans pointing at it.
func mutate(t *testing.T, plans map[int]string, i int, f func(string) string) map[int]string {
	t.Helper()
	data, err := os.ReadFile(plans[i]) //nolint:gosec // a plan file this test wrote
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "mutant.tsv")
	if err := os.WriteFile(p, []byte(f(string(data))), 0o600); err != nil {
		t.Fatal(err)
	}
	out := maps.Clone(plans)
	out[i] = p
	return out
}

// TestGuardShardsRunEveryGuardExactlyOnceCompleteness: on the real tree, the legs
// together run exactly the guard packages an unsharded run does, each once, every
// leg runs some, and the check passes; every way of losing or doubling a guard
// makes the check fail.
func TestGuardShardsRunEveryGuardExactlyOnceCompleteness(t *testing.T) {
	plans := shardPlans(t, guardShards)

	whole := readLines(t, plans[0], "ran")
	if len(whole) < 100 {
		t.Fatalf("the unsharded run ran %d guard packages; expected the whole root module (over 100)", len(whole))
	}
	var union []string
	for i := 1; i <= guardShards; i++ {
		ran := readLines(t, plans[i], "ran")
		if len(ran) == 0 {
			t.Errorf("shard %d of %d ran no guard package: the weights put everything elsewhere", i, guardShards)
		}
		union = append(union, ran...)
	}
	slices.Sort(whole)
	slices.Sort(union)
	if !slices.Equal(whole, union) {
		t.Fatalf("the %d legs together ran %d (package, regex) units, the unsharded run %d: sharding changed what runs", guardShards, len(union), len(whole))
	}
	if out, err := runCheck(t, plans); err != nil || !strings.Contains(out, "each ran exactly once") {
		t.Fatalf("check on the real legs' plans failed (err=%v):\n%s", err, out)
	}

	firstRan := regexp.MustCompile(`(?m)^ran\t[^\n]*\n`)
	cases := []struct {
		name  string
		plans map[int]string
		want  string
	}{
		{"a leg drops a guard package", mutate(t, plans, 2, func(s string) string { return firstRan.ReplaceAllStringFunc(s, onlyFirst()) }), "never ran"},
		{"a leg is missing", func() map[int]string { m := maps.Clone(plans); delete(m, 3); return m }(), "reported no plan"},
		{"a guard package runs twice", mutate(t, plans, 1, func(s string) string { return s + readLines(t, plans[2], "ran")[0] + "\n" }), "ran 2 times"},
		{"a leg runs another regex", mutate(t, plans, 3, func(s string) string {
			return regexp.MustCompile(`(?m)^(ran\t[^\t]+\t[^\t]+\t)`).ReplaceAllString(s, "${1}^TestNothing$|")
		}), "regex other than"},
		{"legs computed different plans", mutate(t, plans, 1, func(s string) string {
			return regexp.MustCompile(`(?m)^unit\t[^\n]*\n`).ReplaceAllStringFunc(s, onlyFirst())
		}), "different full plan"},
	}
	for _, c := range cases {
		out, err := runCheck(t, c.plans)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: check passed or said the wrong thing (err=%v), want %q in:\n%s", c.name, err, c.want, out)
		}
	}
}

// onlyFirst returns a ReplaceAllStringFunc callback that deletes the first match
// and keeps the rest.
func onlyFirst() func(string) string {
	done := false
	return func(m string) string {
		if done {
			return m
		}
		done = true
		return ""
	}
}

// TestGuardShardsAssignmentIsDeterministicAndBalancedCompleteness: assign gives
// every unit exactly one shard in 1..N, the same answer twice, and with weights
// spreads a heavy package away from the others.
func TestGuardShardsAssignmentIsDeterministicAndBalancedCompleteness(t *testing.T) {
	w := filepath.Join(t.TempDir(), "w.tsv")
	if err := os.WriteFile(w, []byte("*\t1\nheavy\t100\nmid\t50\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := ".\t./heavy\n.\t./mid\n.\t./a\n.\t./b\ncli\t./cmd\n"
	run := func() string {
		cmd := exec.Command("python3", "guard-shards.py", "assign", "--shards", "2", "--weights", w) //nolint:gosec // this repo's own script
		cmd.Stdin = strings.NewReader(in)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("assign: %v", err)
		}
		return string(out)
	}
	first := run()
	if second := run(); first != second {
		t.Fatalf("assign is not deterministic:\n%s\nvs\n%s", first, second)
	}
	shardOf := map[string]string{}
	for l := range strings.Lines(first) {
		f := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
		if len(f) != 4 || (f[2] != "1" && f[2] != "2") {
			t.Fatalf("bad assign line %q", l)
		}
		shardOf[f[0]+" "+f[1]] = f[2]
	}
	if len(shardOf) != 5 {
		t.Fatalf("assign returned %d units for 5 inputs:\n%s", len(shardOf), first)
	}
	if shardOf[". ./heavy"] == shardOf[". ./mid"] {
		t.Errorf("the two heaviest packages share a shard:\n%s", first)
	}
	dup := exec.Command("python3", "guard-shards.py", "assign", "--shards", "2") //nolint:gosec // this repo's own script
	dup.Stdin = strings.NewReader(".\t./a\n.\t./a\n")
	if out, err := dup.CombinedOutput(); err == nil {
		t.Errorf("assign accepted a unit listed twice:\n%s", out)
	}
}

// TestRepoGuardsJobIsShardedAndCheckedCompleteness: ci.yml runs the guards as a
// matrix whose shard count comes from the matrix itself, every leg uploads its
// plan even when its tests fail, and the job named repo-guards (the name
// build-and-test, failfast-repo-guards and the coordinator's merge script read)
// is the aggregate that checks the plans and the legs' result.
func TestRepoGuardsJobIsShardedAndCheckedCompleteness(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(data)
	job := func(name string) string {
		start := strings.Index(wf, "\n  "+name+":\n")
		if start < 0 {
			t.Fatalf("ci.yml has no job %s", name)
		}
		rest := wf[start+len(name)+4:]
		end := regexp.MustCompile(`\n  [A-Za-z0-9_-]+:\n`).FindStringIndex(rest)
		if end == nil {
			return rest
		}
		return rest[:end[0]]
	}
	leg := job("repo-guards-leg")
	for _, want := range []string{
		"strategy.job-index",
		"strategy.job-total",
		"scripts/ci/run-guards.sh --shard",
		"--plan ",
		"if: always()",
	} {
		if !strings.Contains(leg, want) {
			t.Errorf("repo-guards-leg no longer contains %q", want)
		}
	}
	agg := job("repo-guards")
	for _, want := range []string{
		"repo-guards-leg",
		"scripts/ci/guard-shards.py check",
		"needs.repo-guards-leg.result",
		"always()",
	} {
		if !strings.Contains(agg, want) {
			t.Errorf("the repo-guards aggregate no longer contains %q", want)
		}
	}
}
