package release_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

// These tests pin the release workflows' guards from the RC threat review
// (RELEASE-TAG-GUARD-1: T-02, T-03, T-07, T-13, T-14, T-17, T-21). Where a guard
// is a shell step, the test runs the real step script, extracted from the
// workflow, with `gh`, `git`, `cosign` or the readback stubbed; where it is
// workflow structure (job order, build arguments, image tag rules), it checks
// that structure. They do not prove GitHub, cosign or buildx behave as
// documented: the release-dry-run job on a PR and the next real tag do that.

type wfStep struct {
	Name string         `yaml:"name"`
	Uses string         `yaml:"uses"`
	Run  string         `yaml:"run"`
	With map[string]any `yaml:"with"`
}

// needsList accepts both `needs: job` and `needs: [a, b]`.
type needsList []string

func (n *needsList) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		*n = needsList{value.Value}
		return nil
	}
	var list []string
	if err := value.Decode(&list); err != nil {
		return err
	}
	*n = list
	return nil
}

type wfJob struct {
	Needs       needsList `yaml:"needs"`
	Permissions any       `yaml:"permissions"`
	Steps       []wfStep  `yaml:"steps"`
}

// tagTriggers holds `on.push.tags`; it accepts every shape `on:` takes (a
// scalar, a list, or a mapping without push) as "no tag trigger".
type tagTriggers []string

func (tt *tagTriggers) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return nil
	}
	var events map[string]yaml.Node
	if err := value.Decode(&events); err != nil {
		return err
	}
	push, ok := events["push"]
	if !ok || push.Kind != yaml.MappingNode {
		return nil
	}
	var p struct {
		Tags []string `yaml:"tags"`
	}
	if err := push.Decode(&p); err != nil {
		return err
	}
	*tt = p.Tags
	return nil
}

type workflowFile struct {
	On          tagTriggers      `yaml:"on"`
	Permissions any              `yaml:"permissions"`
	Jobs        map[string]wfJob `yaml:"jobs"`
}

func repoPath(name string) string { return filepath.Join("..", "..", name) }

func loadWorkflowFile(t *testing.T, name string) workflowFile {
	t.Helper()
	raw, err := os.ReadFile(repoPath(filepath.Join(".github", "workflows", name))) // #nosec G304 -- fixed workflow names from this file
	if err != nil {
		t.Fatal(err)
	}
	var w workflowFile
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return w
}

func jobOf(t *testing.T, w workflowFile, file, job string) wfJob {
	t.Helper()
	j, ok := w.Jobs[job]
	if !ok {
		t.Fatalf("%s has no job %q", file, job)
	}
	return j
}

// stepIndex returns the index of the step whose name starts with prefix, or -1.
func stepIndex(j wfJob, prefix string) int {
	for i, s := range j.Steps {
		if strings.HasPrefix(s.Name, prefix) {
			return i
		}
	}
	return -1
}

func stepOf(t *testing.T, j wfJob, file, prefix string) wfStep {
	t.Helper()
	i := stepIndex(j, prefix)
	if i < 0 {
		t.Fatalf("%s has no step named %q...", file, prefix)
	}
	return j.Steps[i]
}

func requireShellTools(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range append([]string{"bash", "sh"}, tools...) {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
}

func writeExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil { //nolint:gosec // test stub must be executable
		t.Fatal(err)
	}
}

// runStep runs a workflow `run:` script the way a step without `shell:` runs on
// ubuntu (bash -e), in dir, with stubDir first on PATH. It returns the combined
// output and whether the script exited 0.
func runStep(t *testing.T, script, dir, stubDir string, env ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command("bash", "-e", "-c", script) //nolint:gosec // script is this repo's own workflow step
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), gitEnv(dir)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func gitEnv(home string) []string {
	return []string{
		"HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
	}
}

// T-02, T-03: nothing is built or published unless the tag has the release
// shape and its commit is on main; the chart waits for the binaries.
func TestReleasePreflightGatesTagShapeAndMain(t *testing.T) {
	requireShellTools(t, "git")
	w := loadWorkflowFile(t, "release.yml")
	script := preflightScript(t, w, "release.yml")
	for _, c := range []struct {
		job  string
		want []string
	}{
		{"build-and-release", []string{"preflight"}},
		{"publish-chart", []string{"preflight", "build-and-release"}},
	} {
		got := jobOf(t, w, "release.yml", c.job).Needs
		for _, n := range c.want {
			if !slices.Contains(got, n) {
				t.Errorf("release.yml job %s needs %v, must include %q", c.job, got, n)
			}
		}
	}

	runPreflightTable(t, script, false)
}

// preflightScript checks the shape of a workflow's preflight job (a full-depth
// checkout, because a shallow clone cannot answer merge-base --is-ancestor) and
// returns its tag-check script.
func preflightScript(t *testing.T, w workflowFile, file string) string {
	t.Helper()
	pre := jobOf(t, w, file, "preflight")
	if co := pre.Steps[0]; !strings.HasPrefix(co.Uses, "actions/checkout@") || co.With["fetch-depth"] != 0 {
		t.Errorf("%s preflight checkout must use fetch-depth: 0 (got %v): a shallow clone cannot answer merge-base --is-ancestor", file, co.With["fetch-depth"])
	}
	return stepOf(t, pre, file, "Tag shape and tag on main").Run
}

// runPreflightTable runs a preflight script against a real temporary git
// repository, on and off main, for every tag shape. branchRefs is true for a
// script that must let a non-tag ref (nightly build, manual run) through.
func runPreflightTable(t *testing.T, script string, branchRefs bool) {
	t.Helper()
	// A repository whose origin main holds commit onMain; offMain is on a branch only.
	root := t.TempDir()
	origin := filepath.Join(root, "origin.git")
	work := filepath.Join(root, "work")
	git(t, root, "init", "-q", "--bare", "-b", "main", origin)
	git(t, root, "init", "-q", "-b", "main", work)
	git(t, work, "commit", "-q", "--allow-empty", "-m", "on main")
	onMain := git(t, work, "rev-parse", "HEAD")
	git(t, work, "remote", "add", "origin", origin)
	git(t, work, "push", "-q", "origin", "main")
	git(t, work, "switch", "-q", "-c", "side")
	git(t, work, "commit", "-q", "--allow-empty", "-m", "side branch only")
	offMain := git(t, work, "rev-parse", "HEAD")

	type preflightCase struct {
		refType, name, sha string
		ok                 bool
		why                string
	}
	var cases []preflightCase
	for _, c := range []struct {
		tag, sha string
		ok       bool
		why      string
	}{
		{"v1.2.3", onMain, true, ""},
		{"v0.0.0", onMain, true, ""},
		{"v0.98.0-rc.1", onMain, true, ""},
		{"v10.20.30-rc.12", onMain, true, ""},
		{"v1.2.3", offMain, false, "not on main"},
		{"v0.98.0-rc.1", offMain, false, "not on main"},
		{"v0.98.0-rc1", onMain, false, "not a release tag"},
		{"v0.98.0-RC.1", onMain, false, "not a release tag"},
		{"v0.98.0rc.1", onMain, false, "not a release tag"},
		{"v0.98.0-beta.1", onMain, false, "not a release tag"},
		{"v0.98.0-rc.1-hotfix", onMain, false, "not a release tag"},
		{"v1.2", onMain, false, "not a release tag"},
		{"1.2.3", onMain, false, "not a release tag"},
		{"vfoo", onMain, false, "not a release tag"},
		{"v01.2.3", onMain, false, "not a release tag"},
		{"v1.02.3", onMain, false, "not a release tag"},
		{"v1.2.3-rc.01", onMain, false, "not a release tag"},
	} {
		cases = append(cases, preflightCase{"tag", c.tag, c.sha, c.ok, c.why})
	}
	if branchRefs {
		// Not a tag run: the nightly schedule and a manual run on a branch build
		// VERSION=main, so there is no tag to check and nothing release-shaped.
		cases = append(cases,
			preflightCase{"branch", "main", onMain, true, ""},
			preflightCase{"branch", "side", offMain, true, ""},
			preflightCase{"branch", "v1.2.3", offMain, true, ""},
		)
	}

	for _, c := range cases {
		t.Run(c.refType+"/"+c.name+"@"+map[bool]string{true: "main", false: "side"}[c.sha == onMain], func(t *testing.T) {
			env := append(gitEnv(work), "GITHUB_REF_TYPE="+c.refType, "GITHUB_REF_NAME="+c.name, "GITHUB_SHA="+c.sha)
			out, ok := runStep(t, script, work, root, env...)
			if ok != c.ok {
				t.Fatalf("preflight for %s %s at %s: exit ok=%v, want %v\n%s", c.refType, c.name, c.sha[:8], ok, c.ok, out)
			}
			if !c.ok && !strings.Contains(out, c.why) {
				t.Errorf("preflight refused %s but did not say %q:\n%s", c.name, c.why, out)
			}
		})
	}
}

// dockerPublishImageJobs are the jobs that push and sign images; each must wait
// for the preflight job (T-02, T-03: the same off-main tag that release.yml now
// refuses must not publish images either).
var dockerPublishImageJobs = []string{
	"build-and-push",
	"build-and-push-server-airgap",
	"build-and-push-k8s-sync",
	"build-and-push-operator",
	"build-and-push-mcp",
	"build-and-push-web",
}

// T-02, T-03 for images: docker-publish.yml starts on the same `v*` tag push as
// release.yml, so it needs its own gate. A non-tag run (nightly, manual on a
// branch) passes through, a tag run needs the release shape and a commit on main.
func TestDockerPublishPreflightGatesTagShapeAndMain(t *testing.T) {
	requireShellTools(t, "git")
	w := loadWorkflowFile(t, "docker-publish.yml")
	script := preflightScript(t, w, "docker-publish.yml")
	for _, job := range dockerPublishImageJobs {
		if got := jobOf(t, w, "docker-publish.yml", job).Needs; !slices.Contains(got, "preflight") {
			t.Errorf("docker-publish.yml job %s needs %v, must include \"preflight\"", job, got)
		}
	}
	runPreflightTable(t, script, true)
}

// The tag-check lines are the same in both workflows, so the two cannot drift
// into accepting different tags; docker-publish.yml only adds the non-tag
// pass-through in front.
func TestPreflightTagCheckIsIdenticalInReleaseAndDockerPublish(t *testing.T) {
	rel := preflightScript(t, loadWorkflowFile(t, "release.yml"), "release.yml")
	dock := preflightScript(t, loadWorkflowFile(t, "docker-publish.yml"), "docker-publish.yml")
	if !strings.Contains(dock, strings.TrimSpace(rel)) {
		t.Errorf("docker-publish.yml preflight must contain release.yml's tag-check lines unchanged.\nrelease.yml:\n%s\ndocker-publish.yml:\n%s", rel, dock)
	}
}

// writesPublishScope reports whether a permissions value grants write on a publishing scope.
func writesPublishScope(perms any) bool {
	switch p := perms.(type) {
	case string:
		return p == "write-all"
	case map[string]any:
		for _, scope := range []string{"contents", "packages", "id-token"} {
			if p[scope] == "write" {
				return true
			}
		}
	}
	return false
}

// needsTransitively reports whether job (transitively) needs target.
func needsTransitively(w workflowFile, job, target string, seen map[string]bool) bool {
	if seen[job] {
		return false
	}
	seen[job] = true
	for _, n := range w.Jobs[job].Needs {
		if n == target || needsTransitively(w, n, target, seen) {
			return true
		}
	}
	return false
}

// T-02, T-03 as a class: any workflow that starts on a tag push and has a job
// able to publish (contents/packages/id-token write) must make that job wait for
// a `preflight` job. A new tag-triggered publisher without one fails here.
func TestEveryTagTriggeredPublisherNeedsPreflight(t *testing.T) {
	files, err := filepath.Glob(repoPath(filepath.Join(".github", "workflows", "*.yml")))
	if err != nil {
		t.Fatal(err)
	}
	tagWorkflows := 0
	for _, f := range files {
		name := filepath.Base(f)
		w := loadWorkflowFile(t, name)
		if len(w.On) == 0 {
			continue
		}
		tagWorkflows++
		for jobName, job := range w.Jobs {
			perms := job.Permissions
			if perms == nil {
				perms = w.Permissions
			}
			if jobName == "preflight" || !writesPublishScope(perms) {
				continue
			}
			if !needsTransitively(w, jobName, "preflight", map[string]bool{}) {
				t.Errorf("%s runs on tag pushes (%v) and job %s can publish (contents/packages/id-token: write) but does not need a preflight job: an off-main or misshaped tag would build and sign through it", name, []string(w.On), jobName)
			}
		}
	}
	for _, must := range []string{"release.yml", "docker-publish.yml"} {
		if len(loadWorkflowFile(t, must).On) == 0 {
			t.Errorf("%s no longer has an on.push.tags trigger: this test would check nothing for it", must)
		}
	}
	if tagWorkflows < 2 {
		t.Errorf("found %d tag-triggered workflows, want at least release.yml and docker-publish.yml", tagWorkflows)
	}
}

// T-14, T-03: an existing release is never touched; every tag name with a `-`
// is a pre-release and not Latest.
func TestReleasePublishNeverReplacesAssetsAndDashIsPrerelease(t *testing.T) {
	requireShellTools(t)
	w := loadWorkflowFile(t, "release.yml")
	script := stepOf(t, jobOf(t, w, "release.yml", "build-and-release"), "release.yml", "Publish to the GitHub Release").Run

	run := func(t *testing.T, tag string, exists bool) (string, bool, string) {
		t.Helper()
		dir := t.TempDir()
		stubs := filepath.Join(dir, "stubs")
		log := filepath.Join(dir, "gh.log")
		writeExec(t, filepath.Join(stubs, "gh"), `#!/bin/sh
printf '%s\n' "$*" >> "$GH_LOG"
if [ "$1 $2" = "release view" ]; then [ "$GH_EXISTS" = 1 ]; exit; fi
exit 0
`)
		writeExec(t, filepath.Join(stubs, "git"), "#!/bin/sh\nexit 0\n")
		writeExec(t, filepath.Join(dir, "scripts", "release", "release-notes.sh"), `#!/bin/sh
if [ "$1" = --previous-tag ]; then echo v0.0.1; else echo notes; fi
`)
		writeExec(t, filepath.Join(dir, "dist", "keyorix_linux_amd64"), "bin")
		exists01 := "0"
		if exists {
			exists01 = "1"
		}
		out, ok := runStep(t, script, dir, stubs,
			"GITHUB_REF_NAME="+tag, "GITHUB_REPOSITORY=keyorixhq/keyorix", "RUNNER_TEMP="+dir,
			"GH_TOKEN=x", "GH_LOG="+log, "GH_EXISTS="+exists01)
		calls, _ := os.ReadFile(log) // #nosec G304 -- file in the test's temp dir
		return out, ok, string(calls)
	}

	t.Run("existing release", func(t *testing.T) {
		out, ok, calls := run(t, "v1.2.3", true)
		if ok {
			t.Errorf("publish step exited 0 for a release that exists; it must fail and replace nothing\n%s", out)
		}
		if strings.Contains(calls, "release upload") || strings.Contains(calls, "release create") || strings.Contains(calls, "--clobber") {
			t.Errorf("publish step changed an existing release:\n%s", calls)
		}
		if !strings.Contains(out, "exists") {
			t.Errorf("publish step did not say the release exists:\n%s", out)
		}
	})
	for _, c := range []struct {
		tag        string
		prerelease bool
	}{
		{"v1.2.3", false},
		{"v1.2.3-rc.1", true},
		{"v1.2.3-rc1", true},
		{"v1.2.3-beta.1", true},
	} {
		t.Run("new "+c.tag, func(t *testing.T) {
			out, ok, calls := run(t, c.tag, false)
			if !ok {
				t.Fatalf("publish step failed for a new release %s:\n%s", c.tag, out)
			}
			var create string
			for line := range strings.SplitSeq(calls, "\n") {
				if strings.HasPrefix(line, "release create ") {
					create = line
				}
			}
			if create == "" {
				t.Fatalf("no `gh release create` for %s:\n%s", c.tag, calls)
			}
			isPre := strings.Contains(create, "--prerelease") && strings.Contains(create, "--latest=false")
			if isPre != c.prerelease {
				t.Errorf("%s: pre-release and not Latest = %v, want %v\n%s", c.tag, isPre, c.prerelease, create)
			}
		})
	}
}

// T-21: the signing step writes a Sigstore protobuf bundle into dist/ (so it is
// published with the other assets) and fails if cosign did not write it.
func TestReleaseSignsChecksumsWithOfflineBundle(t *testing.T) {
	requireShellTools(t)
	w := loadWorkflowFile(t, "release.yml")
	job := jobOf(t, w, "release.yml", "build-and-release")
	script := stepOf(t, job, "release.yml", "Sign checksums.txt").Run
	if !strings.Contains(stepOf(t, job, "release.yml", "Publish to the GitHub Release").Run, `gh release create "$GITHUB_REF_NAME" dist/*`) {
		t.Fatal("the publish step no longer uploads dist/*: the bundle written to dist/ would not be published")
	}
	verifier, err := os.ReadFile(repoPath("cli/cmd/verify_release.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(verifier), "checksums.txt.sigstore.json") {
		t.Fatal("keyorix verify-release no longer looks for checksums.txt.sigstore.json: align the bundle name in release.yml")
	}

	// The stub writes every file named by --output-signature, --output-certificate
	// and (unless COSIGN_DROP_BUNDLE=1, an older cosign) --bundle.
	cosign := `#!/bin/sh
printf '%s\n' "$*" > "$COSIGN_LOG"
while [ $# -gt 0 ]; do
  case "$1" in
    --output-signature|--output-certificate) echo x > "$2"; shift ;;
    --bundle) [ "$COSIGN_DROP_BUNDLE" = 1 ] || echo '{}' > "$2"; shift ;;
  esac
  shift
done
`
	for _, c := range []struct {
		name string
		drop bool
	}{{"bundle written", false}, {"cosign drops the bundle", true}} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			stubs := filepath.Join(dir, "stubs")
			writeExec(t, filepath.Join(stubs, "cosign"), cosign)
			writeExec(t, filepath.Join(dir, "dist", "checksums.txt"), "sums")
			log := filepath.Join(dir, "cosign.log")
			drop := "0"
			if c.drop {
				drop = "1"
			}
			out, ok := runStep(t, script, dir, stubs, "COSIGN_LOG="+log, "COSIGN_DROP_BUNDLE="+drop)
			args, _ := os.ReadFile(log) // #nosec G304 -- file in the test's temp dir
			if c.drop {
				if ok {
					t.Errorf("signing step exited 0 although no bundle was written\n%s", out)
				}
				return
			}
			if !ok {
				t.Fatalf("signing step failed: %s", out)
			}
			if !strings.Contains(string(args), "--new-bundle-format") {
				t.Errorf("cosign sign-blob without --new-bundle-format writes the old JSON bundle, which keyorix verify-release refuses: %s", args)
			}
			for _, f := range []string{"checksums.txt.sig", "checksums.txt.pem", "checksums.txt.sigstore.json"} {
				if _, err := os.Stat(filepath.Join(dir, "dist", f)); err != nil {
					t.Errorf("signing step did not produce dist/%s (cosign args: %s)", f, args)
				}
			}
		})
	}
}

const readbackStep = "Read the embedded trust keys back from the binaries"

// releaseBinaries is what `make release` puts in dist/: the ten binaries that
// embed the trust keys, plus files the readback must leave alone.
var (
	keyBinaries = []string{
		"keyorix_linux_amd64", "keyorix_linux_arm64", "keyorix_darwin_amd64", "keyorix_darwin_arm64",
		"keyorix-server_linux_amd64", "keyorix-server_linux_arm64", "keyorix-server_darwin_amd64", "keyorix-server_darwin_arm64",
		"keyorix-server-airgap_linux_amd64", "keyorix-server-airgap_linux_arm64",
	}
	otherDist = []string{
		"keyorix-migrate_linux_amd64", "keyorix_linux_amd64_sbom.cdx.json",
		"keyorix-server_linux_amd64_sbom.cdx.json", "keyorix-server-airgap_linux_amd64_sbom.cdx.json", "checksums.txt",
	}
)

// T-17: every binary that embeds the trust keys is read back against
// deploy/trust after `make release` and before anything is attested or signed;
// the dry run runs the identical step on every PR.
func TestReleaseReadsTrustKeysBackBeforeSigning(t *testing.T) {
	requireShellTools(t)
	w := loadWorkflowFile(t, "release.yml")
	job := jobOf(t, w, "release.yml", "build-and-release")
	rb, mk := stepIndex(job, readbackStep), stepIndex(job, "Cross-compile release binaries")
	if rb < 0 {
		t.Fatalf("release.yml build-and-release has no step %q", readbackStep)
	}
	for _, later := range []string{"Generate SLSA build provenance", "Sign checksums.txt", "Publish to the GitHub Release"} {
		if i := stepIndex(job, later); i < 0 || !(mk < rb && rb < i) {
			t.Errorf("the readback (step %d) must run after `make release` (step %d) and before %q (step %d)", rb, mk, later, i)
		}
	}
	script := job.Steps[rb].Run

	dry := loadWorkflowFile(t, "release-dry-run.yml")
	dj := jobOf(t, dry, "release-dry-run.yml", "release-dry-run")
	if got := stepOf(t, dj, "release-dry-run.yml", readbackStep).Run; got != script {
		t.Errorf("release-dry-run.yml's %q differs from release.yml's: the dry run must exercise the release step as it is\n--- release.yml\n%s\n--- release-dry-run.yml\n%s", readbackStep, script, got)
	}
	if stepIndex(dj, readbackStep) < stepIndex(dj, "Cross-compile release binaries") {
		t.Error("release-dry-run.yml reads the keys back before `make release`")
	}

	run := func(t *testing.T, present []string, failBin string) (string, bool, []string) {
		t.Helper()
		dir := t.TempDir()
		for _, f := range append(slices.Clone(present), otherDist...) {
			writeExec(t, filepath.Join(dir, "dist", f), "x")
		}
		log := filepath.Join(dir, "readback.log")
		writeExec(t, filepath.Join(dir, "scripts", "release", "binary-readback.sh"), `#!/bin/sh
printf '%s\n' "$*" >> "$RB_LOG"
[ "$(basename "$2")" != "$RB_FAIL" ]
`)
		out, ok := runStep(t, script, dir, filepath.Join(dir, "nostubs"), "RB_LOG="+log, "RB_FAIL="+failBin)
		raw, _ := os.ReadFile(log) // #nosec G304 -- file in the test's temp dir
		return out, ok, strings.Fields(strings.ReplaceAll(string(raw), "\n", " "))
	}

	t.Run("all ten read back", func(t *testing.T) {
		out, ok, calls := run(t, keyBinaries, "")
		if !ok {
			t.Fatalf("readback step failed with every binary matching: %s", out)
		}
		var read []string
		for i := 0; i+2 < len(calls); i += 3 {
			if calls[i] != "keys" || calls[i+2] != "deploy/trust" {
				t.Errorf("readback called as %v, want `keys dist/<bin> deploy/trust`", calls[i:i+3])
			}
			read = append(read, filepath.Base(calls[i+1]))
		}
		slices.Sort(read)
		want := slices.Sorted(slices.Values(keyBinaries))
		if !slices.Equal(read, want) {
			t.Errorf("read back %v, want exactly %v", read, want)
		}
	})
	t.Run("one binary differs", func(t *testing.T) {
		out, ok, _ := run(t, keyBinaries, "keyorix-server-airgap_linux_arm64")
		if ok || !strings.Contains(out, "keyorix-server-airgap_linux_arm64") {
			t.Errorf("readback step must fail and name the binary whose keys differ (ok=%v):\n%s", ok, out)
		}
	})
	t.Run("one binary missing", func(t *testing.T) {
		out, ok, _ := run(t, keyBinaries[1:], "")
		if ok {
			t.Errorf("readback step exited 0 with %s missing from dist/:\n%s", keyBinaries[0], out)
		}
	})
}

const dockerVersionArg = "VERSION=${{ github.ref_type == 'tag' && github.ref_name || 'main' }}"

// T-13: a branch ref never gives an image a version tag or a release VERSION.
func TestDockerPublishVersionOnlyFromTagRefs(t *testing.T) {
	w := loadWorkflowFile(t, "docker-publish.yml")
	allowedTags := map[string]bool{
		"type=semver,pattern={{version}}":                    true,
		"type=sha,format=short":                              true,
		"type=raw,value=latest,enable={{is_default_branch}}": true,
		"type=raw,value=main,enable={{is_default_branch}}":   true,
	}
	versionJobs := map[string]bool{}
	metaSteps := 0
	for name, job := range w.Jobs {
		for _, s := range job.Steps {
			if args, ok := s.With["build-args"].(string); ok {
				for line := range strings.SplitSeq(args, "\n") {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, "VERSION=") {
						versionJobs[name] = true
						if line != dockerVersionArg {
							t.Errorf("docker-publish.yml job %s step %q passes %s; want %s (a branch named v1.2.3 would build a release-version image with the trust keys)", name, s.Name, line, dockerVersionArg)
						}
					}
				}
			}
			if strings.HasPrefix(s.Uses, "docker/metadata-action@") {
				metaSteps++
				tags, _ := s.With["tags"].(string)
				for line := range strings.SplitSeq(tags, "\n") {
					if line = strings.TrimSpace(line); line != "" && !allowedTags[line] {
						t.Errorf("docker-publish.yml job %s tags rule %q: only a tag ref may give a version tag; branch refs get main (default branch) and the sha", name, line)
					}
				}
			}
		}
	}
	for _, j := range []string{"build-and-push", "build-and-push-server-airgap"} {
		if !versionJobs[j] {
			t.Errorf("docker-publish.yml job %s no longer passes VERSION: this test would check nothing for the image that embeds the trust keys", j)
		}
	}
	if metaSteps == 0 {
		t.Error("docker-publish.yml has no docker/metadata-action step: this test checked no tag rules")
	}
}

// T-07: the dry run builds the server images with a release VERSION, so the
// Dockerfile's trust-key gate runs on key files under the builder's shell; the
// key files it writes pass the real gate, and a committed key file is used as is.
func TestReleaseDryRunRunsTheImageKeyGate(t *testing.T) {
	requireShellTools(t)
	w := loadWorkflowFile(t, "release-dry-run.yml")
	job := jobOf(t, w, "release-dry-run.yml", "release-dry-run")
	release := regexp.MustCompile(`^v[0-9]`) // server/Dockerfile: case "${VERSION}" in v[0-9]*)
	images := 0
	for _, s := range job.Steps {
		if s.With["file"] != "server/Dockerfile" {
			continue
		}
		images++
		args, _ := s.With["build-args"].(string)
		var version string
		for line := range strings.SplitSeq(args, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "VERSION="); ok {
				version = v
			}
		}
		if !release.MatchString(version) {
			t.Errorf("release-dry-run.yml step %q builds server/Dockerfile with VERSION=%q: the trust-key gate only runs for v<digit>...", s.Name, version)
		}
	}
	if images != 2 {
		t.Errorf("release-dry-run.yml builds server/Dockerfile %d times, want 2 (full and air-gapped)", images)
	}
	for _, s := range job.Steps {
		if strings.Contains(s.Run, "TRUST_UPDATE_KEYS") || strings.Contains(s.Run, "TRUST_LICENSE_KEYS") {
			t.Errorf("release-dry-run.yml step %q sets TRUST_*_KEYS: `make release` would skip the key files the real tag reads", s.Name)
		}
	}
	script := stepOf(t, job, "release-dry-run.yml", "Throwaway trust key files").Run
	gate, err := filepath.Abs(repoPath("scripts/release/trust-keys.sh"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("throwaway files pass the release gate", func(t *testing.T) {
		dir := t.TempDir()
		out, ok := runStep(t, script, dir, filepath.Join(dir, "nostubs"))
		if !ok {
			t.Fatalf("key file step failed: %s", out)
		}
		specs := map[string]string{}
		for _, p := range []string{"update", "license"} {
			b, err := exec.Command("sh", gate, "spec", "--release", filepath.Join(dir, "deploy", "trust", p+".pub")).CombinedOutput() //nolint:gosec // repo script, temp-dir path
			if err != nil {
				t.Fatalf("trust-keys.sh spec --release %s.pub: %v\n%s", p, err, b)
			}
			specs[p] = strings.TrimSpace(string(b))
		}
		check := exec.Command("sh", gate, "check", specs["update"], "deploy/trust/update.pub", specs["license"], "deploy/trust/license.pub") //nolint:gosec // repo script
		if b, err := check.CombinedOutput(); err != nil {
			t.Fatalf("the dry run's key files fail trust-keys.sh check, so every dry-run image build would fail: %v\n%s", err, b)
		}
	})
	t.Run("committed key file is kept", func(t *testing.T) {
		dir := t.TempDir()
		committed := "# committed\nupdate-2026=committed-line-kept-as-is\n"
		writeExec(t, filepath.Join(dir, "deploy", "trust", "update.pub"), committed)
		if out, ok := runStep(t, script, dir, filepath.Join(dir, "nostubs")); !ok {
			t.Fatalf("key file step failed: %s", out)
		}
		got, err := os.ReadFile(filepath.Join(dir, "deploy", "trust", "update.pub")) // #nosec G304 -- temp dir
		if err != nil || string(got) != committed {
			t.Errorf("the dry run replaced a committed deploy/trust/update.pub (err %v):\n%s", err, got)
		}
		if _, err := os.Stat(filepath.Join(dir, "deploy", "trust", "license.pub")); err != nil {
			t.Errorf("no throwaway license.pub written next to a committed update.pub: %v", err)
		}
	})
}

// T-02: the files that decide which keys a release trusts and how they are
// checked have a code owner.
func TestCodeownersCoverReleaseTrustChain(t *testing.T) {
	raw, err := os.ReadFile(repoPath(".github/CODEOWNERS"))
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string][]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		owners[f[0]] = f[1:]
	}
	for _, p := range []string{
		"/deploy/trust/", "/scripts/release/", "/Makefile", "/server/Dockerfile",
		"/pkg/trust/", "/pkg/bundleverify/", "/pkg/licenseverify/", "/install.sh",
	} {
		o := owners[p]
		if len(o) == 0 || !strings.HasPrefix(o[0], "@") {
			t.Errorf("CODEOWNERS has no owner for %s (got %v)", p, o)
		}
	}
}
