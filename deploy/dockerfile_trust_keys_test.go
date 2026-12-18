package deploy

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The published server image (ghcr.io/keyorixhq/keyorix-server) is built by
// server/Dockerfile on every v* tag and never goes through `make`, so the
// Makefile's trust-key embedding and `make trust-keys-check` do not reach it
// (#4889, review of PR #5232). Without the two flags and the release gate below
// the image runs with an empty pkg/trust registry: every license stays at the
// community baseline and every update bundle is refused, however the tarballs
// were built.
//
// These tests assert the condition, not the conclusion: the Dockerfile's RUN
// step reads both key files through the same script the Makefile uses, a tag
// build runs the same check before `go build`, and .dockerignore lets the files
// and the script into the build context. TestServerDockerfileTrustKeysOnlyInReleaseImage
// runs that RUN step itself with a stub `go` and checks the -ldflags it passes:
// a v* tag embeds the keys, any other VERSION (the nightly image) embeds none.
// They do not build an image; the real build is exercised on the e2e VM.

const trustKeysScript = "scripts/release/trust-keys.sh"

// trustKeyFiles maps each pkg/trust ldflags variable to the shell variable that
// holds the spec read from its file, and to that file.
var trustKeyFiles = map[string]struct{ shellVar, file string }{
	"updateKeysB64":  {"upd", "deploy/trust/update.pub"},
	"licenseKeysB64": {"lic", "deploy/trust/license.pub"},
}

// dockerfileInstructions returns the Dockerfile without comment lines, so a
// comment that mentions a flag cannot satisfy an assertion about the RUN step.
func dockerfileInstructions(dockerfile string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(dockerfile, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestServerDockerfileEmbedsTrustKeysFromFiles(t *testing.T) {
	df := dockerfileInstructions(readRepoFile(t, "server/Dockerfile"))
	for variable, k := range trustKeyFiles {
		read := regexp.MustCompile(`\b` + k.shellVar + `="\$\(sh ` + regexp.QuoteMeta(trustKeysScript) +
			` spec --release ` + regexp.QuoteMeta(k.file) + `\)"`)
		if !read.MatchString(df) {
			t.Errorf("server/Dockerfile does not read %s with `%s=\"$(sh %s spec --release %s)\"`: the published server image would embed no %s trust key, or lose a dropped line silently",
				k.file, k.shellVar, trustKeysScript, k.file, variable)
		}
		flag := regexp.MustCompile(`-X github\.com/keyorixhq/keyorix/pkg/trust\.` + variable + `=\$` + k.shellVar + `"`)
		if !flag.MatchString(df) {
			t.Errorf("server/Dockerfile does not pass -X .../pkg/trust.%s=$%s to go build", variable, k.shellVar)
		}
	}
}

func TestServerDockerfileGatesReleaseTagOnTrustKeyCheck(t *testing.T) {
	df := dockerfileInstructions(readRepoFile(t, "server/Dockerfile"))
	gate := regexp.MustCompile(`case "\$\{VERSION\}" in[\s\\]+v\[0-9\]\*\)[^;]*?sh ` + regexp.QuoteMeta(trustKeysScript) +
		` check "\$\w+" deploy/trust/update\.pub "\$\w+" deploy/trust/license\.pub`)
	loc := gate.FindStringIndex(df)
	if loc == nil {
		t.Fatalf("server/Dockerfile has no release gate: `case \"${VERSION}\" in v[0-9]*) sh %s check <upd> deploy/trust/update.pub <lic> deploy/trust/license.pub`; a v* tag image would build with no trust keys", trustKeysScript)
	}
	build := strings.Index(df, "go build")
	if build < 0 || loc[0] > build {
		t.Errorf("the trust-key release gate must run before `go build` in server/Dockerfile (gate at %d, go build at %d)", loc[0], build)
	}
}

func TestDockerignoreKeepsTrustKeyInputs(t *testing.T) {
	patterns := parseDockerignore(t, readRepoFile(t, ".dockerignore"))
	// The matcher must be live: a sibling file in the same excluded trees stays out.
	for _, f := range []string{"deploy/trust/README.md", "scripts/release/other.sh"} {
		if !dockerignoreExcludes(patterns, f) {
			t.Fatalf(".dockerignore no longer excludes %s; the re-include check below would be vacuous", f)
		}
	}
	for _, f := range []string{trustKeyFiles["updateKeysB64"].file, trustKeyFiles["licenseKeysB64"].file, trustKeysScript} {
		if dockerignoreExcludes(patterns, f) {
			t.Errorf(".dockerignore excludes %s, which server/Dockerfile reads to embed the trust keys (add a !%s line)", f, f)
		}
	}
}

// trustKeysRunStep returns the server/Dockerfile RUN instruction that embeds the trust keys,
// as the shell command Docker runs: continuation backslash-newlines removed, "RUN " dropped.
func trustKeysRunStep(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	in := false
	for line := range strings.SplitSeq(readRepoFile(t, "server/Dockerfile"), "\n") {
		if !in && strings.HasPrefix(line, "RUN ") && strings.Contains(line, "upd=") {
			in = true
			line = strings.TrimPrefix(line, "RUN ")
		}
		if !in {
			continue
		}
		if !strings.HasSuffix(line, "\\") {
			b.WriteString(line)
			return b.String()
		}
		b.WriteString(strings.TrimSuffix(line, "\\"))
	}
	t.Fatal("server/Dockerfile: no RUN step that sets upd= (the trust-key embedding step)")
	return ""
}

// runTrustKeysStep runs the RUN step in a scratch build context holding the real
// trust-keys.sh and the given key files (nil: no file), with a stub `go` that records its
// arguments. It returns the -ldflags value go was called with ("" if go never ran), the
// step's output and its error.
func runTrustKeysStep(t *testing.T, version string, update, license []string) (ldflags, out string, err error) {
	t.Helper()
	ctx := t.TempDir()
	script, rerr := os.ReadFile("../" + trustKeysScript) // #nosec G304 -- fixed repo path
	if rerr != nil {
		t.Fatal(rerr)
	}
	for dir, files := range map[string]map[string][]byte{
		"scripts/release": {"trust-keys.sh": script},
		"deploy/trust":    {},
	} {
		if err := os.MkdirAll(filepath.Join(ctx, dir), 0o750); err != nil {
			t.Fatal(err)
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(ctx, dir, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, lines := range map[string][]string{"update.pub": update, "license.pub": license} {
		if lines == nil {
			continue
		}
		body := "# test key file\n" + strings.Join(lines, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(ctx, "deploy/trust", name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stubDir := t.TempDir()
	argsFile := filepath.Join(stubDir, "go.args")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\n"
	if err := os.WriteFile(filepath.Join(stubDir, "go"), []byte(stub), 0o700); err != nil { // #nosec G306 -- the stub must be executable
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", trustKeysRunStep(t)) // #nosec G204 -- the step comes from the repo's own Dockerfile
	cmd.Dir = ctx
	cmd.Env = []string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"VERSION=" + version, "GIT_COMMIT=abc1234", "BUILD_DATE=2026-12-18T00:00:00Z",
		"TARGETOS=linux", "TARGETARCH=amd64", "BUILD_TAGS=",
	}
	b, err := cmd.CombinedOutput()
	args, rerr := os.ReadFile(argsFile) // #nosec G304 -- written by the stub in a temp dir
	if rerr != nil {
		return "", string(b), err
	}
	lines := strings.Split(string(args), "\n")
	for i, a := range lines {
		if a == "-ldflags" && i+1 < len(lines) {
			return lines[i+1], string(b), err
		}
	}
	t.Fatalf("go was called without -ldflags: %q", lines)
	return "", "", nil
}

func testKeyLine(t *testing.T, id string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return id + "=" + base64.StdEncoding.EncodeToString(pub)
}

// TestServerDockerfileTrustKeysOnlyInReleaseImage: with the key files committed, a v* tag
// build embeds both lists (validity ends included) after the release gate passes, while the
// nightly image (VERSION=main, what docker-publish passes on main) and a local build embed
// no key at all. A tag build without key files stops before go build.
func TestServerDockerfileTrustKeysOnlyInReleaseImage(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Fatalf("sh not found: %v", err)
	}
	upd := testKeyLine(t, "upd-test") + "@2999-12-31"
	lic := testKeyLine(t, "lic-test") + "@2999-12-31"
	// embedded returns the value -ldflags gives a pkg/trust variable; ok is false when the
	// flag is missing altogether.
	embedded := func(ldflags, variable string) (value string, ok bool) {
		m := regexp.MustCompile(`(?:^|\s)-X github\.com/keyorixhq/keyorix/pkg/trust\.` + variable + `=(\S*)`).FindStringSubmatch(ldflags)
		if m == nil {
			return "", false
		}
		return m[1], true
	}

	for _, version := range []string{"v1.2.3", "v0.9.0-rc.1"} {
		ldflags, out, err := runTrustKeysStep(t, version, []string{upd}, []string{lic})
		if err != nil {
			t.Fatalf("VERSION=%s: the step failed: %v\n%s", version, err, out)
		}
		if got, _ := embedded(ldflags, "updateKeysB64"); got != upd {
			t.Errorf("VERSION=%s: updateKeysB64 = %q, want %q (-ldflags %q)", version, got, upd, ldflags)
		}
		if got, _ := embedded(ldflags, "licenseKeysB64"); got != lic {
			t.Errorf("VERSION=%s: licenseKeysB64 = %q, want %q (-ldflags %q)", version, got, lic, ldflags)
		}
		if !strings.Contains(out, `ok: update key "upd-test"`) {
			t.Errorf("VERSION=%s: the release gate did not run before go build:\n%s", version, out)
		}
	}

	for _, version := range []string{"main", "", "dev", "nightly-v1.2.3"} {
		ldflags, out, err := runTrustKeysStep(t, version, []string{upd}, []string{lic})
		if err != nil {
			t.Fatalf("VERSION=%q: the step failed: %v\n%s", version, err, out)
		}
		for _, variable := range []string{"updateKeysB64", "licenseKeysB64"} {
			if got, ok := embedded(ldflags, variable); !ok || got != "" {
				t.Errorf("VERSION=%q: a non-release image must pass an empty %s (got %q, present %v; -ldflags %q)", version, variable, got, ok, ldflags)
			}
		}
		if strings.Contains(ldflags, "upd-test") || strings.Contains(ldflags, "lic-test") {
			t.Errorf("VERSION=%q: a non-release image embeds a trust key; -ldflags = %q", version, ldflags)
		}
	}

	ldflags, out, err := runTrustKeysStep(t, "v1.2.3", nil, []string{lic})
	if err == nil || ldflags != "" {
		t.Fatalf("a tag build without update.pub must fail before go build (err=%v, ldflags=%q)\n%s", err, ldflags, out)
	}
	if !strings.Contains(out, "update.pub is missing or empty") {
		t.Errorf("the failure must name the missing file:\n%s", out)
	}
}
