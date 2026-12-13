package deploy

import (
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
// and the script into the build context. They do not build an image; the real
// build is exercised on the e2e VM (see the PR body).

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
			` spec ` + regexp.QuoteMeta(k.file) + `\)"`)
		if !read.MatchString(df) {
			t.Errorf("server/Dockerfile does not read %s with `%s=\"$(sh %s spec %s)\"`: the published server image would embed no %s trust key",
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
	gate := regexp.MustCompile(`case "\$\{VERSION\}" in[\s\\]+v\[0-9\]\*\)\s*sh ` + regexp.QuoteMeta(trustKeysScript) +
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
