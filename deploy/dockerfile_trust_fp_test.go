package deploy

import (
	"regexp"
	"strings"
	"testing"
)

// The server image build compares the trust keys embedded in the binary it just built with the
// out-of-band fingerprint reference, as `make release` does (TRUST-FP-RELEASE-1). The behaviour of
// the comparison is tested in scripts/release/trustembed (TestTrustFingerprintsCheckBinary); these
// tests assert the condition that puts it into the image build: a RUN step after `go build`,
// reading the reference from a build secret, only for a release tag, and a build context that
// carries the script and the Go programs it runs. They do not build an image: the real build is
// pending an e2e VM run.

const trustFPScript = "scripts/release/trust-fingerprints.sh"

// fingerprintRunStep returns the server/Dockerfile RUN instruction that runs trustFPScript, as one
// line (continuations joined), plus the index of the `go build` RUN step and of this one in the
// instruction list, so the order can be asserted.
func fingerprintRunStep(t *testing.T) (step string, buildAt, stepAt int) {
	t.Helper()
	buildAt, stepAt = -1, -1
	var run []string
	var cur strings.Builder
	in := false
	for line := range strings.SplitSeq(readRepoFile(t, "server/Dockerfile"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !in && strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !in && !strings.HasPrefix(line, "RUN ") {
			continue
		}
		in = strings.HasSuffix(trimmed, `\`)
		cur.WriteString(strings.TrimSpace(strings.TrimSuffix(trimmed, `\`)) + " ")
		if !in {
			run = append(run, cur.String())
			cur.Reset()
		}
	}
	for i, r := range run {
		switch {
		case strings.Contains(r, "go build"):
			buildAt = i
		case strings.Contains(r, trustFPScript):
			if stepAt != -1 {
				t.Fatalf("server/Dockerfile runs %s in more than one RUN step", trustFPScript)
			}
			stepAt, step = i, r
		}
	}
	return step, buildAt, stepAt
}

func TestDockerfileChecksTrustFingerprintsOfTheBinary(t *testing.T) {
	step, buildAt, stepAt := fingerprintRunStep(t)
	if stepAt == -1 {
		t.Fatalf("server/Dockerfile has no RUN step that runs %s: the published image would not be compared with the fingerprint reference", trustFPScript)
	}
	if buildAt == -1 || stepAt < buildAt {
		t.Errorf("the fingerprint step (RUN #%d) must come after the `go build` step (RUN #%d): it reads the binary just built", stepAt, buildAt)
	}
	if !regexp.MustCompile(`check-binary bin/keyorix-server "\$ref"`).MatchString(step) {
		t.Errorf("the fingerprint step must run `check-binary bin/keyorix-server \"$ref\"` (the binary the image ships):\n%s", step)
	}
	// The reference is a build secret, never a file of the repository.
	if !regexp.MustCompile(`--mount=type=secret,id=trust_fingerprints,required=false\b`).MatchString(step) ||
		!strings.Contains(step, "/run/secrets/trust_fingerprints") {
		t.Errorf("the fingerprint step must read the reference from the optional build secret trust_fingerprints:\n%s", step)
	}
	// Only a release tag is checked, with the same pattern as the key embedding step.
	if !strings.Contains(step, `case "${VERSION}" in v[0-9]*)`) {
		t.Errorf("the fingerprint step must run only for a release tag (VERSION v[0-9]*):\n%s", step)
	}
	// The required switch is a build arg the step can see.
	if !regexp.MustCompile(`(?m)^ARG TRUST_FINGERPRINTS_REQUIRED=\s*$`).MatchString(readRepoFile(t, "server/Dockerfile")) {
		t.Error("server/Dockerfile must declare ARG TRUST_FINGERPRINTS_REQUIRED= before the fingerprint step (the switch of make release)")
	}
}

func TestDockerignoreKeepsTrustFingerprintInputs(t *testing.T) {
	patterns := parseDockerignore(t, readRepoFile(t, ".dockerignore"))
	// The matcher must be live: a sibling file in the same excluded tree stays out.
	if !dockerignoreExcludes(patterns, "scripts/release/other.sh") {
		t.Fatal(".dockerignore no longer excludes scripts/release/other.sh; the re-include check below would be vacuous")
	}
	for _, f := range []string{
		trustFPScript,
		"scripts/release/trustfp/main.go",
		"scripts/release/readbackkeys/main.go",
	} {
		if dockerignoreExcludes(patterns, f) {
			t.Errorf(".dockerignore excludes %s, which the fingerprint step of server/Dockerfile runs (add a ! line)", f)
		}
	}
}
