package demo_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// DEMO-REWALK-5: a machine token the demo issues states its lifetime (90 days) instead of
// leaning on the server's default for "no lifetime given", which has been "never expires"
// and is changing (MACHTOKEN-DEFAULT-1). docs/demo.md tells the presenter how long a demo
// token lives; this guard keeps the scripts saying the same thing.
//
// What it recognises: a line (comments skipped) that runs `machine token issue` and lacks
// `--expires-in-days 90`, or that POSTs to a machine identity's `/tokens` endpoint and lacks
// `"expires_in_days":90` in the same line. What it does not: a command or body assembled
// across lines or from a variable, or a token minted by a non-shell helper.

var (
	tokenIssueCall = regexp.MustCompile(`(CLI_BIN"?|scn_cli_as\s+\w+|keyorix)\s+machine\s+token\s+issue\b`)
	tokenPostCall  = regexp.MustCompile(`POST\s+\S*/machine-identities/\S+/tokens\b`)
)

// missingTokenLifetime returns what a token-issuing shell line lacks, or "".
func missingTokenLifetime(line string) string {
	code := strings.TrimSpace(line)
	if strings.HasPrefix(code, "#") {
		return ""
	}
	switch {
	case tokenIssueCall.MatchString(code) && !strings.Contains(code, "--expires-in-days 90"):
		return "--expires-in-days 90"
	case tokenPostCall.MatchString(code) && !strings.Contains(code, `"expires_in_days":90`):
		return `"expires_in_days":90`
	}
	return ""
}

func TestMissingTokenLifetime_Calibration(t *testing.T) {
	for line, want := range map[string]string{
		`out="$("$CLI_BIN" machine token issue ci-app --name "t" --project default)"`:                                  "--expires-in-days 90",
		`out="$("$CLI_BIN" machine token issue ci-app --name "t" --expires-in-days 90 --project default)"`:             "",
		`req POST "/api/v1/projects/1/machine-identities/$machine_id/tokens" "$ADMIN_TOKEN" '{"name":"t"}'`:            `"expires_in_days":90`,
		`req POST "/api/v1/projects/1/machine-identities/$machine_id/tokens" "$T" '{"name":"t","expires_in_days":90}'`: "",
		`[ -n "$T" ] || { echo "machine token issue returned no token: $RESP_BODY"; return 1; }`:                       "",
		`# keyorix machine token issue ci-app --name t`:                                                                "",
		`"$CLI_BIN" machine token list ci-app --project default`:                                                       "",
		`req GET "/api/v1/projects/1/machine-identities/$machine_id/tokens" "$ADMIN_TOKEN"`:                            "",
	} {
		if got := missingTokenLifetime(line); got != want {
			t.Errorf("missingTokenLifetime(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestDemoScripts_MachineTokensStateTheirLifetime(t *testing.T) {
	files, err := filepath.Glob("*.sh")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 10 {
		t.Fatalf("found only %d scripts in scripts/demo; the guard is not looking where the demo lives", len(files))
	}
	issued := 0
	for _, f := range files {
		body, err := os.ReadFile(f) //nolint:gosec // repo-relative script path from Glob
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(body), "\n") {
			code := strings.TrimSpace(line)
			if !strings.HasPrefix(code, "#") && (tokenIssueCall.MatchString(code) || tokenPostCall.MatchString(code)) {
				issued++
			}
			if want := missingTokenLifetime(line); want != "" {
				t.Errorf("scripts/demo/%s:%d: machine token issued without %s; the demo states its token lifetime (docs/demo.md)", f, i+1, want)
			}
		}
	}
	if issued < 4 {
		t.Fatalf("found only %d token-issuing lines in scripts/demo, expected at least 4; the guard no longer sees them", issued)
	}
}
