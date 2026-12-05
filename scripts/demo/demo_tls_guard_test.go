package demo_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// DEMO-TLS-1: the container demo (up.sh) and native-up.sh --tls serve https with the
// demo's own private CA, and every client in scripts/demo verifies against that CA
// (curl --cacert through lib.sh demo_curl, the CLI through KEYORIX_CA_FILE). This
// guard fails when a curl in a demo script switches verification off instead.
//
// What it recognises: a line that runs curl or demo_curl (comments skipped) carrying
// -k, --insecure, or a short-option cluster that contains k (-sk, -fsSLk). What it
// does not: a curl assembled from a variable that holds -k, a wget
// --no-check-certificate, or TLS options in a non-shell helper.

var (
	curlCall     = regexp.MustCompile(`(^|[\s|(;&"'])(demo_)?curl(\s|$)`)
	shortOptions = regexp.MustCompile(`^-[A-Za-z]+$`)
)

// insecureCurlFlag returns the offending option on a shell line, or "".
func insecureCurlFlag(line string) string {
	code := strings.TrimSpace(line)
	if strings.HasPrefix(code, "#") || !curlCall.MatchString(code) {
		return ""
	}
	for tok := range strings.FieldsSeq(code) {
		tok = strings.Trim(tok, `"'()`)
		switch {
		case tok == "--insecure":
			return tok
		case shortOptions.MatchString(tok) && strings.Contains(tok, "k"):
			return tok
		}
	}
	return ""
}

func TestInsecureCurlFlag_Calibration(t *testing.T) {
	for line, want := range map[string]string{
		`curl -k https://localhost:8080/health`:                        "-k",
		`  out="$(curl -sk --max-time 3 "$URL/health")"`:               "-sk",
		`printf x | demo_curl --insecure -X POST "$u"`:                 "--insecure",
		`curl -s --cacert "$CA" https://localhost:8080/health`:         "",
		`demo_curl -s -o /dev/null --max-time 3 "$SERVER_URL/health"`:  "",
		`# never curl -k: verify against the CA`:                       "",
		`kubectl -n kx get pods -k`:                                    "",
		`curl -sf -H "@$hdr" "${KX}/api/v1/secrets/by-name?name=${n}"`: "",
	} {
		if got := insecureCurlFlag(line); got != want {
			t.Errorf("insecureCurlFlag(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestDemoScripts_NeverSkipTLSVerification(t *testing.T) {
	files, err := filepath.Glob("*.sh")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 10 {
		t.Fatalf("found only %d scripts in scripts/demo; the guard is not looking where the demo lives", len(files))
	}
	for _, f := range files {
		body, err := os.ReadFile(f) //nolint:gosec // repo-relative script path from Glob
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(body), "\n") {
			if flag := insecureCurlFlag(line); flag != "" {
				t.Errorf("scripts/demo/%s:%d: curl %s skips certificate verification; verify against the demo CA (lib.sh demo_use_ca / demo_curl, or --cacert)", f, i+1, flag)
			}
		}
	}
}
