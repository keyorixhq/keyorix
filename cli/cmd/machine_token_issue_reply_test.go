package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMachineTokenIssue_UnusableReplyFailsAndLeavesNoFile: INV-CLI-machine-token-file-holds-token.
// A 2xx reply that does not carry a usable bearer token must be an error, must leave no
// --output-file and must not print the success line "...will not be shown again". The
// token may exist server-side, so the error names the revoke path. It does NOT verify
// the pristine reply (TestMachineTokenIssue_OutputFileKeepsTheTokenOffStdout) nor the
// server-side state (a fake server).
func TestMachineTokenIssue_UnusableReplyFailsAndLeavesNoFile(t *testing.T) {
	cases := []struct{ name, status, body string }{
		{"no-token-field", "201", `{"data":{"id":42,"prefix":"kx_machine_ab"}}`},
		{"empty-token", "201", `{"data":{"token":"","id":42,"prefix":"kx_machine_ab"}}`},
		{"null-token", "201", `{"data":{"token":null,"id":42,"prefix":"kx_machine_ab"}}`},
		{"non-string-token-number", "201", `{"data":{"token":12345,"id":42,"prefix":"kx_machine_ab"}}`},
		{"non-string-token-object", "201", `{"data":{"token":{"a":"b"},"id":42,"prefix":"kx_machine_ab"}}`},
		{"whitespace-token", "201", `{"data":{"token":"  ","id":42,"prefix":"kx_machine_ab"}}`},
		{"newline-in-token", "201", `{"data":{"token":"abc\ndef","id":42,"prefix":"kx_machine_ab"}}`},
		{"no-id", "201", `{"data":{"token":"kx_machine_x","prefix":"kx_machine_ab"}}`},
		{"empty-data", "201", `{"data":{}}`},
		{"no-data", "201", `{}`},
		{"status-200-with-token", "200", `{"data":{"token":"kx_machine_x","id":42}}`},
	}
	for _, tc := range cases {
		for _, toFile := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/file=%v", tc.name, toFile), func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/api/v1/projects":
						_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":3,"name":"infra"}]}}`)
					case "/api/v1/projects/3/machine-identities":
						_, _ = fmt.Fprint(w, `{"data":{"machine_identities":[{"id":11,"name":"ci-runner","identity_type":"ci","state":"active"}]}}`)
					case "/api/v1/projects/3/machine-identities/11/tokens":
						if tc.status == "200" {
							w.WriteHeader(http.StatusOK)
						} else {
							w.WriteHeader(http.StatusCreated)
						}
						_, _ = fmt.Fprint(w, tc.body)
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(srv.Close)
				setMachineCreds(t, srv)
				machineTokenProjectName, machineTokenIssueName = "infra", "ci-token"
				t.Cleanup(func() { machineTokenProjectName, machineTokenIssueName, machineTokenIssueOutputFile = "", "", "" })
				path := filepath.Join(t.TempDir(), "ci.token")
				if toFile {
					machineTokenIssueOutputFile = path
				}

				var err error
				out, errOut := captureStdoutAndStderr(t, func() {
					err = runMachineTokenIssue(machineTokenIssueCmd, []string{"ci-runner"})
				})
				if err == nil {
					t.Fatalf("an unusable token reply must be an error; stdout:\n%s", out)
				}
				if _, serr := os.Stat(path); !os.IsNotExist(serr) {
					t.Errorf("no token file may be left behind (stat err: %v)", serr)
				}
				if strings.Contains(out+errOut, "will not be shown again") || strings.Contains(out, "written to") {
					t.Errorf("a success line was printed for an unusable reply:\n%s%s", out, errOut)
				}
				if tc.status == "201" && !strings.Contains(err.Error(), "revoke") {
					t.Errorf("the error should say a token may exist and how to revoke it: %v", err)
				}
			})
		}
	}
}
