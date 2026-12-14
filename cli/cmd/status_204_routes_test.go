// status_204_routes_test.go -- regression tests for routes whose openapi.yaml
// response is 204 No Content (#5301): the command must treat a 204 as success.
// One test per route; each table also keeps 200 (older servers) accepted and a
// 5xx rejected so the check does not degrade into "any status".
package cmd

import (
	"fmt"
	"net/http"
	"testing"
)

type noContentCase struct {
	name   string
	status int
	wantOK bool
}

var noContentCases = []noContentCase{
	{"204 as declared by openapi", http.StatusNoContent, true},
	{"200 from an older server", http.StatusOK, true},
	{"500 is an error", http.StatusInternalServerError, false},
}

func respondStatus(status int) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if status == http.StatusNoContent {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, `{"success":true,"data":{}}`)
	}
}

// DELETE /api/v1/rejection-reason-templates/{id} (deleteRejectionReasonTemplate).
func TestRunRejectionTemplatesDelete_AcceptsDeclaredStatus(t *testing.T) {
	for _, c := range noContentCases {
		t.Run(c.name, func(t *testing.T) {
			srv := secretOpsServer(t,
				secretOpsRoute{http.MethodDelete, "/api/v1/rejection-reason-templates/7", respondStatus(c.status)})
			setPATCreds(t, srv)
			var err error
			out := captureStdout(t, func() {
				err = runRejectionTemplatesDelete(nil, []string{"7"})
			})
			if c.wantOK {
				if err != nil {
					t.Fatalf("status %d: unexpected error: %v", c.status, err)
				}
				if !containsAll(out, "Template 7 deleted.") {
					t.Fatalf("output = %q", out)
				}
			} else if err == nil {
				t.Fatalf("status %d: expected an error", c.status)
			}
		})
	}
}

// DELETE /api/v1/secrets/{id}/dependencies/{depId} (removeSecretDependency).
func TestRunSecretDepsRemove_AcceptsDeclaredStatus(t *testing.T) {
	for _, c := range noContentCases {
		t.Run(c.name, func(t *testing.T) {
			srv := secretOpsServer(t,
				secretOpsRoute{http.MethodDelete, "/api/v1/secrets/1/dependencies/9", respondStatus(c.status)})
			setPATCreds(t, srv)
			var err error
			out := captureStdout(t, func() {
				err = secretDepsRemoveCmd.RunE(secretDepsRemoveCmd, []string{"1", "9"})
			})
			if c.wantOK {
				if err != nil {
					t.Fatalf("status %d: unexpected error: %v", c.status, err)
				}
				if !containsAll(out, "Removed dependency edge 9 from secret 1") {
					t.Fatalf("output = %q", out)
				}
			} else if err == nil {
				t.Fatalf("status %d: expected an error", c.status)
			}
		})
	}
}
