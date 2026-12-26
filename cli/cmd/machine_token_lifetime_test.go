package cmd

// MACHTOKEN-DEFAULT-1 (ADR-030 amendment 2026-12-24): `machine token issue` without a
// lifetime leaves it to the server (90 days) and prints the expiry date the server
// answered; --never-expires asks for a never-expiring token; a contradicting or
// negative lifetime is refused before anything is minted.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func machineTokenLifetimeFixture(t *testing.T, expiresAt string) (bodies *[]map[string]any) {
	t.Helper()
	bodies = &[]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/projects":
			_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":3,"name":"infra"}]}}`)
		case "/api/v1/projects/3/machine-identities":
			_, _ = fmt.Fprint(w, `{"data":{"machine_identities":[{"id":11,"name":"ci-runner","identity_type":"ci","state":"active"}]}}`)
		case "/api/v1/projects/3/machine-identities/11/tokens":
			raw, _ := io.ReadAll(r.Body)
			var b map[string]any
			_ = json.Unmarshal(raw, &b)
			*bodies = append(*bodies, b)
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{"data":{"token":"`+rawMachineToken+`","id":42,"prefix":"kx_machine_ab","expires_at":`+expiresAt+`}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	setMachineCreds(t, srv)
	machineTokenProjectName, machineTokenIssueName = "infra", "ci-token"
	t.Cleanup(func() {
		machineTokenProjectName, machineTokenIssueName = "", ""
		machineTokenIssueExpiryDays, machineTokenIssueNeverExpiry = 0, false
	})
	return bodies
}

func TestMachineTokenIssue_NoLifetime_LeavesTheDefaultToTheServerAndPrintsTheDate(t *testing.T) {
	bodies := machineTokenLifetimeFixture(t, `"2027-03-24T10:30:00Z"`)
	var err error
	out, _ := captureStdoutAndStderr(t, func() { err = runMachineTokenIssue(machineTokenIssueCmd, []string{"ci-runner"}) })
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if len(*bodies) != 1 {
		t.Fatalf("want one issue request, got %d", len(*bodies))
	}
	b := (*bodies)[0]
	if _, ok := b["expires_in_days"]; ok {
		t.Errorf("no --expires-in-days must send no expires_in_days (server default), body %v", b)
	}
	if _, ok := b["never_expires"]; ok {
		t.Errorf("no --never-expires must send no never_expires, body %v", b)
	}
	if !strings.Contains(out, "Expires: 2027-03-24") {
		t.Errorf("the expiry date the server answered is not printed:\n%s", out)
	}
}

func TestMachineTokenIssue_NeverExpires_SendsTheExplicitForm(t *testing.T) {
	bodies := machineTokenLifetimeFixture(t, `null`)
	machineTokenIssueNeverExpiry = true
	var err error
	out, _ := captureStdoutAndStderr(t, func() { err = runMachineTokenIssue(machineTokenIssueCmd, []string{"ci-runner"}) })
	if err != nil {
		t.Fatalf("issue --never-expires: %v", err)
	}
	if len(*bodies) != 1 || (*bodies)[0]["never_expires"] != true {
		t.Fatalf("--never-expires must send never_expires: true, got %v", *bodies)
	}
	if _, ok := (*bodies)[0]["expires_in_days"]; ok {
		t.Errorf("--never-expires alone must send no expires_in_days, body %v", (*bodies)[0])
	}
	if !strings.Contains(out, "Expires: never") {
		t.Errorf("a never-expiring token must say so:\n%s", out)
	}
}

func TestMachineTokenIssue_ContradictingOrNegativeLifetime_RefusedBeforeMinting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		days  int
		never bool
	}{
		{"never with days", 30, true},
		{"negative", -1, false},
		{"negative with never", -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodies := machineTokenLifetimeFixture(t, `null`)
			machineTokenIssueExpiryDays, machineTokenIssueNeverExpiry = tc.days, tc.never
			err := runMachineTokenIssue(machineTokenIssueCmd, []string{"ci-runner"})
			if err == nil {
				t.Fatal("want a usage error")
			}
			if len(*bodies) != 0 {
				t.Fatalf("a refused lifetime must not reach the server, got %v", *bodies)
			}
		})
	}
}
