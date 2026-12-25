package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// exportNamesServer serves two projects ("payments" id 7 with environments production=3,
// development=2; "7up" id 9 with environment "staging"=5) and one secret per scope, and
// records the project_id/environment_id the secrets listing was asked for.
func exportNamesServer(t *testing.T) (*httptest.Server, func() (project, env string)) {
	t.Helper()
	var mu sync.Mutex
	var gotProject, gotEnv string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/projects":
			_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":7,"name":"payments"},{"id":9,"name":"7up"}]}}`)
		case r.URL.Path == "/api/v1/projects/7/environments":
			_, _ = fmt.Fprint(w, `{"data":{"environments":[{"id":2,"name":"development"},{"id":3,"name":"production"}]}}`)
		case r.URL.Path == "/api/v1/projects/9/environments":
			_, _ = fmt.Fprint(w, `{"data":{"environments":[{"id":5,"name":"staging"}]}}`)
		case r.URL.Path == "/api/v1/secrets":
			mu.Lock()
			gotProject, gotEnv = r.URL.Query().Get("project_id"), r.URL.Query().Get("environment_id")
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"data":{"secrets":[{"ID":11,"Name":"DB_URL"}]}}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/secrets/"):
			_, _ = fmt.Fprint(w, `{"data":{"value":"postgres://x"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() (string, string) {
		mu.Lock()
		defer mu.Unlock()
		return gotProject, gotEnv
	}
}

// TestSecretExport_ProjectAndEnvTakeNamesOrIDs drives `keyorix secret export` through the
// real command tree (flag parsing, exit-code mapping) against an httptest server. The name
// rows are what the bundled GitHub Action sends; before the fix they failed with exit 2
// ("invalid argument ... for --project: must be an integer").
func TestSecretExport_ProjectAndEnvTakeNamesOrIDs(t *testing.T) {
	cases := []struct {
		name         string
		project, env string
		wantCode     int
		wantProject  string // project_id the secrets listing saw ("" = never reached)
		wantEnv      string
		wantStderr   []string
	}{
		{"names", "payments", "production", exitOK, "7", "3", nil},
		{"names fold case of env", "payments", "Production", exitOK, "7", "3", nil},
		{"ids", "7", "3", exitOK, "7", "3", nil},
		{"project name, env id", "payments", "2", exitOK, "7", "2", nil},
		{"project id, env name", "7", "development", exitOK, "7", "2", nil},
		// "7up" is not all digits, so it is a name; an all-digit value is an ID first.
		{"name starting with a digit", "7up", "staging", exitOK, "9", "5", nil},
		{"unknown project", "nope", "production", exitFailure, "", "", []string{`project "nope" not found`, "keyorix project list"}},
		{"unknown env", "payments", "qa", exitFailure, "", "", []string{`environment "qa" not found in project "payments"`, "keyorix project environments 7"}},
		{"env of another project", "7up", "production", exitFailure, "", "", []string{`environment "production" not found`, "keyorix project environments 9"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, got := exportNamesServer(t)
			isolateCredentials(t)
			setPATCreds(t, srv)
			var code int
			var stderr string
			captureStdout(t, func() {
				code, stderr = runCLIForTest(t, "secret", "export", "--project", tc.project, "--env", tc.env, "--format", "json")
			})
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d; stderr: %s", code, tc.wantCode, stderr)
			}
			gp, ge := got()
			if gp != tc.wantProject || ge != tc.wantEnv {
				t.Errorf("secrets listing asked for project_id=%q environment_id=%q, want %q/%q", gp, ge, tc.wantProject, tc.wantEnv)
			}
			for _, want := range tc.wantStderr {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr %q does not contain %q", stderr, want)
				}
			}
		})
	}
}

// TestSecretExport_NumericLooksLikeIDFirst pins the documented rule: a value made only of
// digits is an ID even when a project of that name exists, and is used without a lookup.
func TestSecretExport_NumericLooksLikeIDFirst(t *testing.T) {
	srv, got := exportNamesServer(t)
	isolateCredentials(t)
	setPATCreds(t, srv)
	var code int
	captureStdout(t, func() {
		code, _ = runCLIForTest(t, "secret", "export", "--project", "9", "--env", "5", "--format", "json")
	})
	if gp, ge := got(); code != exitOK || gp != "9" || ge != "5" {
		t.Fatalf("code=%d project_id=%q environment_id=%q, want 0/9/5", code, gp, ge)
	}
	for _, flag := range []string{"project", "env"} {
		usage := secretExportCmd.Flags().Lookup(flag).Usage
		if !strings.Contains(usage, "only of digits is taken as an ID") {
			t.Errorf("--%s help %q does not state the digits-are-an-ID rule", flag, usage)
		}
	}
}

func TestSecretExport_MissingScopeIsUsageError(t *testing.T) {
	srv, _ := exportNamesServer(t)
	isolateCredentials(t)
	setPATCreds(t, srv)
	t.Cleanup(func() { exportProject, exportEnv = "", "" })
	code, stderr := runCLIForTest(t, "secret", "export", "--project", "payments", "--env", "", "--format", "json")
	if code != exitUsage || !strings.Contains(stderr, "--project and --env are both required") {
		t.Fatalf("code=%d stderr=%q, want usage error", code, stderr)
	}
}
