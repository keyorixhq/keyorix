package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestSecretGetDelete_ByNameTakeProjectAndEnvNames drives `secret get --name` and
// `secret delete --name` through the real command tree with names and with ids.
func TestSecretGetDelete_ByNameTakeProjectAndEnvNames(t *testing.T) {
	for _, scope := range [][2]string{{"payments", "production"}, {"7", "3"}} {
		t.Run("get "+scope[0], func(t *testing.T) {
			srv, got := exportNamesServer(t)
			isolateCredentials(t)
			setPATCreds(t, srv)
			t.Cleanup(func() { secretGetName, secretGetProject, secretGetEnv = "", "1", "1" })
			var code int
			var stderr string
			captureStdout(t, func() {
				code, stderr = runCLIForTest(t, "secret", "get", "--name", "DB_URL", "--project", scope[0], "--environment", scope[1])
			})
			if gp, ge := got(); code != exitOK || gp != "7" || ge != "3" {
				t.Fatalf("code=%d project_id=%q environment_id=%q stderr=%s", code, gp, ge, stderr)
			}
		})
		t.Run("delete "+scope[0], func(t *testing.T) {
			var mu sync.Mutex
			var deleted string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/api/v1/projects":
					_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":7,"name":"payments"}]}}`)
				case r.URL.Path == "/api/v1/projects/7/environments":
					_, _ = fmt.Fprint(w, `{"data":{"environments":[{"id":3,"name":"production"}]}}`)
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/secrets":
					if r.URL.Query().Get("project_id") != "7" || r.URL.Query().Get("environment_id") != "3" {
						_, _ = fmt.Fprint(w, `{"data":{"secrets":[]}}`)
						return
					}
					_, _ = fmt.Fprint(w, `{"data":{"secrets":[{"id":11,"name":"DB_URL"}]}}`)
				case r.Method == http.MethodDelete:
					mu.Lock()
					deleted = r.URL.Path
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			isolateCredentials(t)
			setPATCreds(t, srv)
			t.Cleanup(func() {
				secretDeleteName, secretDeleteProject, secretDeleteEnv, secretDeleteForce = "", "1", "1", false
			})
			var code int
			var stderr string
			captureStdout(t, func() {
				code, stderr = runCLIForTest(t, "secret", "delete", "--name", "DB_URL", "--project", scope[0], "--environment", scope[1], "--force")
			})
			mu.Lock()
			defer mu.Unlock()
			if code != exitOK || deleted != "/api/v1/secrets/11" {
				t.Fatalf("code=%d deleted=%q stderr=%s", code, deleted, stderr)
			}
		})
	}
}

func TestSecretGet_ByNameUnknownEnvPointsAtListing(t *testing.T) {
	srv, got := exportNamesServer(t)
	isolateCredentials(t)
	setPATCreds(t, srv)
	t.Cleanup(func() { secretGetName, secretGetProject, secretGetEnv = "", "1", "1" })
	code, stderr := runCLIForTest(t, "secret", "get", "--name", "DB_URL", "--project", "payments", "--environment", "qa")
	if gp, _ := got(); code != exitFailure || gp != "" || !strings.Contains(stderr, "keyorix project environments 7") {
		t.Fatalf("code=%d project_id=%q stderr=%q", code, gp, stderr)
	}
}
