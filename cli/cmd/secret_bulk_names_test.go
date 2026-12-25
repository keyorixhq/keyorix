package cmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// bulkNamesServer serves project "payments" (7) with environment "production" (3) and
// records the path and body of the bulk call.
func bulkNamesServer(t *testing.T) (*httptest.Server, func() (path, body string)) {
	t.Helper()
	// the flag variables are package globals that survive between Run calls
	t.Cleanup(func() {
		bulkRotateProject, bulkRotateEnv, bulkRotateNames, bulkRotateConfirm = "", "", "", false
		bulkDeleteProject, bulkDeleteEnv, bulkDeleteNames, bulkDeleteIDs, bulkDeleteConfirm = "", "", nil, nil, false
	})
	var mu sync.Mutex
	var gotPath, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/projects":
			_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":7,"name":"payments"}]}}`)
		case r.URL.Path == "/api/v1/projects/7/environments":
			_, _ = fmt.Fprint(w, `{"data":{"environments":[{"id":3,"name":"production"}]}}`)
		case r.URL.Path == "/api/v1/secrets":
			_, _ = fmt.Fprint(w, `{"data":{"secrets":[{"ID":11,"Name":"DB_URL"}]}}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/projects/7/secrets/bulk-"):
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			gotPath, gotBody = r.URL.Path, string(raw)
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"data":{"triggered":[11],"deleted":[11],"failed":[],"total":1}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() (string, string) {
		mu.Lock()
		defer mu.Unlock()
		return gotPath, gotBody
	}
}

// TestSecretBulk_ProjectAndEnvTakeNamesOrIDs drives bulk-rotate and bulk-delete through the
// real command tree: the project name reaches the same /projects/7/... path as the id, and
// the environment name resolves to the same environment_id.
func TestSecretBulk_ProjectAndEnvTakeNamesOrIDs(t *testing.T) {
	for _, scope := range [][2]string{{"payments", "production"}, {"7", "3"}} {
		t.Run("rotate "+scope[0], func(t *testing.T) {
			srv, got := bulkNamesServer(t)
			isolateCredentials(t)
			setPATCreds(t, srv)
			var code int
			var stderr string
			captureStdout(t, func() {
				code, stderr = runCLIForTest(t, "secret", "bulk-rotate", "--project", scope[0], "--env", scope[1], "--names", "DB_URL", "--confirm")
			})
			path, body := got()
			if code != exitOK || path != "/api/v1/projects/7/secrets/bulk-rotate" || !strings.Contains(body, `"environment_id":3`) {
				t.Fatalf("code=%d path=%q body=%q stderr=%s", code, path, body, stderr)
			}
		})
		t.Run("delete "+scope[0], func(t *testing.T) {
			srv, got := bulkNamesServer(t)
			isolateCredentials(t)
			setPATCreds(t, srv)
			var code int
			var stderr string
			captureStdout(t, func() {
				code, stderr = runCLIForTest(t, "secret", "bulk-delete", "--project", scope[0], "--env", scope[1], "--names", "DB_URL", "--confirm")
			})
			path, body := got()
			if code != exitOK || path != "/api/v1/projects/7/secrets/bulk-delete" || !strings.Contains(body, "11") {
				t.Fatalf("code=%d path=%q body=%q stderr=%s", code, path, body, stderr)
			}
		})
	}
}

func TestSecretBulk_UnknownNamesPointAtListing(t *testing.T) {
	srv, got := bulkNamesServer(t)
	isolateCredentials(t)
	setPATCreds(t, srv)
	code, stderr := runCLIForTest(t, "secret", "bulk-rotate", "--project", "payments", "--env", "qa", "--confirm")
	if path, _ := got(); code != exitFailure || path != "" || !strings.Contains(stderr, "keyorix project environments 7") {
		t.Fatalf("code=%d path=%q stderr=%q", code, path, stderr)
	}
}
