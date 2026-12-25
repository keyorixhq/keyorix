package cmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestSecretImport_ProjectAndEnvTakeNamesOrIDs drives `keyorix secret import` through the
// real command tree: names resolve to the same ids as the numeric form, and the create
// request carries the resolved ids. Before the fix a name exited 2 ("must be an integer").
func TestSecretImport_ProjectAndEnvTakeNamesOrIDs(t *testing.T) {
	cases := []struct {
		name         string
		project, env string
		wantCode     int
		wantBody     string // substring of the POST /secrets body ("" = never reached)
		wantStderr   string
	}{
		{"names", "payments", "production", exitOK, `"environment_id":3`, ""},
		{"ids", "7", "3", exitOK, `"environment_id":3`, ""},
		{"unknown env", "payments", "qa", exitFailure, "", "keyorix project environments 7"},
		{"unknown project", "nope", "production", exitFailure, "", "keyorix project list"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var posted string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/api/v1/projects":
					_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":7,"name":"payments"}]}}`)
				case r.URL.Path == "/api/v1/projects/7/environments":
					_, _ = fmt.Fprint(w, `{"data":{"environments":[{"id":2,"name":"development"},{"id":3,"name":"production"}]}}`)
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/secrets":
					raw, _ := io.ReadAll(r.Body)
					mu.Lock()
					posted = string(raw)
					mu.Unlock()
					w.WriteHeader(http.StatusCreated)
					_, _ = fmt.Fprint(w, `{"data":{"id":9,"name":"A","type":"generic"}}`)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			isolateCredentials(t)
			setPATCreds(t, srv)
			file := filepath.Join(t.TempDir(), ".env")
			if err := os.WriteFile(file, []byte("A=1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var code int
			var stderr string
			captureStdout(t, func() {
				code, stderr = runCLIForTest(t, "secret", "import", "--file", file, "--format", "dotenv", "--project", tc.project, "--env", tc.env)
			})
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d; stderr: %s", code, tc.wantCode, stderr)
			}
			mu.Lock()
			defer mu.Unlock()
			if tc.wantBody == "" && posted != "" {
				t.Errorf("a secret was created despite the refusal: %s", posted)
			}
			if tc.wantBody != "" && (!strings.Contains(posted, tc.wantBody) || !strings.Contains(posted, `"project_id":7`)) {
				t.Errorf("create body %q lacks %s / project_id 7", posted, tc.wantBody)
			}
			if !strings.Contains(stderr, tc.wantStderr) {
				t.Errorf("stderr %q does not contain %q", stderr, tc.wantStderr)
			}
		})
	}
}
