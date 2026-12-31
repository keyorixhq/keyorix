package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// INFOSEC-VERSION-RETENTION-1: `keyorix secret purge-old-versions` sends nothing
// without --id and --confirm, posts {"confirm":true} to the purge-old route, prints
// the count removed and the backup caveat, and surfaces a refusal.

func runPurgeOld(t *testing.T, id int, confirm bool) (string, error) {
	t.Helper()
	secretPurgeOldID, secretPurgeOldConfirm = id, confirm
	t.Cleanup(func() { secretPurgeOldID, secretPurgeOldConfirm = 0, false })
	var err error
	out := captureStdout(t, func() { err = secretPurgeOldVersionsCmd.RunE(secretPurgeOldVersionsCmd, nil) })
	return out, err
}

func TestSecretPurgeOldVersions_NeedsIDAndConfirm(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	t.Setenv("KEYORIX_SERVER", srv.URL)
	t.Setenv("KEYORIX_TOKEN", "tok-abc")

	_, err := runPurgeOld(t, 0, true)
	if err == nil || !strings.Contains(err.Error(), "--id") {
		t.Fatalf("missing --id: got %v", err)
	}
	_, err = runPurgeOld(t, 42, false)
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("missing --confirm: got %v", err)
	}
	if called {
		t.Fatal("a request was sent without --id and --confirm")
	}
}

func TestSecretPurgeOldVersions_PostsConfirmAndPrintsCount(t *testing.T) {
	var path, method string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, method = r.URL.Path, r.Method
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"success":true,"data":{"removed":3,"current_version":4}}`)
	}))
	defer srv.Close()
	t.Setenv("KEYORIX_SERVER", srv.URL)
	t.Setenv("KEYORIX_TOKEN", "tok-abc")

	out, err := runPurgeOld(t, 42, true)
	if err != nil {
		t.Fatalf("purge-old-versions: %v", err)
	}
	if method != http.MethodPost || path != "/api/v1/secrets/42/versions/purge-old" {
		t.Fatalf("request = %s %s", method, path)
	}
	if body["confirm"] != true {
		t.Fatalf("body = %v, want confirm:true", body)
	}
	if !containsAll(out, "Removed 3 old version(s) of secret 42", "version 4 is kept", "Backups and archives") {
		t.Fatalf("output = %q", out)
	}
}

func TestSecretPurgeOldVersions_SurfacesARefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"success":false,"code":403,"error":"Forbidden","message":"permission denied"}`)
	}))
	defer srv.Close()
	t.Setenv("KEYORIX_SERVER", srv.URL)
	t.Setenv("KEYORIX_TOKEN", "tok-abc")

	out, err := runPurgeOld(t, 42, true)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a 403 must be an error naming the status: got %v", err)
	}
	if strings.Contains(out, "Removed") {
		t.Fatalf("a refusal printed a result: %q", out)
	}
}
