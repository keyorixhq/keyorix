package cmd

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// structuredKV2Fields is a KV v2 secret with a nested object, a number, a bool, an array and a
// plain string: the source JSON the round trip below must store byte for byte (strings as their
// own content, everything else as compact JSON).
const structuredKV2Fields = `{"cfg":{"a":"b"},"n":5,"ok":true,"s":"x","list":[1,"two"]}`

// fakeVaultKV2Structured serves a KV v2 mount "secret" holding one leaf "app" with fields.
func fakeVaultKV2Structured(t *testing.T, fields string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"2"}}}`))
		case r.URL.Path == "/v1/secret/metadata/" || r.URL.Path == "/v1/secret/metadata":
			_, _ = w.Write([]byte(`{"data":{"keys":["app"]}}`))
		case r.URL.Path == "/v1/secret/metadata/app":
			http.Error(w, `{"errors":[]}`, http.StatusNotFound)
		case r.URL.Path == "/v1/secret/data/app":
			_, _ = w.Write([]byte(`{"data":{"data":` + fields + `,"metadata":{"version":1}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fakeKeyorixRecordingWrites is fakeKeyorixWrites that records the name and value of every create.
func fakeKeyorixRecordingWrites(t *testing.T) (*httptest.Server, func() map[string]string) {
	t.Helper()
	var mu sync.Mutex
	stored := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/auth/tokens":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.URL.Path == "/api/v1/secrets/by-name":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case r.URL.Path == "/api/v1/secrets" && r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			var req struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			stored[req.Name] = req.Value
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":7}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() map[string]string {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(stored)
	}
}

// TestRoundTrip_StructuredFieldsStoredAsSourceJSON feeds a structured KV v2 secret through plan and
// apply against a fake Keyorix target and asserts the stored bytes equal the source JSON, so the
// vaultsource walk and the plan/apply halves cannot drift apart again (they once stored "map[a:b]").
func TestRoundTrip_StructuredFieldsStoredAsSourceJSON(t *testing.T) {
	vault := fakeVaultKV2Structured(t, structuredKV2Fields)
	keyorix, stored := fakeKeyorixRecordingWrites(t)

	dry, err := runVaultDry(t, vault.URL, keyorix.URL)
	if err != nil {
		t.Fatalf("dry run: %v\n%s", err, dry)
	}
	if !strings.Contains(dry, "note: 4 Vault fields are not a string") || !strings.Contains(dry, "stored as JSON text") {
		t.Fatalf("dry run did not note the 4 JSON-encoded fields:\n%s", dry)
	}
	if got := stored(); len(got) != 0 {
		t.Fatalf("dry run wrote %v", got)
	}

	if out, err := runVaultApply(t, vault.URL, keyorix.URL); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	want := map[string]string{
		sanitizeSecretName("app-cfg"):  `{"a":"b"}`,
		sanitizeSecretName("app-n"):    `5`,
		sanitizeSecretName("app-ok"):   `true`,
		sanitizeSecretName("app-s"):    `x`,
		sanitizeSecretName("app-list"): `[1,"two"]`,
	}
	got := stored()
	if len(got) != len(want) {
		t.Fatalf("stored %v, want %v", got, want)
	}
	for name, v := range want {
		if got[name] != v {
			t.Errorf("stored %q = %q, want %q", name, got[name], v)
		}
	}
}

// TestDryRun_NoJSONNoteForPlainStrings pins that the note appears only when a field was encoded.
func TestDryRun_NoJSONNoteForPlainStrings(t *testing.T) {
	out, err := runVaultDry(t, fakeVaultKV2Structured(t, `{"user":"alice"}`).URL, fakeKeyorixLookups(t, "").URL)
	if err != nil {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	if strings.Contains(out, "stored as JSON text") {
		t.Fatalf("dry run noted JSON encoding for plain strings:\n%s", out)
	}
}
