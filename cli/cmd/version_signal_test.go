package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/apiclient/testpki"
	"github.com/keyorixhq/keyorix/cli/internal/credstore"
)

// versionHeaderHandler answers every request with server API epoch 2 (this CLI targets 1).
// A request without the CLI's User-Agent gets a 400, so a trust mode that bypassed the
// transport also fails loudly.
func versionHeaderHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != apiclient.UserAgent() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set(apiclient.APIVersionHeader, "2")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"api_version":2}`))
	})
}

// TestNewAPIClient_AllTrustModesCarryVersionSignal: whichever transport newAPIClient picks
// -- system roots, a CA file, a CA pinned at login (stored), or the CA being pinned by
// `login --ca-fingerprint` -- the server's API version reaches the one stderr notice. A
// constructor that built its own transport would leave its mode silent here.
func TestNewAPIClient_AllTrustModesCarryVersionSignal(t *testing.T) {
	p := testpki.New(t, "kx", "127.0.0.1")
	tlsSrv := testpki.NewServer(t, p, versionHeaderHandler())
	plainSrv := httptest.NewServer(versionHeaderHandler())
	defer plainSrv.Close()
	fp := testpki.Fingerprint(p.Root.Raw)

	modes := []struct {
		name  string
		url   string
		setup func(t *testing.T, store *credstore.FileStore, caFile string)
	}{
		{"system roots", plainSrv.URL, func(*testing.T, *credstore.FileStore, string) {}},
		{"CA file", tlsSrv.URL, func(t *testing.T, _ *credstore.FileStore, caFile string) { t.Setenv(caFileEnv, caFile) }},
		{"stored pin", tlsSrv.URL, func(t *testing.T, store *credstore.FileStore, caFile string) {
			if err := store.Save(credstore.Credentials{ServerURL: tlsSrv.URL, Token: "tok", CAFile: caFile, CAFingerprint: fp}); err != nil {
				t.Fatal(err)
			}
		}},
		{"login pin", tlsSrv.URL, func(t *testing.T, _ *credstore.FileStore, caFile string) {
			pin, err := apiclient.LoadPinnedCA(caFile, fp)
			if err != nil {
				t.Fatal(err)
			}
			loginPin = pin
			t.Cleanup(func() { loginPin = nil })
		}},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			store := isolateCLI(t)
			caFile := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(caFile, p.RootPEM(), 0o600); err != nil {
				t.Fatal(err)
			}
			m.setup(t, store, caFile)
			var notice bytes.Buffer
			defer apiclient.SetVersionNoticeOutput(&notice)()

			client, err := newAPIClient(m.url, "tok")
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				resp, err := client.GetVersionWithResponse(t.Context())
				if err != nil || resp.StatusCode() != http.StatusOK {
					t.Fatalf("GET /api/v1/version = %v, %v: the signal must never change an answer", resp, err)
				}
			}
			if got := strings.Count(notice.String(), "\n"); got != 1 || !strings.Contains(notice.String(), "update the CLI") {
				t.Fatalf("want exactly one line naming the CLI as the side to update, got %d lines: %q", got, notice.String())
			}
		})
	}
}
