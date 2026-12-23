package mcp

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tlsServerWithCA(t *testing.T) (url, caPath string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"ok":true}}`))
	}))
	t.Cleanup(srv.Close)
	caPath = filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, caPath
}

// A private-CA server fails without the CA file, with a hint naming KEYORIX_CA_FILE,
// and works once SetCAFile points at the CA (#5981).
func TestSetCAFile_PrivateCAServer(t *testing.T) {
	url, caPath := tlsServerWithCA(t)
	c, err := NewKeyorixClient(url, "tok")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	err = c.getJSON(context.Background(), "/x", &out)
	if err == nil {
		t.Fatal("expected a TLS verification failure without the CA file")
	}
	if !strings.Contains(err.Error(), CAFileEnv) {
		t.Fatalf("error must name %s, got: %v", CAFileEnv, err)
	}
	if err := c.SetCAFile(caPath); err != nil {
		t.Fatal(err)
	}
	if err := c.getJSON(context.Background(), "/x", &out); err != nil {
		t.Fatalf("request with the CA file failed: %v", err)
	}
}

func TestSetCAFile_Refusals(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := map[string]string{
		"missing":     filepath.Join(dir, "nope.pem"),
		"directory":   dir,
		"no-cert":     write("empty.pem", "not a pem\n"),
		"private-key": write("key.pem", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
	}
	c, err := NewKeyorixClient("https://keyorix.example.com", "tok")
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			err := c.SetCAFile(p)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), CAFileEnv) {
				t.Fatalf("error must name %s, got: %v", CAFileEnv, err)
			}
			if c.hc.Transport != nil {
				t.Fatal("client must be unchanged after a refused CA file")
			}
		})
	}
}
