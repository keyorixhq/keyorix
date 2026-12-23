package httpsafe

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePEM(t *testing.T, name string, perm os.FileMode, blocks ...*pem.Block) string {
	t.Helper()
	var data []byte
	for _, b := range blocks {
		data = append(data, pem.EncodeToMemory(b)...)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClientWithRoots_TrustsOnlyTheGivenCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	cert := &pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}

	// Without the CA the private server is refused.
	if _, err := Client().Get(srv.URL); err == nil {
		t.Fatal("default client trusted a private-CA server")
	}
	pool, err := LoadCAPool(writePEM(t, "ca.pem", 0o600, cert))
	if err != nil {
		t.Fatalf("LoadCAPool: %v", err)
	}
	c, err := ClientWithRoots(pool)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatalf("client with the CA: %v", err)
	}
	_ = resp.Body.Close()
}

func TestLoadCAPool_FailsClosed(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	cert := &pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}
	cases := map[string]struct {
		path string
		want string
	}{
		"missing":        {filepath.Join(t.TempDir(), "none.pem"), "read CA file"},
		"no certificate": {writePEM(t, "x.pem", 0o600, &pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1}}), "no PEM certificate"},
		"private key":    {writePEM(t, "k.pem", 0o600, cert, &pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}), "private key"},
		"group writable": {writePEM(t, "w.pem", 0o660, cert), "writable by group or others"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadCAPool(c.path); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}
