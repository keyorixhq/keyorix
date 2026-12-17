package cmd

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

// tlsKeyorixFake starts a TLS server whose certificate is signed by no system root (httptest's
// own), and writes that certificate as a PEM CA file the way an operator would receive it.
func tlsKeyorixFake(t *testing.T) (url, caPath string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(srv.Close)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caPath = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, caPath
}

func listPATs(t *testing.T, url string) error {
	t.Helper()
	api, err := newAPIClient(url, "pat")
	if err != nil {
		return err
	}
	resp, err := api.ListPATsWithResponse(context.Background())
	if err != nil {
		return err
	}
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode())
	}
	return nil
}

func TestNewAPIClient_PrivateCA(t *testing.T) {
	url, caPath := tlsKeyorixFake(t)
	t.Setenv(caFileEnv, "")
	caFileFlag = ""
	t.Cleanup(func() { caFileFlag = "" })

	// Without a CA file the private server's certificate is rejected: verification stays on.
	err := listPATs(t, url)
	if err == nil {
		t.Fatal("request to a private-CA server without a CA file succeeded")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("want a certificate error, got %v", err)
	}

	t.Run("flag", func(t *testing.T) {
		caFileFlag = caPath
		defer func() { caFileFlag = "" }()
		if err := listPATs(t, url); err != nil {
			t.Fatalf("--ca-file: %v", err)
		}
	})
	t.Run("env", func(t *testing.T) {
		t.Setenv(caFileEnv, caPath)
		if err := listPATs(t, url); err != nil {
			t.Fatalf("%s: %v", caFileEnv, err)
		}
	})
	t.Run("flag beats env", func(t *testing.T) {
		t.Setenv(caFileEnv, filepath.Join(t.TempDir(), "missing.pem"))
		caFileFlag = caPath
		defer func() { caFileFlag = "" }()
		if err := listPATs(t, url); err != nil {
			t.Fatalf("flag must win over a bad env value: %v", err)
		}
	})
}

func TestNewAPIClient_BadCAFileFailsClosed(t *testing.T) {
	url, _ := tlsKeyorixFake(t)
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "none.pem"), "no certificate": notPEM} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(caFileEnv, path)
			caFileFlag = ""
			err := listPATs(t, url)
			if err == nil || !strings.Contains(err.Error(), caFileEnv) {
				t.Fatalf("want an error naming %s, got %v", caFileEnv, err)
			}
		})
	}
}
