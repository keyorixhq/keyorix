package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// Under server.certificates.source: byo both listeners serve byo.key_file, not
// their own tls.key_file (ADR-126 2.5, servercert.ListenerCertificate). The served
// key must get the same ADR-112 warn/refuse matrix as a listener key: an explicit
// enable_file_permission_check: true refuses on a world-readable byo key even when
// the unused listener key is 0600, and the implicit default only warns, naming it.
func TestEnforceKeyFilePermissions_BYOServedKey(t *testing.T) {
	dir := t.TempDir()
	listenerKey := filepath.Join(dir, "listener.key")
	byoKey := filepath.Join(dir, "byo.key")
	if err := os.WriteFile(listenerKey, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(byoKey, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := func(implicit, httpOn, grpcOn bool) *config.Config {
		c := &config.Config{Security: config.SecurityConfig{
			EnableFilePermissionCheck:                true,
			EnableFilePermissionCheckImplicitDefault: implicit,
		}}
		c.Server.HTTP.TLS.Enabled = httpOn
		c.Server.HTTP.TLS.KeyFile = listenerKey
		c.Server.GRPC.TLS.Enabled = grpcOn
		c.Server.GRPC.TLS.KeyFile = listenerKey
		c.Server.Certificates.Source = config.CertSourceBYO
		c.Server.Certificates.BYO = config.BYOCertConfig{CertFile: filepath.Join(dir, "byo.crt"), KeyFile: byoKey}
		return c
	}

	for _, tc := range []struct {
		name           string
		httpOn, grpcOn bool
	}{{"http", true, false}, {"grpc", false, true}} {
		err := enforceKeyFilePermissions(cfg(false, tc.httpOn, tc.grpcOn))
		if err == nil || !strings.Contains(err.Error(), byoKey) {
			t.Errorf("%s, explicit true: a world-readable byo key is the served key and must refuse to start naming it, got %v", tc.name, err)
		}
	}

	logged := captureLogs(func() {
		if err := enforceKeyFilePermissions(cfg(true, true, false)); err != nil {
			t.Errorf("implicit default: a world-readable byo key must warn, got %v", err)
		}
	})
	if !strings.Contains(logged, byoKey) || !strings.Contains(logged, "chmod 600") {
		t.Errorf("implicit default: the warning must name the byo key and the fix: %q", logged)
	}

	// No TLS listener: the byo pair is not served, so it is not checked here.
	if err := enforceKeyFilePermissions(cfg(false, false, false)); err != nil {
		t.Errorf("no TLS listener: the byo key is not served, got %v", err)
	}

	// The byo key fixed: the server starts again on an explicit true.
	if err := os.Chmod(byoKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := enforceKeyFilePermissions(cfg(false, true, true)); err != nil {
		t.Errorf("explicit true, byo key 0600: want nil, got %v", err)
	}
}

// A byo key that is also the listener's tls.key_file is named once, not twice.
func TestEnforceKeyFilePermissions_BYOKeySameAsListenerNamedOnce(t *testing.T) {
	key := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(key, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &config.Config{Security: config.SecurityConfig{EnableFilePermissionCheck: true}}
	c.Server.HTTP.TLS.Enabled = true
	c.Server.HTTP.TLS.KeyFile = key
	c.Server.Certificates.Source = config.CertSourceBYO
	c.Server.Certificates.BYO = config.BYOCertConfig{CertFile: key + ".crt", KeyFile: key}
	err := enforceKeyFilePermissions(c)
	if err == nil {
		t.Fatal("explicit true: a world-readable key must refuse to start")
	}
	if n := strings.Count(err.Error(), key); n != 1 {
		t.Errorf("the key is named %d times, want 1: %v", n, err)
	}
}
