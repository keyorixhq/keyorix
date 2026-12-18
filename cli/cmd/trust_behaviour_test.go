package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests drive the commands through their cobra flags and the symbols that existed
// before TRUST-LIST-1, so they compile against the earlier tree too and show the behaviour
// change there as a test failure (red), not as a compile error.

// keygenFlags sets keygen's flags by name; a flag the command does not have is ignored.
func keygenFlags(t *testing.T, kv map[string]string) {
	t.Helper()
	for _, name := range []string{"purpose", "key-id", "dir", "valid-until", "force", "replaces"} {
		v, ok := kv[name]
		if !ok {
			v = map[string]string{"force": "false", "dir": "."}[name]
		}
		_ = trustKeygenCmd.Flags().Set(name, v)
	}
}

// TestTrustKeygenBehaviour_ForceAloneKeepsThePair (T-06): --force without naming the old key
// leaves the existing pair byte-for-byte unchanged.
func TestTrustKeygenBehaviour_ForceAloneKeepsThePair(t *testing.T) {
	dir := t.TempDir()
	keygenFlags(t, map[string]string{"purpose": "update", "key-id": "update-2026", "dir": dir, "valid-until": "2999-12-31"})
	captureStdout(t, func() {
		if err := trustKeygenCmd.RunE(trustKeygenCmd, nil); err != nil {
			t.Fatalf("first keygen: %v", err)
		}
	})
	priv := filepath.Join(dir, "update-2026.private.pem")
	before, err := os.ReadFile(priv) // #nosec G304 -- test temp path
	if err != nil {
		t.Fatal(err)
	}
	keygenFlags(t, map[string]string{"purpose": "update", "key-id": "update-2026", "dir": dir, "valid-until": "2999-12-31", "force": "true"})
	captureStdout(t, func() { _ = trustKeygenCmd.RunE(trustKeygenCmd, nil) })
	after, err := os.ReadFile(priv) // #nosec G304 -- test temp path
	if err != nil {
		t.Fatal(err)
	}
	keygenFlags(t, map[string]string{})
	if string(before) != string(after) {
		t.Fatal("keygen --force replaced the private key without being told which key it replaces")
	}
}

// TestTrustKeygenBehaviour_PrintsFingerprintAndLine (T-06).
func TestTrustKeygenBehaviour_PrintsFingerprintAndLine(t *testing.T) {
	keygenFlags(t, map[string]string{"purpose": "license", "key-id": "license-2026", "dir": t.TempDir(), "valid-until": "2999-12-31"})
	out := captureStdout(t, func() {
		if err := trustKeygenCmd.RunE(trustKeygenCmd, nil); err != nil {
			t.Fatalf("keygen: %v", err)
		}
	})
	keygenFlags(t, map[string]string{})
	for _, want := range []string{"Fingerprint (SHA-256", "Line to commit in deploy/trust/license.pub", "@2999-12-31\n", "purpose:"} {
		if !strings.Contains(out, want) {
			t.Errorf("keygen output lacks %q:\n%s", want, out)
		}
	}
}

// TestTrustKeygenBehaviour_RefusesKeyIDTheGateRefuses: a key-id the release gate refuses (here
// with a Cyrillic "а" that looks like the Latin one) is refused before a key pair is written;
// before, keygen wrote the pair and printed a line no release could ship.
func TestTrustKeygenBehaviour_RefusesKeyIDTheGateRefuses(t *testing.T) {
	dir := t.TempDir()
	keygenFlags(t, map[string]string{"purpose": "update", "key-id": "updаte-2026", "dir": dir, "valid-until": "2999-12-31"})
	var err error
	captureStdout(t, func() { err = trustKeygenCmd.RunE(trustKeygenCmd, nil) })
	keygenFlags(t, map[string]string{})
	if ents, _ := os.ReadDir(dir); err == nil || len(ents) != 0 {
		t.Fatalf("keygen accepted a key-id the release gate refuses: err=%v, %d files written", err, len(ents))
	}
}

// TestTrustBehaviour_ListExists (T-06): `keyorix trust list` is a command.
func TestTrustBehaviour_ListExists(t *testing.T) {
	for _, c := range trustCmd.Commands() {
		if c.Name() == "list" {
			return
		}
	}
	t.Fatal("keyorix trust has no list subcommand")
}

// TestLicenseStatusBehaviour_InvalidTokenFails (T-22d): `license status` on an invalid token
// returns an error, so the process exits non-zero.
func TestLicenseStatusBehaviour_InvalidTokenFails(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "license.token")
	if err := os.WriteFile(tok, []byte("not-a-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := licenseStatusCmd.Flags().Set("license", tok); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = licenseStatusCmd.Flags().Set("license", "") })
	var err error
	captureStdout(t, func() { err = licenseStatusCmd.RunE(licenseStatusCmd, nil) })
	if err == nil {
		t.Fatal("license status exited 0 for an invalid token")
	}
}
