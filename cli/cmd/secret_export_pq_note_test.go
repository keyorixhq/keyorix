package cmd

import (
	"strings"
	"testing"
)

// TestSecretExport_EncryptedJSONSaysNotQuantumResistant pins ADR-143 D4a: an
// encrypted-json export prints one line saying the file is not quantum-resistant
// (its key is wrapped with RSA only) and still succeeds; a plaintext export keeps
// its own warning and does not get the line.
func TestSecretExport_EncryptedJSONSaysNotQuantumResistant(t *testing.T) {
	keys := writeEnvelopeKeys(t)
	cases := []struct {
		name     string
		args     []string
		wantNote bool
	}{
		{"encrypted-json", []string{"--format", "encrypted-json", "--encrypt-for", keys.pub}, true},
		{"encrypt-for switches the format", []string{"--encrypt-for", keys.pub}, true},
		{"json", []string{"--format", "json"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := exportNamesServer(t)
			isolateCredentials(t)
			setPATCreds(t, srv)
			// Flag values outlive one Run in this process; start from the defaults.
			oldFormat, oldEncryptFor := exportFormat, exportEncryptFor
			exportFormat, exportEncryptFor = "dotenv", ""
			t.Cleanup(func() { exportFormat, exportEncryptFor = oldFormat, oldEncryptFor })
			var code int
			var errOut string
			stderr := captureStderr(t, func() {
				captureStdout(t, func() {
					code, errOut = runCLIForTest(t, append([]string{"secret", "export", "--project", "7", "--env", "3"}, tc.args...)...)
				})
			})
			if code != exitOK {
				t.Fatalf("exit code = %d, want %d (the line must not turn into a refusal); stderr: %s %s", code, exitOK, errOut, stderr)
			}
			if got := strings.Contains(stderr, "is not quantum-resistant"); got != tc.wantNote {
				t.Fatalf("not-quantum-resistant line present = %v, want %v; stderr: %q", got, tc.wantNote, stderr)
			}
			if strings.Count(stderr, "not quantum-resistant") > 1 {
				t.Fatalf("the line is printed more than once: %q", stderr)
			}
		})
	}
}
