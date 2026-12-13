package crypto

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// KEY-HYGIENE-1 F11: the exec provider's start error carries none of the
// helper's output (it quoted up to 200 bytes of stderr).

// keyNeedles are the forms a KEK can show up in in a log line.
func keyNeedles(kek []byte) []string {
	hx := hex.EncodeToString(kek)
	return []string{hx[20:36], strings.ToUpper(hx[20:36]), base64.StdEncoding.EncodeToString(kek)[16:32]}
}

// TestExecErrors_CarryNoHelperOutput: every exec refusal gives the reason
// (exit status, no output, decode) and no byte the helper printed on
// stdout or stderr: a helper can echo the key, or its own credentials, there.
func TestExecErrors_CarryNoHelperOutput(t *testing.T) {
	kek := testKEK()
	hx := hex.EncodeToString(kek)
	const canary = "STDERR-CANARY-7f3a9c"
	cases := []struct {
		name, script, want string
	}{
		{"exit-with-stderr", "printf '%s' '" + canary + " key=" + hx + "' >&2; printf '%s' '" + hx + "'; exit 3", "exit status 3"},
		{"exit-stderr-only", "printf '%s\\n' '" + canary + "' >&2; exit 4", "exit status 4"},
		{"bad-output-with-stderr", "printf '%s' '" + canary + "' >&2; printf '%s' '" + hx[:40] + canary + "'", "did not decode"},
		{"empty-output-with-stderr", "printf '%s' '" + canary + "' >&2", "no output"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := NewExecKeyProvider([]string{"sh", "-c", c.script}).KEK()
			if err == nil {
				t.Fatal("the helper's failure was accepted")
			}
			msg := err.Error()
			if !strings.Contains(msg, c.want) {
				t.Fatalf("error does not give the reason %q: %v", c.want, err)
			}
			for _, n := range append(keyNeedles(kek), canary, "STDERR", hx[:16]) {
				if strings.Contains(msg, n) {
					t.Fatalf("error carries helper output (%q): %v", n, err)
				}
			}
		})
	}
}
