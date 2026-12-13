package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// withStdin points os.Stdin at a file holding content for the duration of the test,
// the same thing a shell pipe or redirect gives the process: all the input is
// already there when the first read happens.
func withStdin(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdin")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	t.Cleanup(func() {
		os.Stdin = old
		_ = f.Close()
	})
}

// TestReadRecoveryKeyFromStdin_SeveralReadsOverPipedInput: with piped input a reader
// built per call reads ahead and drops the following lines, so the second prompt saw
// end of input (#3448, #4126, #4179). Successive reads must see successive keys, and a
// read stops at the end of its key instead of consuming the next one.
func TestReadRecoveryKeyFromStdin_SeveralReadsOverPipedInput(t *testing.T) {
	stdinNotATerminal(t)
	keys := []string{mustGenerateKey(t), mustGenerateKey(t), mustGenerateKey(t)}
	withStdin(t, keys[0]+"\r\n"+keys[1]+"\n"+keys[2])
	for i, want := range keys {
		got, err := readRecoveryKeyFromStdin()
		if err != nil {
			t.Fatalf("read %d: %v", i+1, err)
		}
		if recoverykey.Normalize(string(got)) != recoverykey.Normalize(want) {
			t.Fatalf("read %d: got a different key than line %d", i+1, i+1)
		}
	}
	if _, err := readRecoveryKeyFromStdin(); err == nil {
		t.Fatal("a read past the end of input succeeded")
	}
}

// mustGenerateKey returns a fresh key in its grouped one-line form.
func mustGenerateKey(t *testing.T) string {
	t.Helper()
	k, err := recoverykey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
