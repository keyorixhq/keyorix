package crypto

// KEK-PASSPHRASE-PROMPT-DEC-1: a NEW master passphrase typed at a terminal is asked
// twice and must match. The terminal is replaced through the stdinIsTerminal and
// readTerminalPassword seams, so no pty is needed.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTerminal makes stdin look like a terminal that answers each prompt with the next
// entry. It returns the number of reads done, the slices handed out (to check they are
// wiped) and the stderr path (the prompts). Tests that use it must not run in parallel
// (no t.Parallel()): it swaps the package seams and os.Stderr for the whole process.
func fakeTerminal(t *testing.T, entries ...string) (reads *int, handed *[][]byte, stderrPath string) {
	t.Helper()
	origIs, origRead, origStderr := stdinIsTerminal, readTerminalPassword, os.Stderr
	stderrPath = filepath.Join(t.TempDir(), "stderr")
	errFile, err := os.Create(stderrPath)
	require.NoError(t, err)
	n := 0
	var out [][]byte
	stdinIsTerminal = func(int) bool { return true }
	readTerminalPassword = func(int) ([]byte, error) {
		if n >= len(entries) {
			return nil, errors.New("unexpected extra prompt")
		}
		b := []byte(entries[n])
		n++
		out = append(out, b)
		return b, nil
	}
	os.Stderr = errFile
	t.Cleanup(func() {
		stdinIsTerminal, readTerminalPassword, os.Stderr = origIs, origRead, origStderr
		_ = errFile.Close()
	})
	return &n, &out, stderrPath
}

func prompts(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

func TestResolvePassphrase_NewFromTerminal_IsConfirmed(t *testing.T) {
	src := PassphraseSource{Stdin: true}.AsNew()

	t.Run("matching entries return the passphrase after two labelled prompts", func(t *testing.T) {
		reads, _, stderrPath := fakeTerminal(t, "correct horse", "correct horse")
		got, err := ResolvePassphrase(src, "UNUSED")
		require.NoError(t, err)
		assert.Equal(t, "correct horse", string(got))
		assert.Equal(t, 2, *reads)
		p := prompts(t, stderrPath)
		assert.Contains(t, p, "New master passphrase: ")
		assert.Contains(t, p, "Confirm new master passphrase: ")
		assert.NotContains(t, p, "correct horse")
	})

	t.Run("a mismatch is refused and both entries are wiped", func(t *testing.T) {
		_, handed, _ := fakeTerminal(t, "correct horse", "correct hrose")
		got, err := ResolvePassphrase(src, "UNUSED")
		require.Error(t, err)
		assert.Nil(t, got)
		assert.ErrorContains(t, err, "do not match")
		require.Len(t, *handed, 2)
		for i, b := range *handed {
			assert.Equal(t, make([]byte, len(b)), b, "entry %d is wiped", i)
		}
	})

	t.Run("an empty first entry is refused before the confirmation prompt", func(t *testing.T) {
		reads, _, _ := fakeTerminal(t, "", "whatever")
		got, err := ResolvePassphrase(src, "UNUSED")
		assert.Nil(t, got)
		assert.EqualError(t, err, "no passphrase entered")
		assert.Equal(t, 1, *reads)
	})

	t.Run("an empty confirmation is refused and the first entry is wiped", func(t *testing.T) {
		_, handed, _ := fakeTerminal(t, "correct horse", "")
		got, err := ResolvePassphrase(src, "UNUSED")
		assert.Nil(t, got)
		assert.EqualError(t, err, "no passphrase entered")
		require.NotEmpty(t, *handed)
		first := (*handed)[0]
		assert.Equal(t, make([]byte, len(first)), first)
	})
}

func TestResolvePassphrase_CurrentAndBootPromptsAskOnce(t *testing.T) {
	t.Run("current passphrase: own label, one prompt", func(t *testing.T) {
		reads, _, stderrPath := fakeTerminal(t, "old pass", "unused")
		got, err := ResolvePassphrase(PassphraseSource{Stdin: true}.AsCurrent(), "UNUSED")
		require.NoError(t, err)
		assert.Equal(t, "old pass", string(got))
		assert.Equal(t, 1, *reads)
		assert.Contains(t, prompts(t, stderrPath), "Current master passphrase: ")
	})

	t.Run("boot prompt keeps its label and asks once", func(t *testing.T) {
		reads, _, stderrPath := fakeTerminal(t, "boot pass", "unused")
		got, err := ResolvePassphrase(PassphraseSource{Stdin: true}, "UNUSED")
		require.NoError(t, err)
		assert.Equal(t, "boot pass", string(got))
		assert.Equal(t, 1, *reads)
		assert.Contains(t, prompts(t, stderrPath), "Master passphrase: ")
		assert.NotContains(t, prompts(t, stderrPath), "Current")
	})
}

func TestResolvePassphrase_NewFromNonTerminal_NeverPromptsTwice(t *testing.T) {
	origIs, origRead := stdinIsTerminal, readTerminalPassword
	stdinIsTerminal = func(int) bool { return false }
	prompted := 0
	readTerminalPassword = func(int) ([]byte, error) { prompted++; return nil, errors.New("terminal read") }
	t.Cleanup(func() { stdinIsTerminal, readTerminalPassword = origIs, origRead })

	t.Run("piped stdin", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		_, err = w.WriteString("piped new pass\n")
		require.NoError(t, err)
		require.NoError(t, w.Close())
		origStdin := os.Stdin
		os.Stdin = r
		t.Cleanup(func() { os.Stdin = origStdin; _ = r.Close() })

		got, err := ResolvePassphrase(PassphraseSource{Stdin: true}.AsNew(), "UNUSED")
		require.NoError(t, err)
		assert.Equal(t, "piped new pass", string(got))
	})

	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "new.pass")
		require.NoError(t, os.WriteFile(path, []byte("file new pass\n"), 0o600))
		got, err := ResolvePassphrase(PassphraseSource{FilePath: path}.AsNew(), "UNUSED")
		require.NoError(t, err)
		assert.Equal(t, "file new pass", string(got))
	})

	t.Run("environment", func(t *testing.T) {
		t.Setenv("KPP_NEW_PASS", "env new pass")
		got, err := ResolvePassphrase(PassphraseSource{}.AsNew(), "KPP_NEW_PASS")
		require.NoError(t, err)
		assert.Equal(t, "env new pass", string(got))
	})

	assert.Zero(t, prompted, "no terminal prompt on a non-terminal source")
}
