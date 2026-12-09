package admin

import (
	"io"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReadRecoveryKeyFromStdin_Terminal: on a terminal every line of the key is
// read by recover-admin itself, with echo off (readHiddenTerminalLine is
// term.ReadPassword), so the second line never reaches the shell; it stops at
// the end of the key, and Ctrl-D after one line ends the input with a short key.
// The prompts name the count of symbols, never the symbols.
func TestReadRecoveryKeyFromStdin_Terminal(t *testing.T) {
	key, err := recoverykey.GenerateSymbols()
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(renderedKeyLines(t, key), "\n"), "\n")

	origTTY, origRead := stdinIsTerminal, readHiddenTerminalLine
	t.Cleanup(func() { stdinIsTerminal, readHiddenTerminalLine = origTTY, origRead })
	stdinIsTerminal = func() bool { return true }

	for _, tc := range []struct {
		name      string
		typed     []string
		wantKey   string
		wantReads int
	}{
		{"both lines as shown", append(lines, "not part of the key"), string(key), 2},
		{"one line", []string{strings.Join(lines, " "), "not part of the key"}, string(key), 1},
		{"Ctrl-D after the first line", lines[:1], string(key[:30]), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			readHiddenTerminalLine = func() ([]byte, error) {
				if reads == len(tc.typed) {
					reads++
					return nil, io.EOF
				}
				reads++
				return []byte(tc.typed[reads-1]), nil // ReadPassword drops the newline
			}
			var got []byte
			var err error
			stderr := captureStderr(t, func() { got, err = readRecoveryKeyFromStdin() })
			require.NoError(t, err)
			assert.Equal(t, tc.wantKey, recoverykey.Normalize(string(got)))
			assert.Equal(t, tc.wantReads, reads, "lines read")
			assert.Contains(t, stderr, "typing is not shown")
			for _, g := range keyGroups(key) {
				assert.NotContains(t, stderr, g, "a key group reached the prompt")
			}
		})
	}
	reads := 0
	readHiddenTerminalLine = func() ([]byte, error) {
		reads++
		if reads == 1 {
			return []byte(lines[0]), nil
		}
		return nil, io.EOF
	}
	stderr := captureStderr(t, func() { _, _ = readRecoveryKeyFromStdin() })
	assert.Contains(t, stderr, "30 of 52 symbols so far")
}
