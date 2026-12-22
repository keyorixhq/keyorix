package logging

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// textLog points the standard logger at a buffer through Setup(text), the way the
// server does, and restores it. Unlike captureStd it does not re-point the logger
// afterwards, so it exercises the writer Setup installs.
func textLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags, prevPrefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
		log.SetPrefix(prevPrefix)
		jsonMode.Store(false)
	})
	require.NoError(t, Setup(FormatText, &buf))
	log.SetFlags(0)
	return &buf
}

// recordStarts counts lines that begin at column 0 (what a reader takes as a record).
func recordStarts(out string) int {
	n := 0
	for l := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		if l != "" && l[0] != ' ' && l[0] != '\t' {
			n++
		}
	}
	return n
}

// A value holding a line break must not start a second record in text mode.
func TestTextMode_LineBreakInFieldCannotStartARecord(t *testing.T) {
	buf := textLog(t)
	hostile := "x\n2026-01-01 level=error msg=forged"
	log.Printf("secret %q renamed to %s", "a", hostile)
	log.Printf("second record")

	out := buf.String()
	assert.Equal(t, 2, recordStarts(out), "one record start per log call, got:\n%s", out)
	assert.Contains(t, out, "\n    2026-01-01 level=error msg=forged\n", "the continuation is kept, indented")
	assert.NotContains(t, out, "\n2026-01-01")
}

func TestTextMode_ControlAndBidiRunesAreDropped(t *testing.T) {
	buf := textLog(t)
	log.Print("a\rb\x1b]52;c;Zm9v\ac\x00d\u202ee\u009bf\x7fg\xffh")
	assert.Equal(t, "ab]52;c;Zm9vcdefg\uFFFDh\n", buf.String())
}
