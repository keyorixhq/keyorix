package logging

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTextMode_CleanRecordIsUnchanged(t *testing.T) {
	buf := textLog(t)
	log.Print("server started on :8080 \t é 日本")
	assert.Equal(t, "server started on :8080 \t é 日本\n", buf.String())
	buf.Reset()
	log.SetFlags(log.LstdFlags)
	log.Print("with timestamp")
	assert.Regexp(t, `^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d with timestamp\n$`, buf.String())
}

func TestTextMode_MultiLineMessageIndentsEveryContinuation(t *testing.T) {
	buf := textLog(t)
	log.Print("panic: boom\n\ngoroutine 1 [running]:\n\tmain.f()\n")
	assert.Equal(t, "panic: boom\n    \n    goroutine 1 [running]:\n    \tmain.f()\n", buf.String())
	assert.Equal(t, 1, recordStarts(buf.String()))
}

func TestTextMode_JSONModeIsUnchanged(t *testing.T) {
	buf := captureStd(t, FormatJSON)
	log.Print("a\nb")
	assert.Len(t, parseLines(t, buf), 2, "json mode still splits and escapes as before")
}

// An Event line keeps its familiar shape through the text writer.
func TestTextMode_EventLineIsUnchanged(t *testing.T) {
	buf := textLog(t)
	Event(t.Context(), LevelWarn, "audit append slow", "duration_ms", 1234)
	assert.Equal(t, "WARN audit append slow duration_ms=1234\n", buf.String())
}

func TestTextWriter_BatchLinesAreSeparateRecords(t *testing.T) {
	var buf bytes.Buffer
	w := NewTextWriter(&buf)
	lw, ok := w.(LineWriter)
	require.True(t, ok)
	n, err := lw.WriteLines([]byte("GET /a 200\nGET /b\x1b[2J 200\nGET /c 200\n"))
	require.NoError(t, err)
	assert.Equal(t, 37, n)
	assert.Equal(t, "GET /a 200\nGET /b[2J 200\nGET /c 200\n", buf.String())
}

func TestTextWriter_ReportsCallerLengthAndSinkError(t *testing.T) {
	var buf bytes.Buffer
	p := []byte("a\rb\n")
	n, err := NewTextWriter(&buf).Write(p)
	require.NoError(t, err)
	assert.Equal(t, len(p), n, "the encoded form is shorter; the caller still sees a full write")

	boom := errors.New("sink down")
	_, err = NewTextWriter(failWriter{boom}).Write([]byte("a\nb\n"))
	assert.ErrorIs(t, err, boom)
	n, err = NewTextWriter(&buf).Write(nil)
	assert.NoError(t, err)
	assert.Zero(t, n)
}

type failWriter struct{ err error }

func (f failWriter) Write([]byte) (int, error) { return 0, f.err }

// Whatever a field holds, a text record never contains a control rune other than the
// line break and TAB, and never a line start the caller did not write.
func TestTextWriter_NoHostileInputStartsARecordOrKeepsAControlRune(t *testing.T) {
	hostile := []string{
		"\n2026-01-01 level=error msg=forged", "\r\nERROR forged", "\r2026", "a\u0085b", "a\u2028b",
		"\x1b[31mred", "\x1b]52;c;Zm9v\a", "\u202eevil", "\xff\xfe", "a\x00b", "\n\n\n", "\t\nx",
	}
	for _, h := range hostile {
		var buf bytes.Buffer
		_, err := NewTextWriter(&buf).Write([]byte("first " + h + " last\n"))
		require.NoError(t, err)
		out := buf.String()
		assert.Equal(t, 1, recordStarts(out), "%q -> %q", h, out)
		for _, r := range strings.TrimSuffix(out, "\n") {
			if r != '\n' && r != '\t' {
				assert.False(t, r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x202e || r == 0x2066, "%q -> %q", h, out)
			}
		}
	}
}

// sink discards like io.Discard but is not recognised by log.Logger, which skips all
// formatting for io.Discard itself and would make the baseline meaningless.
type sink struct{}

func (sink) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkTextRecord(b *testing.B) {
	clean := "audit append slow request_id=req-123 principal_type=user route=/api/v1/secrets/{id} duration_ms=1234"
	nonASCII := "renamed secret \"café-日本\" for project prod"
	hostile := "renamed secret \"a\nb\x1b[31m\u202e\" for project prod"
	cases := []struct{ name, msg string }{{"clean", clean}, {"nonascii", nonASCII}, {"hostile", hostile}}
	for _, c := range cases {
		b.Run("raw/"+c.name, func(b *testing.B) {
			l := log.New(sink{}, "", log.LstdFlags)
			b.ReportAllocs()
			for b.Loop() {
				l.Print(c.msg)
			}
		})
		b.Run("encoded/"+c.name, func(b *testing.B) {
			l := log.New(NewTextWriter(sink{}), "", log.LstdFlags)
			b.ReportAllocs()
			for b.Loop() {
				l.Print(c.msg)
			}
		})
	}
}
