package cmd

// promptConfirmed: a new value is typed twice on a terminal and read once from a pipe. A
// terminal is stood in for by the stdinIsTerminal / readHiddenLine seams, fed one scripted
// answer per no-echo read (prompt_confirmed_helpers_test.go).

import (
	"errors"
	"strings"
	"testing"
)

var errTestEmpty = errors.New("test: value required")

func TestPromptConfirmed(t *testing.T) {
	cases := []struct {
		name      string
		terminal  bool
		answers   []string // no-echo reads on a terminal
		piped     string   // stdin content when not a terminal
		emptyErr  error
		want      string
		wantErr   error
		wantReads int
	}{
		{name: "match", terminal: true, answers: []string{"s3cret", "s3cret"}, want: "s3cret", wantReads: 2},
		{name: "mismatch", terminal: true, answers: []string{"s3cret", "s3crer"}, wantErr: errPromptMismatch, wantReads: 2},
		{name: "mismatch differs only in length", terminal: true, answers: []string{"s3cret", "s3cret "}, wantErr: errPromptMismatch, wantReads: 2},
		{name: "empty refused before confirming", terminal: true, answers: []string{"", ""}, emptyErr: errTestEmpty, wantErr: errTestEmpty, wantReads: 1},
		{name: "empty allowed when not required", terminal: true, answers: []string{"", ""}, want: "", wantReads: 2},
		{name: "empty first, non-empty second is a mismatch", terminal: true, answers: []string{"", "x"}, wantErr: errPromptMismatch, wantReads: 2},
		{name: "confirmation read fails", terminal: true, answers: []string{"s3cret"}, wantReads: 2},
		{name: "piped stdin is read once", piped: "s3cret\nsecond-line-never-read\n", want: "s3cret"},
		{name: "piped stdin without newline", piped: "s3cret", want: "s3cret"},
		{name: "piped empty is refused", piped: "\n", emptyErr: errTestEmpty, wantErr: errTestEmpty},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reads := new(int)
			if c.terminal {
				reads = scriptedTerminal(t, c.answers...)
			} else {
				pipeStdin(t, c.piped)
				origRead, origIs := readHiddenLine, stdinIsTerminal
				readHiddenLine = func() ([]byte, error) { *reads++; return nil, errors.New("no-echo read on a pipe") }
				stdinIsTerminal = func() bool { return false }
				t.Cleanup(func() { readHiddenLine, stdinIsTerminal = origRead, origIs })
			}
			var got string
			var err error
			out := captureStderr(t, func() { got, err = promptConfirmed("Value: ", "Confirm value: ", c.emptyErr) })

			switch {
			case c.name == "confirmation read fails":
				if err == nil || !strings.Contains(err.Error(), "read confirmation") {
					t.Fatalf("err = %v, want a read-confirmation error", err)
				}
			case c.wantErr != nil:
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("err = %v, want %v", err, c.wantErr)
				}
			case err != nil:
				t.Fatalf("err = %v", err)
			}
			if err == nil && got != c.want {
				t.Fatalf("value = %q, want %q", got, c.want)
			}
			if err != nil && got != "" {
				t.Fatalf("value %q returned together with error %v", got, err)
			}
			if *reads != c.wantReads {
				t.Errorf("no-echo reads = %d, want %d", *reads, c.wantReads)
			}
			if c.terminal && c.wantReads == 2 && !strings.Contains(out, "Confirm value: ") {
				t.Errorf("confirmation prompt missing from %q", out)
			}
			if !c.terminal && strings.Contains(out, "Confirm value: ") {
				t.Errorf("a piped stdin was asked to confirm: %q", out)
			}
		})
	}
}
