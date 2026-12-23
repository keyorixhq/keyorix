// Package cliout holds the thin CLI's shared table/formatting helpers, so every
// command group (pat, machine, and future Phase 3 PRs per docs/cli-split-inventory.md
// §7) renders tabular output the same way instead of each hand-rolling its own
// tabwriter setup.
package cliout

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/keyorixhq/keyorix/pkg/textsafety"
)

// Table accumulates a header and rows, then renders them tab-aligned on Flush.
// Matches the old CLI's tabwriter convention (0, 0, 2, ' ', 0) so migrated
// commands keep byte-for-byte identical column spacing.
type Table struct {
	w *tabwriter.Writer
}

// NewTable returns a Table writing to out, with header as the first row.
func NewTable(out io.Writer, header ...string) *Table {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join(header, "\t")) //nolint:errcheck
	return &Table{w: w}
}

// NewStdoutTable is NewTable against os.Stdout, the common case.
func NewStdoutTable(header ...string) *Table {
	return NewTable(os.Stdout, header...)
}

// Row appends one row. Each field is rendered with fmt.Sprint, passed through
// SanitizeForTerminal (cells are server-supplied names and metadata, never secret
// values) and joined with tabs, so a cell can neither carry an escape sequence nor
// break the column layout.
func (t *Table) Row(fields ...any) {
	strs := make([]string, len(fields))
	for i, f := range fields {
		strs[i] = SanitizeForTerminal(fmt.Sprint(f))
	}
	fmt.Fprintln(t.w, strings.Join(strs, "\t")) //nolint:errcheck
}

// Flush writes the accumulated table to the underlying writer.
func (t *Table) Flush() error {
	return t.w.Flush()
}

// CSVSafe prefixes a single quote to any value beginning with =, +, -, @, TAB, CR, LF or
// the full-width forms of = + - @ (U+FF1D, U+FF0B, U+FF0D, U+FF20) so that Excel /
// LibreOffice / Sheets treat the cell as text rather than executing it as a formula
// (CWE-1236). The check is on the first rune, not the first byte: the full-width triggers
// are multi-byte in UTF-8. Apply it to any user- or server-supplied free-text field written
// to a CSV export. An empty string is returned unchanged. Extends the old CLI's
// internal/csvsafe.Neutralize (LF and full-width forms added) -- reimplemented here (not
// imported) since this module cannot depend on internal/csvsafe (a main-module internal/
// package; see internal/depguard's whole reason for existing).
func CSVSafe(s string) string {
	r, _ := utf8.DecodeRuneInString(s)
	switch r {
	case '=', '+', '-', '@', '\t', '\r', '\n', '\uFF1D', '\uFF0B', '\uFF0D', '\uFF20':
		return "'" + s
	}
	return s
}

// SanitizeForTerminal makes server-supplied or otherwise foreign text (names,
// descriptions, comments, certificate fields, error messages) safe to print on one line:
// control characters are removed (a tab becomes a space), as are bidirectional formatting
// characters, and invalid UTF-8 becomes U+FFFD. So such text cannot inject terminal
// escape sequences, start a forged line, reorder the line visually, or break column
// alignment. It is pkg/textsafety.Line, the definition the server shares. Never apply it
// to a secret value written for a pipe or a file: those are output byte for byte.
func SanitizeForTerminal(s string) string {
	return textsafety.Line(s)
}

// SanitizeBlockForTerminal is SanitizeForTerminal for multi-line messages (an error with
// a hint on its own line): line feeds and tabs are kept, every other control character,
// bidirectional formatting character and invalid UTF-8 byte is handled as above. It is
// pkg/textsafety.Block.
func SanitizeBlockForTerminal(s string) string {
	return textsafety.Block(s)
}
