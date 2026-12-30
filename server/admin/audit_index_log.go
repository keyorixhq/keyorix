package admin

import (
	"io"
	"regexp"
	"sync"
)

// auditIndexNote is the one line an admin command prints while the audit list
// indexes are built (PILOT-WALK-6 F12). The storage open logs one
// "creating <index> CONCURRENTLY" and one "done" line per index through the
// std logger; read raw, they look like a failing DDL statement.
const auditIndexNote = "note: building the audit index; this is expected, it does not block writes and may take time on a large audit log\n"

var (
	auditIndexCreatingLine = regexp.MustCompile(`audit index build: creating \S+ CONCURRENTLY`)
	auditIndexDoneLine     = regexp.MustCompile(`audit index build: \S+ done in `)
)

// auditIndexLogFilter wraps the std logger's writer for an admin command. It
// replaces the per-index "creating ... CONCURRENTLY" lines with auditIndexNote
// (once) and drops the per-index "done" lines. Every other line, including a
// failure or an INVALID-index rebuild line, passes through unchanged. Only the
// CLI's printing changes; the build itself is untouched.
type auditIndexLogFilter struct {
	mu   sync.Mutex
	w    io.Writer
	told bool
}

func (f *auditIndexLogFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case auditIndexCreatingLine.Match(p):
		if !f.told {
			f.told = true
			if _, err := io.WriteString(f.w, auditIndexNote); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	case auditIndexDoneLine.Match(p):
		return len(p), nil
	}
	return f.w.Write(p)
}
