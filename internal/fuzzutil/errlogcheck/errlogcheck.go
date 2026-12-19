// Package errlogcheck is the error-log-as-failure oracle: a harness feeds the
// product an input that must be a client error (malformed, oversize,
// unauthorised) and, when it finishes, asks that no ERROR-level record was
// logged since the input started. An ERROR record means an internal-failure
// path ran; a client error that reaches it was mapped the wrong way, or an
// internal failure was reported to the client as a client error.
//
// Production logs through the standard log package with level prefixes
// (internal/logging) and, in places, slog. RecordErrors records both: slog records
// by level, standard-log lines by the level internal/logging itself infers
// (it passes every line through logging.NewJSONWriter and reads the "level"
// field back), so the oracle cannot drift from the product's own idea of an
// ERROR line. Production logging is not changed.
//
// RecordErrors replaces the process-wide slog default and standard logger output
// until the test ends: do not use it from parallel tests.
package errlogcheck

import (
	"bufio"
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/logging"
)

// Record is one captured ERROR-level record.
type Record struct {
	Source string // "slog" or "log"
	Msg    string
}

// Recorder collects ERROR-level records from slog and the standard logger.
type Recorder struct {
	mu   sync.Mutex
	errs []Record
	// jw turns standard-log lines into JSON lines whose level is the
	// product's inference; jbuf receives them.
	jw   interface{ Write([]byte) (int, error) }
	jbuf lockedBuffer
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) drain() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append([]byte(nil), l.b.Bytes()...)
	l.b.Reset()
	return out
}

// New returns a Recorder that is not installed anywhere; use Handler to feed
// it slog records, or RecordErrors to install it.
func New() *Recorder {
	r := &Recorder{}
	r.jw = logging.NewJSONWriter(&r.jbuf)
	return r
}

// RecordErrors installs a recorder as the slog default and the standard logger's
// output, and restores both (including the standard logger's flags and
// writer, which slog.SetDefault changes) when the test ends.
func RecordErrors(t testing.TB) *Recorder {
	t.Helper()
	r := New()
	prevL, prevW, prevF := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(r.Handler()))
	log.SetOutput(logWriter{r})
	log.SetFlags(0)
	t.Cleanup(func() {
		slog.SetDefault(prevL)
		log.SetOutput(prevW)
		log.SetFlags(prevF)
	})
	return r
}

type logWriter struct{ r *Recorder }

func (w logWriter) Write(p []byte) (int, error) {
	n, err := w.r.jw.Write(p)
	w.r.absorb()
	return n, err
}

// absorb moves the JSON lines the product's writer produced into errs.
func (r *Recorder) absorb() {
	sc := bufio.NewScanner(bytes.NewReader(r.jbuf.drain()))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var rec struct{ Level, Msg string }
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Level != logging.LevelError {
			continue
		}
		r.mu.Lock()
		r.errs = append(r.errs, Record{Source: "log", Msg: rec.Msg})
		r.mu.Unlock()
	}
}

// Handler is the slog handler that records ERROR and above.
func (r *Recorder) Handler() slog.Handler { return recHandler{r} }

type recHandler struct{ r *Recorder }

func (recHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelError }
func (h recHandler) Handle(_ context.Context, rec slog.Record) error {
	var b strings.Builder
	b.WriteString(rec.Message)
	rec.Attrs(func(a slog.Attr) bool { fmt.Fprintf(&b, " %s=%v", a.Key, a.Value); return true })
	h.r.mu.Lock()
	// Redacted like the product's standard-log path: the text reaches test
	// failure output.
	h.r.errs = append(h.r.errs, Record{Source: "slog", Msg: logging.Redact(b.String())})
	h.r.mu.Unlock()
	return nil
}
func (h recHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h recHandler) WithGroup(string) slog.Handler      { return h }

// Mark returns a position for ErrorsSince. Take it before the input is sent.
func (r *Recorder) Mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.errs)
}

// ErrorsSince returns the ERROR records logged after mark.
func (r *Recorder) ErrorsSince(mark int) []Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	if mark < 0 || mark > len(r.errs) {
		mark = 0
	}
	return append([]Record(nil), r.errs[mark:]...)
}

// Reporter is the part of testing.TB Require uses.
type Reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// IsClientErrorStatus reports whether an HTTP status is a client error (4xx).
func IsClientErrorStatus(code int) bool { return code >= 400 && code < 500 }

// Require reports every ERROR record logged since mark that the allowlist does
// not cover. Call it at the end of an input that the product must treat as a
// client error; what names the input class ("malformed body", "oversize",
// "unauthorised") for the message.
func Require(t Reporter, al *Allowlist, harness string, r *Recorder, mark int, what string) {
	t.Helper()
	for _, rec := range r.ErrorsSince(mark) {
		if al.Covers(harness, rec.Msg) {
			continue
		}
		t.Errorf("%s: an ERROR-level record was logged for a client-error input (%s) — an internal-failure path ran: [%s] %s",
			harness, what, rec.Source, truncate(rec.Msg, 300))
	}
}

// RequireStatus is Require for a response: it checks only when status is a
// client error, so a harness can call it after every request.
func RequireStatus(t Reporter, al *Allowlist, harness string, r *Recorder, mark, status int, what string) {
	t.Helper()
	if IsClientErrorStatus(status) {
		Require(t, al, harness, r, mark, fmt.Sprintf("%s, HTTP %d %s", what, status, http.StatusText(status)))
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Allowlist holds the exceptions loaded from allowlist.d/*.tsv.
type Allowlist struct{ rows []row }

type row struct{ harness, substr, reason string }

//go:embed allowlist.d
var embedded embed.FS

// Default parses every allowlist.d/*.tsv (one file per exception). It panics
// on a malformed file: the unit test of this package loads it too, so a bad
// row fails there first.
func Default() *Allowlist {
	files, err := fs.Glob(embedded, "allowlist.d/*.tsv")
	if err != nil {
		panic("errlogcheck: allowlist.d: " + err.Error())
	}
	al := &Allowlist{}
	for _, name := range files {
		b, err := embedded.ReadFile(name)
		if err != nil {
			panic("errlogcheck: " + name + ": " + err.Error())
		}
		part, err := ParseAllowlist(b)
		if err != nil {
			panic("errlogcheck: " + name + ": " + err.Error())
		}
		al.rows = append(al.rows, part.rows...)
	}
	return al
}

// ParseAllowlist reads the three-column format. A row without a harness, a
// substring or a reason is an error.
func ParseAllowlist(b []byte) (*Allowlist, error) {
	al := &Allowlist{}
	for i, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) != 3 || strings.TrimSpace(f[0]) == "" || strings.TrimSpace(f[1]) == "" || strings.TrimSpace(f[2]) == "" {
			return nil, fmt.Errorf("line %d: want harness<TAB>substring<TAB>reason, all non-empty", i+1)
		}
		al.rows = append(al.rows, row{strings.TrimSpace(f[0]), f[1], strings.TrimSpace(f[2])})
	}
	return al, nil
}

// Covers reports whether an exception covers msg for harness.
func (a *Allowlist) Covers(harness, msg string) bool {
	if a == nil {
		return false
	}
	for _, r := range a.rows {
		if r.harness == harness && strings.Contains(msg, r.substr) {
			return true
		}
	}
	return false
}

// Len is the number of exceptions.
func (a *Allowlist) Len() int { return len(a.rows) }
