// Package milestonereach reads a retained Go fuzz corpus and reports which
// milestones (fuzzutil.Milestone) each retained input reaches. It holds the
// pure parts of the milestone-reach report: corpus parsing, the per-input
// table and the pre-registered success criteria. Replaying an input needs the
// harness's own world, so the replay loop lives in the harness's package
// (server/faultops TestMilestoneReach, build tag milestones) and calls this
// package with the mask each replay produced.
//
// Corpus files are untrusted input (anything a fuzz run retained): files over
// MaxCorpusFileBytes are refused unread, and a malformed file becomes an
// entry error, never a panic or an abort of the whole report.
package milestonereach

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// MaxCorpusFileBytes bounds one corpus file. Go's own fuzz engine caps
// inputs at 1 MiB; the file encoding at most quadruples that.
const MaxCorpusFileBytes = 4 << 20

const corpusHeader = "go test fuzz v1"

// ErrNotByteSliceCorpus marks a corpus file that is well formed but is not a
// single []byte value (this report only supports func(*testing.T, []byte)
// fuzz targets).
var ErrNotByteSliceCorpus = errors.New("corpus file is not a single []byte value")

// ParseCorpusFile decodes one file in Go's "go test fuzz v1" encoding that
// holds exactly one []byte value, written as []byte("...") or []byte(`...`).
func ParseCorpusFile(data []byte) ([]byte, error) {
	lines := strings.Split(string(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != corpusHeader {
		return nil, fmt.Errorf("missing %q header", corpusHeader)
	}
	var values []string
	for _, l := range lines[1:] {
		if l = strings.TrimSpace(l); l != "" {
			values = append(values, l)
		}
	}
	if len(values) != 1 {
		return nil, fmt.Errorf("%w: %d values", ErrNotByteSliceCorpus, len(values))
	}
	v := values[0]
	const prefix, suffix = "[]byte(", ")"
	if !strings.HasPrefix(v, prefix) || !strings.HasSuffix(v, suffix) {
		return nil, fmt.Errorf("%w: value is not []byte(...)", ErrNotByteSliceCorpus)
	}
	s, err := strconv.Unquote(v[len(prefix) : len(v)-len(suffix)])
	if err != nil {
		return nil, fmt.Errorf("decoding []byte literal: %w", err)
	}
	return []byte(s), nil
}

// Entry is one corpus file: its name, modification time and decoded input,
// or the reason it could not be decoded. Go's engine writes a retained input
// once, when it is found, so ModTime is the time of discovery.
type Entry struct {
	Name    string
	ModTime time.Time
	Data    []byte
	Err     error
}

// ReadCorpusDir reads every regular file directly under dir (Go's corpus
// layout is flat), sorted by name so reports are reproducible. Only a failure
// to list dir itself is returned as an error; a bad file is an Entry with Err
// set.
func ReadCorpusDir(dir string) ([]Entry, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("listing corpus dir: %w", err)
	}
	// Files are opened through an os.Root so a corpus entry can never resolve
	// outside dir.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening corpus dir: %w", err)
	}
	defer func() { _ = root.Close() }()
	var out []Entry
	for _, de := range des {
		if !de.Type().IsRegular() {
			continue
		}
		e := Entry{Name: de.Name()}
		if fi, err := de.Info(); err == nil {
			e.ModTime = fi.ModTime()
		}
		e.Data, e.Err = readCorpusFile(root, de.Name())
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func readCorpusFile(root *os.Root, name string) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxCorpusFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxCorpusFileBytes {
		return nil, fmt.Errorf("corpus file over %d bytes, refused", MaxCorpusFileBytes)
	}
	return ParseCorpusFile(raw)
}

// Milestone names one milestone id for the report columns.
type Milestone struct {
	ID   int
	Name string
}

// Row is one replayed input: the milestone mask its replay produced, or the
// reason it produced none (decode or replay error).
type Row struct {
	Name    string
	ModTime time.Time
	Mask    uint16
	Err     string
}

// Report is the per-input milestone table for one corpus.
type Report struct {
	Target     string
	Milestones []Milestone
	Rows       []Row
}

// Reached reports whether row r reached milestone id.
func (r Row) Reached(id int) bool { return id >= 0 && id < 16 && r.Mask&(uint16(1)<<id) != 0 }

// Count returns how many rows (errored rows excluded) reached id, and how
// many rows were replayed without error.
func (rep Report) Count(id int) (reached, replayed int) {
	for _, r := range rep.Rows {
		if r.Err != "" {
			continue
		}
		replayed++
		if r.Reached(id) {
			reached++
		}
	}
	return reached, replayed
}

// FirstReach returns the earliest ModTime among rows (errored rows excluded)
// that reached id: with the run's start time this is the time to first reach.
// ok is false when no row reached id or none carries a ModTime.
func (rep Report) FirstReach(id int) (first time.Time, ok bool) {
	for _, r := range rep.Rows {
		if r.Err != "" || !r.Reached(id) || r.ModTime.IsZero() {
			continue
		}
		if !ok || r.ModTime.Before(first) {
			first, ok = r.ModTime, true
		}
	}
	return first, ok
}

// WriteTable prints one line per input with an X under each milestone it
// reached, then a totals line. The table is laid out in memory, so the only
// error is the one write to w.
func (rep Report) WriteTable(w io.Writer) error {
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
	var line strings.Builder
	emit := func() {
		line.WriteByte('\n')
		_, _ = tw.Write([]byte(line.String())) // in-memory: cannot fail
		line.Reset()
	}
	line.WriteString("input")
	for _, m := range rep.Milestones {
		line.WriteString("\t" + m.Name)
	}
	line.WriteString("\terror")
	emit()
	for _, r := range rep.Rows {
		line.WriteString(r.Name)
		for _, m := range rep.Milestones {
			mark := "."
			if r.Err == "" && r.Reached(m.ID) {
				mark = "X"
			}
			line.WriteString("\t" + mark)
		}
		line.WriteString("\t" + r.Err)
		emit()
	}
	line.WriteString("TOTAL")
	for _, m := range rep.Milestones {
		n, of := rep.Count(m.ID)
		line.WriteString("\t" + strconv.Itoa(n) + "/" + strconv.Itoa(of))
	}
	line.WriteString("\t")
	emit()
	_ = tw.Flush() // in-memory: cannot fail
	_, err := w.Write(buf.Bytes())
	return err
}

// WriteTSV writes the machine-readable form: a header, then one line per
// input with its discovery time (Unix seconds, empty if unknown), 1/0 per
// milestone and the error column.
func (rep Report) WriteTSV(w io.Writer) error {
	cols := []string{"target", "input", "mtime_unix"}
	for _, m := range rep.Milestones {
		cols = append(cols, m.Name)
	}
	cols = append(cols, "error")
	if _, err := fmt.Fprintln(w, strings.Join(cols, "\t")); err != nil {
		return err
	}
	for _, r := range rep.Rows {
		mt := ""
		if !r.ModTime.IsZero() {
			mt = strconv.FormatInt(r.ModTime.Unix(), 10)
		}
		f := []string{rep.Target, r.Name, mt}
		for _, m := range rep.Milestones {
			v := "0"
			if r.Err == "" && r.Reached(m.ID) {
				v = "1"
			}
			f = append(f, v)
		}
		f = append(f, strings.ReplaceAll(r.Err, "\t", " "))
		if _, err := fmt.Fprintln(w, strings.Join(f, "\t")); err != nil {
			return err
		}
	}
	return nil
}

// Criterion is one pre-registered success criterion: milestone ID must be
// reached by at least MinInputs retained inputs.
type Criterion struct {
	ID        int
	MinInputs int
}

// Verdict is the outcome of one Criterion against a Report.
type Verdict struct {
	Criterion
	Reached, Replayed int
	Pass              bool
}

func (v Verdict) String() string {
	word := "FAIL"
	if v.Pass {
		word = "PASS"
	}
	return fmt.Sprintf("%s milestone %d reached by %d of %d replayed inputs (need >= %d)",
		word, v.ID, v.Reached, v.Replayed, v.MinInputs)
}

// Evaluate checks every criterion. A report with zero replayed inputs fails
// every criterion, including a MinInputs of 0: an empty or wholly broken
// corpus is a failed measurement, not a vacuous pass.
func Evaluate(rep Report, crits []Criterion) []Verdict {
	out := make([]Verdict, 0, len(crits))
	for _, c := range crits {
		n, of := rep.Count(c.ID)
		out = append(out, Verdict{Criterion: c, Reached: n, Replayed: of, Pass: of > 0 && n >= c.MinInputs})
	}
	return out
}
