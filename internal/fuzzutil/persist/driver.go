package persist

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// Explore checks every fault point of the operation sequence ops (most callers
// pass one target) and fails tb for each violation not covered by cfg.KnownOpen.
//
//  1. Fresh base file: open (first boot), Setup every target, close.
//  2. Reference states: state[0] before any operation; state[j] after ops[:j] ran
//     unfaulted and the store closed cleanly. The image taken right after op j
//     returned must equal state[j] (an acknowledged write survives a crash).
//  3. Per point, a copy of the base file: run the sequence with the point armed
//     and stop at the first failure. Live file: a failed operation leaves
//     state[j] (before), a succeeded one state[j+1] (after). Crash image: state[j]
//     or state[j+1], never anything else.
//
// Every reopen must open, keep the first boot's schema and pass cfg.Verify.
func Explore(tb testing.TB, cfg Config, ops ...Target) Report {
	tb.Helper()
	ctx := context.Background()
	dir := tb.TempDir()
	e := &explorer{tb: tb, cfg: cfg, ops: ops, ctx: ctx}

	base := filepath.Join(dir, "base", "kx.db")
	if err := mkdirFor(base); err != nil {
		tb.Fatal(err)
	}
	s, err := Open(base, cfg)
	if err != nil {
		tb.Fatalf("persist: first open: %v", err)
	}
	if e.schema, err = s.Schema(); err != nil {
		tb.Fatalf("persist: schema: %v", err)
	}
	e.fx = make([]Fixture, len(ops))
	for i, op := range ops {
		e.fx[i] = Fixture{"seq": i}
		if err := op.Setup(ctx, s, e.fx[i]); err != nil {
			tb.Fatalf("persist: %s setup: %v", op.Name, err)
		}
	}
	s.Close()

	// Reference states, and the call log of the full unfaulted sequence.
	e.states = make([]string, len(ops)+1)
	e.states[0] = e.mustInspect(base, filepath.Join(dir, "ref0"))
	var calls []int // calls[j] = storage calls made by ops[:j+1]
	for j := 1; j <= len(ops); j++ {
		run := filepath.Join(dir, fmt.Sprintf("ref%d", j))
		db := e.mustCopy(base, run)
		s, err := Open(db, cfg)
		if err != nil {
			tb.Fatalf("persist: open for reference run: %v", err)
		}
		s.Faulty.Arm(nil)
		off := len(s.Faulty.Calls())
		calls = calls[:0]
		for i := range j {
			if err := ops[i].Run(ctx, s, e.fx[i]); err != nil {
				tb.Fatalf("persist: %s fails without a fault: %v", ops[i].Name, err)
			}
			calls = append(calls, len(s.Faulty.Calls())-off)
		}
		ack, err := Image(db, filepath.Join(run, "ack"))
		if err != nil {
			tb.Fatal(err)
		}
		if j == len(ops) {
			e.log = s.Faulty.Calls()[off:]
		}
		s.Close()
		e.states[j] = e.mustInspect(db, "")
		if e.states[j] == e.states[j-1] {
			// Before and after would be indistinguishable: every check would pass.
			tb.Fatalf("persist: %s has no effect its Snapshot shows", ops[j-1].Name)
		}
		if got := e.inspect(ack, Point{Step: calls[j-1], Kind: Crash}, j-1); got != e.states[j] {
			e.violate(j-1, Point{Step: calls[j-1], Kind: Crash}, "ack-durable",
				"image taken right after the operation returned success\n"+diff(e.states[j], got))
		}
	}
	e.bounds = calls

	points := Points(e.log, Error, Crash)
	bound := cfg.MaxPoints
	if bound <= 0 {
		bound = 400
	}
	if cfg.Select != nil {
		points = cfg.Select(points)
	} else if len(points) > bound {
		tb.Fatalf("persist: %d fault points exceed the bound %d", len(points), bound)
	}
	rep := Report{Calls: len(e.log), Points: len(points)}
	for i, p := range points {
		if !e.runPoint(filepath.Join(dir, fmt.Sprintf("p%d", i)), base, p) {
			rep.Unfired++
		}
	}
	rep.Violations = e.found
	e.settle()
	return rep
}

type explorer struct {
	tb     testing.TB
	cfg    Config
	ops    []Target
	ctx    context.Context
	fx     []Fixture
	schema string
	states []string
	bounds []int
	log    []faultstorage.CallRecord
	found  []Violation
	known  map[int]bool
}

// opAt is the operation the Step-th call belongs to.
func (e *explorer) opAt(step int) int {
	for j, b := range e.bounds {
		if step <= b {
			return j
		}
	}
	return len(e.ops) - 1
}

// runPoint runs the sequence with p armed; it reports whether p fired.
func (e *explorer) runPoint(wd, base string, p Point) bool {
	db := e.mustCopy(base, wd)
	s, err := Open(db, e.cfg)
	if err != nil {
		e.tb.Fatalf("persist: open for %s: %v", p, err)
	}
	var image string
	var imageErr error
	if p.Kind == Crash {
		s.Faulty.OnFire(func(faultstorage.CallRecord) { image, imageErr = Image(db, filepath.Join(wd, "crash")) })
	}
	s.Faulty.Arm(p.Spec())
	j := e.opAt(p.Step)
	failed := false
	for i := range e.ops {
		panicked, err := protect(func() error { return e.ops[i].Run(e.ctx, s, e.fx[i]) })
		if err != nil || panicked != nil {
			if i != j || !s.Faulty.Fired() {
				e.violate(j, p, "unrelated-failure", fmt.Sprintf("%s failed: %v %v", e.ops[i].Name, err, panicked))
			}
			failed = true
			break
		}
	}
	fired := s.Faulty.Fired()
	s.Close()
	if !fired {
		return false
	}
	if imageErr != nil {
		e.tb.Fatalf("persist: crash image at %s: %v", p, imageErr)
	}

	got := e.inspect(db, p, j)
	before, after := e.states[j], e.states[j+1]
	switch {
	case failed && got == before, !failed && got == e.states[len(e.ops)]:
	case failed && got == after:
		e.violate(j, p, "failure-reported-after-commit",
			"the operation reported failure but its whole effect is on disk (a retry repeats it)")
	case failed:
		e.violate(j, p, "atomicity", "reported failure left a partial effect\n"+diff(before, got))
	default:
		e.violate(j, p, "ack-durable", "reported success without its effect\n"+diff(e.states[len(e.ops)], got))
	}
	if image != "" {
		if got := e.inspect(image, p, j); got != before && got != after {
			e.violate(j, p, "crash-atomicity", "a crash here leaves neither the before nor the after state\n"+diff(before, got))
		}
	}
	return true
}

// inspect reopens path as the next boot would, checks the database-wide invariants
// and returns the concatenated snapshots of every target ("" when it cannot open).
func (e *explorer) inspect(path string, p Point, j int) string {
	s, err := Open(path, e.cfg)
	if err != nil {
		e.violate(j, p, "opens", err.Error())
		return ""
	}
	defer s.Close()
	if e.cfg.Recover != nil {
		if err := e.cfg.Recover(e.ctx, s); err != nil {
			e.violate(j, p, "recovers", err.Error())
		}
	}
	if sc, err := s.Schema(); err != nil || sc != e.schema {
		e.violate(j, p, "schema-fixed-point", fmt.Sprintf("reopen changed the schema the first boot left (%v)\n%s", err, diff(e.schema, sc)))
	}
	if e.cfg.Verify != nil {
		if err := e.cfg.Verify(e.ctx, s); err != nil {
			e.violate(j, p, "verify", err.Error())
		}
	}
	var parts []string
	if e.cfg.Snapshot != nil {
		snap, err := e.cfg.Snapshot(e.ctx, s)
		if err != nil {
			snap = "snapshot error: " + err.Error()
		}
		parts = append(parts, "[db]\n"+snap)
	}
	for i, op := range e.ops {
		snap, err := op.Snapshot(e.ctx, s, e.fx[i])
		if err != nil {
			snap = "snapshot error: " + err.Error()
		}
		parts = append(parts, fmt.Sprintf("[%d %s]\n%s", i, op.Name, snap))
	}
	return strings.Join(parts, "\n")
}

func (e *explorer) mustInspect(path, imageDir string) string {
	if imageDir != "" {
		path = e.mustCopy(path, imageDir)
	}
	return e.inspect(path, Point{}, 0)
}

func (e *explorer) mustCopy(base, dir string) string {
	db, err := Image(base, dir)
	if err != nil {
		e.tb.Fatalf("persist: copy %s: %v", base, err)
	}
	return db
}

func (e *explorer) violate(j int, p Point, inv, detail string) {
	v := Violation{Target: e.ops[j].Name, Point: p, Invariant: inv, Detail: detail}
	for i, k := range e.cfg.KnownOpen {
		if k.Target == v.Target && k.Invariant == inv && (k.Method == "" || k.Method == p.Method) && (k.Kind == 0 || k.Kind == p.Kind) {
			if e.known == nil {
				e.known = map[int]bool{}
			}
			e.known[i] = true
			e.tb.Logf("persist: known-open (%s): %s", k.Issue, v)
			return
		}
	}
	e.found = append(e.found, v)
	e.tb.Errorf("persist: %s", v)
}

// settle fails the run for a KnownOpen row that matched nothing (only when every
// point ran: a fuzz input that selects one point says nothing about the others).
func (e *explorer) settle() {
	if e.cfg.Select != nil {
		return
	}
	for i, k := range e.cfg.KnownOpen {
		if !e.known[i] && e.opIndex(k.Target) {
			e.tb.Errorf("persist: known-open row %+v matched nothing: drop it (fixed?)", k)
		}
	}
}

func (e *explorer) opIndex(name string) bool {
	for _, op := range e.ops {
		if op.Name == name {
			return true
		}
	}
	return false
}

// protect runs fn and recovers a panic (a process that survives a crashing
// request, as the HTTP and gRPC recovery middleware make it).
func protect(fn func() error) (panicked any, err error) {
	defer func() { panicked = recover() }()
	return nil, fn()
}

// diff shows the first differing line of two snapshots.
func diff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return fmt.Sprintf("  line %d: want %q\n  line %d:  got %q", i+1, a, i+1, b)
		}
	}
	return "  (identical)"
}

func mkdirFor(path string) error { return os.MkdirAll(filepath.Dir(path), 0o700) }

// Decode turns fuzz bytes into an operation sequence over catalog (one to three
// operations; byte 0 picks the length, the next bytes the operations) and a
// Config.Select that keeps one fault point (the next two bytes pick it, modulo
// the number of points). Too few bytes select nothing beyond the unfaulted runs.
func Decode(data []byte, catalog []Target) ([]Target, func([]Point) []Point) {
	if len(data) == 0 || len(catalog) == 0 {
		return nil, nil
	}
	n := 1 + int(data[0])%3
	data = data[1:]
	var seq []Target
	for i := 0; i < n && i < len(data); i++ {
		seq = append(seq, catalog[int(data[i])%len(catalog)])
	}
	if len(seq) < len(data) {
		data = data[len(seq):]
	} else {
		data = nil
	}
	pick := func(points []Point) []Point {
		if len(points) == 0 || len(data) < 2 {
			return nil
		}
		i := (int(data[0])<<8 | int(data[1])) % len(points)
		return points[i : i+1]
	}
	return seq, pick
}
