// Package persist is a crash-consistency oracle for multi-step operations over
// storage.Storage, on a real on-disk SQLite file opened by the production storage
// factory. It runs an operation sequence once to learn its storage calls, then once
// more per (call, fault kind) from the same pre-state file, reopens the database the
// way the next boot would, and checks the invariants in docs/fuzzing/persist-oracle.md.
//
// Two fault kinds (Kind): Error fails the k-th call without effect and lets the
// operation run its own error path; Crash copies the database files at the instant
// the k-th call is reached (what a killed process leaves on disk) and then panics,
// so the same run also shows what a surviving process (a recovered panic) commits.
//
// Test-only: imported only from _test.go files (TestPersistImportedOnlyFromTests).
package persist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
)

// Kind is how an armed fault point manifests.
type Kind int

const (
	// Error: the k-th storage call returns ErrInjected and never reaches the store.
	Error Kind = iota + 1
	// Crash: the database files are copied when the k-th call is reached (the crash
	// image), then the call panics. The image is checked as a killed process; the
	// live file, after the panic is recovered, as a process that survived it.
	Crash
)

func (k Kind) String() string {
	switch k {
	case Error:
		return "error"
	case Crash:
		return "crash"
	}
	return "none"
}

// ErrInjected is the error an Error point returns (and a Crash point panics with).
var ErrInjected = errors.New("persist: injected storage fault")

// Point is one fault point: the Step-th storage call of the sequence (1-indexed,
// counted from the first operation), which is the Nth call to Method.
type Point struct {
	Step   int
	Method string
	Nth    int
	Kind   Kind
}

func (p Point) String() string {
	return fmt.Sprintf("step %d (%s #%d) %s", p.Step, p.Method, p.Nth, p.Kind)
}

// Spec is the faultstorage arming for p.
func (p Point) Spec() *faultstorage.FaultSpec {
	kind := faultstorage.KindError
	if p.Kind == Crash {
		kind = faultstorage.KindPanic
	}
	return &faultstorage.FaultSpec{Method: p.Method, NthCall: p.Nth, Kind: kind, Err: ErrInjected}
}

// Points enumerates every call of a recorded call log once per kind.
func Points(calls []faultstorage.CallRecord, kinds ...Kind) []Point {
	seen := map[string]int{}
	var out []Point
	for i, c := range calls {
		seen[c.Method]++
		for _, k := range kinds {
			out = append(out, Point{Step: i + 1, Method: c.Method, Nth: seen[c.Method], Kind: k})
		}
	}
	return out
}

// Image copies the SQLite files of dbPath (main file, WAL and rollback journal;
// not the shared-memory index, which the next open rebuilds) into dir and returns
// the copied main file's path. Taken while a connection is still open, it is the
// on-disk state a process killed at that instant leaves (a process crash, not a
// power loss: unsynced pages are still in the OS cache and so are copied).
func Image(dbPath, dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, filepath.Base(dbPath))
	for _, suffix := range []string{"", "-wal", "-journal"} {
		if err := copyFile(dbPath+suffix, dst+suffix); err != nil && !(suffix != "" && errors.Is(err, os.ErrNotExist)) {
			return "", err
		}
	}
	return dst, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- test harness copying its own temp files
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- see above
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// Session is one open of a database file through the production factory.
type Session struct {
	Path   string
	Store  storage.Storage             // as the factory returned it
	Faulty *faultstorage.FaultyStorage // wraps Store; disarmed until the driver arms it
	App    any                         // what Config.Bind built over Faulty
}

// Fixture carries one target's setup results (IDs, names) to its Run and Snapshot.
// The driver stores the target's position in the sequence under "seq".
type Fixture map[string]any

// Target is one multi-step operation under test.
type Target struct {
	Name string
	// Setup builds the operation's pre-state (unfaulted, once, on the base file).
	Setup func(ctx context.Context, s *Session, fx Fixture) error
	// Run performs the operation once through s.Faulty / s.App.
	Run func(ctx context.Context, s *Session, fx Fixture) error
	// Snapshot renders the rows of the operation's atomic unit as a canonical
	// string (no timestamps or other run-dependent values).
	Snapshot func(ctx context.Context, s *Session, fx Fixture) (string, error)
}

// KnownOpen tolerates one violation that is filed and not yet fixed. Empty Method
// matches any method; zero Kind any kind. A row that matches nothing fails the run
// so a fixed defect drops its row in the same PR.
type KnownOpen struct {
	Target, Method, Invariant, Issue string
	Kind                             Kind
}

// Config is what the driver needs from the application layer.
type Config struct {
	// Bind builds the application (for example a core over s.Faulty) after every open.
	Bind func(s *Session) error
	// Recover runs the application's own recovery after a reopen, before any check
	// (for example the owed-audit backfill the server schedules): a state it
	// converges is judged after convergence.
	Recover func(ctx context.Context, s *Session) error
	// Verify checks database-wide invariants (audit chain, keys) after a reopen.
	Verify func(ctx context.Context, s *Session) error
	// Snapshot renders database-wide rows every state includes (for example the
	// audit log's event-type histogram, so a missing audit row is a state change).
	Snapshot  func(ctx context.Context, s *Session) (string, error)
	KnownOpen []KnownOpen
	// MaxPoints bounds one exploration (default 400); Select, when set, picks the
	// points to run (the fuzz wrapper runs one).
	MaxPoints int
	Select    func([]Point) []Point
}

// Violation is one broken invariant at one fault point.
type Violation struct {
	Target, Invariant, Detail string
	Point                     Point
}

func (v Violation) String() string {
	return fmt.Sprintf("%s at %s: %s: %s", v.Target, v.Point, v.Invariant, v.Detail)
}

// Report is what one exploration covered and found.
type Report struct {
	Calls, Points, Unfired int
	Violations             []Violation
}

// Open opens path through the production factory (running its migrations) and binds cfg.
func Open(path string, cfg Config) (*Session, error) {
	st, err := appstorage.NewStorageFactory().CreateStorage(&config.Config{
		Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: path}},
	})
	if err != nil {
		return nil, err
	}
	s := &Session{Path: path, Store: st, Faulty: faultstorage.NewFaultyStorage(st, nil)}
	if cfg.Bind != nil {
		if err := cfg.Bind(s); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

// Close closes the store (flushing any buffered audit rows).
func (s *Session) Close() {
	if c, ok := s.Store.(io.Closer); ok {
		_ = c.Close()
	}
}

// Schema lists the database's tables, indexes and triggers with their SQL.
func (s *Session) Schema() (string, error) {
	d, ok := s.Store.(interface{ DB() *gorm.DB })
	if !ok {
		return "", fmt.Errorf("store %T exposes no DB()", s.Store)
	}
	var rows []string
	err := d.DB().Raw(`SELECT type || ' ' || name || ' ' || COALESCE(sql, '') FROM sqlite_master
		WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name`).Scan(&rows).Error
	return strings.Join(rows, "\n"), err
}
