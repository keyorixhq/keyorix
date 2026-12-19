package persist

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

func TestPoints_EveryCallOncePerKindWithPerMethodOrdinal(t *testing.T) {
	calls := []faultstorage.CallRecord{{Method: "A"}, {Method: "B"}, {Method: "A"}}
	got := Points(calls, Error, Crash)
	want := []Point{
		{1, "A", 1, Error}, {1, "A", 1, Crash},
		{2, "B", 1, Error}, {2, "B", 1, Crash},
		{3, "A", 2, Error}, {3, "A", 2, Crash},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d points, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("point %d = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestPointSpec_CrashPanicsAndErrorFails(t *testing.T) {
	if s := (Point{Method: "M", Nth: 3, Kind: Crash}).Spec(); s.Kind != faultstorage.KindPanic || s.NthCall != 3 || s.Method != "M" {
		t.Fatalf("crash spec = %+v", s)
	}
	if s := (Point{Method: "M", Nth: 1, Kind: Error}).Spec(); s.Kind != faultstorage.KindError || !errors.Is(s.Err, ErrInjected) {
		t.Fatalf("error spec = %+v", s)
	}
}

// TestImage_CopiesMainWALAndJournalButNotSHM: the image is what the next open
// reads (the shared-memory index is rebuilt from the WAL), and a missing WAL or
// journal is not an error but a missing main file is.
func TestImage_CopiesMainWALAndJournalButNotSHM(t *testing.T) {
	src := filepath.Join(t.TempDir(), "kx.db")
	for suffix, body := range map[string]string{"": "main", "-wal": "wal", "-shm": "shm"} {
		if err := os.WriteFile(src+suffix, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dst, err := Image(src, filepath.Join(t.TempDir(), "img"))
	if err != nil {
		t.Fatalf("Image: %v", err)
	}
	for suffix, want := range map[string]string{"": "main", "-wal": "wal"} {
		if b, err := os.ReadFile(dst + suffix); err != nil || !bytes.Equal(b, []byte(want)) {
			t.Fatalf("image%s = %q, %v; want %q", suffix, b, err, want)
		}
	}
	for _, suffix := range []string{"-shm", "-journal"} {
		if _, err := os.Stat(dst + suffix); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("image%s exists (err %v), want absent", suffix, err)
		}
	}
	if _, err := Image(filepath.Join(t.TempDir(), "missing.db"), t.TempDir()); err == nil {
		t.Fatalf("Image of a missing main file succeeded")
	}
}

func TestDecode_PicksSequenceAndOnePoint(t *testing.T) {
	catalog := []Target{{Name: "a"}, {Name: "b"}, {Name: "c"}}
	seq, pick := Decode([]byte{1, 2, 4, 0, 5}, catalog)
	if len(seq) != 2 || seq[0].Name != "c" || seq[1].Name != "b" {
		t.Fatalf("sequence = %v, want [c b]", seq)
	}
	points := Points([]faultstorage.CallRecord{{Method: "A"}, {Method: "B"}, {Method: "C"}}, Error)
	if got := pick(points); len(got) != 1 || got[0] != points[5%3] {
		t.Fatalf("pick = %v, want [%v]", got, points[5%3])
	}
	if seq, _ := Decode(nil, catalog); seq != nil {
		t.Fatalf("empty input decoded to %v", seq)
	}
	if _, pick := Decode([]byte{0, 1}, catalog); pick(points) != nil {
		t.Fatalf("input without point bytes selected a point")
	}
}

func TestDiff_ShowsFirstDifferingLine(t *testing.T) {
	if d := diff("a\nb\nc", "a\nx\nc"); !strings.Contains(d, `line 2: want "b"`) || !strings.Contains(d, `got "x"`) {
		t.Fatalf("diff = %q", d)
	}
	if d := diff("a", "a\nb"); !strings.Contains(d, `got "b"`) {
		t.Fatalf("diff of a longer snapshot = %q", d)
	}
}

// TestPersistImportedOnlyFromTests: the package imports testing and the storage
// factory for the harness; a non-test import would link it into a binary.
func TestPersistImportedOnlyFromTests(t *testing.T) {
	var root string
	func() {
		defer func() { _ = recover() }()
		root = srcpath.RepoRoot()
	}()
	if root == "" {
		t.Skip("repo root not resolvable (binary run away from checkout)")
	}
	const importPath = `"github.com/keyorixhq/keyorix/internal/fuzzutil/persist"`
	var offenders []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, e := os.ReadFile(p) // #nosec G304 -- walking this repo's own tree
		if e == nil && bytes.Contains(b, []byte(importPath)) {
			rel, _ := filepath.Rel(root, p)
			offenders = append(offenders, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(offenders) > 0 {
		t.Fatalf("persist is test-only but is imported by non-test file(s): %s", strings.Join(offenders, ", "))
	}
}
