package guards

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// atomicityWideExemptDir holds the classified hits of the widened atomicity scan
// (atomicity_guard_widened_test.go), one or more *.tsv fragments, each row
// `function <TAB> class <TAB> reason`. They are kept apart from docs/atomicity-exempt.tsv
// on purpose: every row of that ledger needs an independent-review sidecar
// (docs/atomicity-exempt.reviewed.d) and is read by statemap and server/faultops, which
// know only the two receivers the old scan walks. A new row is a new fragment file
// (CLAUDE.md, "Shared ledgers"), never an edit of an existing one.
const atomicityWideExemptDir = "../../../docs/atomicity-wide-exempt.d"

// atomicityWideClasses: B, C, D, S are the classes of docs/atomicity-exempt.tsv. U is the
// class of the day-one baseline: a hit that existed when the widened scan was added and
// has NOT been classified yet. It pins the set (a new hit fails, a fixed one makes its row
// stale) without claiming anyone reviewed the function. Class A (a real bug) is fixed,
// never listed.
var atomicityWideClasses = map[string]bool{"B": true, "C": true, "D": true, "S": true, "U": true}

// loadAtomicityWideExempt reads every fragment of dir. A malformed row, an unknown
// class or a key listed twice (in one file or across files) is fatal.
//
// dir-listing-ok: dir is the ledger fragment directory under docs/, not a core source dir.
func loadAtomicityWideExempt(t testing.TB, dir string) map[string]string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	src := map[string]string{}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("atomicity guard (widened): %v", err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Split(line, "\t")
			if len(f) != 3 || f[0] == "" || strings.TrimSpace(f[2]) == "" || !atomicityWideClasses[f[1]] {
				t.Fatalf("atomicity guard (widened): %s:%d: want function<TAB>class(B,C,D,S,U)<TAB>reason, got %q", name, i+1, line)
			}
			if prev, dup := src[f[0]]; dup {
				t.Fatalf("atomicity guard (widened): %s:%d: %q is already listed in %s", name, i+1, f[0], prev)
			}
			src[f[0]] = fmt.Sprintf("%s:%d", filepath.Base(name), i+1)
			out[f[0]] = f[1]
		}
	}
	return out
}
