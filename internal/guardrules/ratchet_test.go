package guardrules

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

func loadRegistry(t testing.TB, root string) []Bound {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(RatchetBoundsFile))
	data, err := os.ReadFile(p) // #nosec G304 -- fixed registry path
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	bounds, err := ParseBounds(RatchetBoundsFile, data)
	if err != nil {
		t.Fatal(err)
	}
	return bounds
}

// TestBoundRatchet_RegistryMatchesSource is the half that needs no git: every
// registered bound's pattern still finds its constant exactly once in the
// working tree (a renamed or reformatted constant would blind the ratchet), and
// every waiver parses and names a registered bound.
func TestBoundRatchet_RegistryMatchesSource(t *testing.T) {
	root := srcpath.RepoRoot()
	bounds := loadRegistry(t, root)
	if len(bounds) < 10 {
		t.Fatalf("registry lists %d bounds: the ratchet registry was emptied", len(bounds))
	}
	ids := map[string]bool{}
	for _, b := range bounds {
		ids[b.ID] = true
		src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(b.File))) // #nosec G304 -- registry path
		if err != nil {
			t.Errorf("%s: %v", b.ID, err)
			continue
		}
		if _, err := b.Extract(src); err != nil {
			t.Error(err)
		}
	}
	waivers, err := LoadWaivers(filepath.Join(root, filepath.FromSlash(RatchetWaiversDir)))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range waivers {
		// a waiver for a bound deleted from the registry stays valid history
		if w.To != Removed && !ids[w.ID] {
			t.Errorf("waiver %s.%d-%d names no registered bound", w.ID, w.From, w.To)
		}
	}
}

// TestBoundRatchet compares every bound with its value at the merge base with
// origin/main (or $KEYORIX_RATCHET_BASE). Blocking: its report-only rollout row
// was removed after a green nightly (#6355). Without a resolvable base (a
// shallow clone, no origin remote) it logs why and skips: it never passes silently.
func TestBoundRatchet(t *testing.T) {
	g := Rollout(t)
	root := srcpath.RepoRoot()
	base, err := ratchetBase(root)
	if err != nil {
		t.Skipf("RATCHET SKIPPED, no base to compare with: %v", err)
	}
	t.Logf("ratchet base %s", base)
	waivers, err := LoadWaivers(filepath.Join(root, filepath.FromSlash(RatchetWaiversDir)))
	if err != nil {
		t.Fatal(err)
	}
	cur := loadRegistry(t, root)
	curIDs := map[string]bool{}
	for _, b := range cur {
		curIDs[b.ID] = true
	}
	baseReg, err := gitShow(root, base, RatchetBoundsFile)
	if err != nil {
		t.Logf("base has no registry yet (%v): every bound is new", err)
		baseReg = nil
	}
	baseBounds, err := ParseBounds("base:"+RatchetBoundsFile, baseReg)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, bb := range baseBounds {
		row := RatchetRow{Base: bb, BaseVal: valueAt(t, root, base, bb), Waivers: waivers}
		if curIDs[bb.ID] {
			for _, cb := range cur {
				if cb.ID == bb.ID {
					row.Cur = &cb
					row.CurVal = valueAt(t, root, "", cb)
					row.BaseRowNow = valueAt(t, root, "", bb)
				}
			}
		}
		checked++
		for _, f := range RatchetCompare(row) {
			g.Error(f)
		}
	}
	t.Logf("ratchet: %d bound(s) compared with the base registry, %d registered now", checked, len(cur))
}

// valueAt reads a bound from the working tree (ref == "") or from git; a
// constant absent at ref counts as Removed (the registry integrity test is
// what makes a missing constant in the working tree loud).
func valueAt(t testing.TB, root, ref string, b Bound) int {
	t.Helper()
	var src []byte
	var err error
	if ref == "" {
		src, err = os.ReadFile(filepath.Join(root, filepath.FromSlash(b.File))) // #nosec G304 -- registry path
	} else {
		src, err = gitShow(root, ref, b.File)
	}
	if err != nil {
		return Removed
	}
	v, err := b.Extract(src)
	if err != nil {
		return Removed
	}
	return v
}

func ratchetBase(root string) (string, error) {
	if ref := os.Getenv(EnvRatchetBase); ref != "" {
		return ref, nil
	}
	out, err := exec.Command("git", "-C", root, "merge-base", "HEAD", "origin/main").Output()
	if err != nil {
		return "", fmt.Errorf("git merge-base HEAD origin/main: %w (set %s to a ref to compare with)", err, EnvRatchetBase)
	}
	return strings.TrimSpace(string(out)), nil
}

func gitShow(root, ref, path string) ([]byte, error) {
	return exec.Command("git", "-C", root, "show", ref+":"+path).Output() // #nosec G204 -- ref from git/env, fixed path
}

// TestBoundRatchet_Calibration: the ratchet rejects each way of weakening a
// bound and accepts the safe moves and a matching waiver (mutant harness).
func TestBoundRatchet_Calibration(t *testing.T) {
	ceil := Bound{ID: "MAX", Dir: Ceiling, File: "f"}
	flr := Bound{ID: "MIN", Dir: Floor, File: "f"}
	w := func(id string, from, to int) []Waiver {
		return []Waiver{{ID: id, From: from, To: to, PR: "#1", Why: "x"}}
	}
	mv := func(b Bound, base, at int, ws ...Waiver) RatchetMove {
		return RatchetMove{Bound: b, Base: base, At: at, Waivers: ws}
	}
	Calibrate(t, RatchetFindings,
		Clean("unchanged ceiling", mv(ceil, 50, 50)),
		Clean("ceiling lowered", mv(ceil, 50, 40)),
		Clean("floor raised", mv(flr, 20, 30)),
		Clean("new bound", mv(flr, Removed, 30)),
		Clean("ceiling raised with its waiver", mv(ceil, 50, 60, w("MAX", 50, 60)...)),
		Clean("bound removed with its waiver", mv(flr, 20, Removed, w("MIN", 20, Removed)...)),
		Mutant("ceiling raised", mv(ceil, 50, 51), "MAX"),
		Mutant("floor lowered by one", mv(flr, 20, 19), "MIN"),
		Mutant("floor lowered to zero", mv(flr, 20, 0), "20 -> 0"),
		Mutant("bound removed", mv(flr, 20, Removed), "20 -> removed"),
		Mutant("waiver for another bound", mv(ceil, 50, 60, w("OTHER", 50, 60)...), "MAX"),
		Mutant("waiver for another base", mv(ceil, 50, 60, w("MAX", 40, 60)...), "MAX"),
		Mutant("waiver for a smaller raise", mv(ceil, 50, 60, w("MAX", 50, 55)...), "MAX"),
	)
	calibrateRatchetCompare(t)
}

// calibrateRatchetCompare (run by TestBoundRatchet_Calibration, the calibration the
// guard-mutants row names): the loop that joins the base row with the
// row at HEAD judges by the BASE row: flipping a direction or retargeting a row
// is a weakening, and the original constant is still checked (mutant harness).
func calibrateRatchetCompare(t *testing.T) {
	pat := func(s string) *regexp.Regexp { return regexp.MustCompile(s) }
	flr := Bound{ID: "MIN", Dir: Floor, File: "a.go", Pattern: pat(`min=(\d+)`)}
	flipped := Bound{ID: "MIN", Dir: Ceiling, File: "a.go", Pattern: pat(`min=(\d+)`)}
	moved := Bound{ID: "MIN", Dir: Floor, File: "b.go", Pattern: pat(`min=(\d+)`)}
	repat := Bound{ID: "MIN", Dir: Floor, File: "a.go", Pattern: pat(`other=(\d+)`)}
	same := flr
	w := func(from, to int) []Waiver {
		return []Waiver{{ID: "MIN", From: from, To: to, PR: "#1", Why: "x"}}
	}
	row := func(cur *Bound, baseVal, curVal, baseRowNow int, ws []Waiver) RatchetRow {
		return RatchetRow{Base: flr, BaseVal: baseVal, Cur: cur, CurVal: curVal, BaseRowNow: baseRowNow, Waivers: ws}
	}
	Calibrate(t, RatchetCompare,
		Clean("unchanged row and value", row(&same, 1, 1, 1, nil)),
		Clean("floor raised", row(&same, 1, 2, 2, nil)),
		Clean("row retargeted, original unchanged", row(&moved, 5, 9, 5, nil)),
		Clean("row retargeted, original raised", row(&repat, 5, 9, 6, nil)),
		Clean("direction flipped with its waiver", row(&flipped, 1, 0, 0, w(1, 0))),
		Mutant("floor lowered", row(&same, 1, 0, 0, nil), "MIN"),
		Mutant("direction flipped floor->ceiling and lowered", row(&flipped, 1, 0, 0, nil), "direction changed floor -> ceiling"),
		Mutant("direction flipped, value kept", row(&flipped, 1, 1, 1, nil), "direction changed"),
		Mutant("direction flipped and lowered is still a floor fall", row(&flipped, 1, 0, 0, nil), "1 -> 0"),
		Mutant("row retargeted to a higher constant while the original fell", row(&moved, 5, 9, 3, nil), "5 -> 3"),
		Mutant("row retargeted by pattern while the original fell", row(&repat, 5, 9, 3, nil), "5 -> 3"),
		Mutant("row retargeted and the original is gone", row(&moved, 5, 9, Removed, nil), "5 -> removed"),
		Mutant("row deleted", row(nil, 5, Removed, Removed, nil), "5 -> removed"),
		Mutant("waiver for another move", row(&flipped, 1, 0, 0, w(1, 5)), "MIN"),
	)
}

// TestBoundRatchet_ParseCalibration: the registry and waiver parsers refuse the
// malformed rows that would silently disable a bound.
func TestBoundRatchet_ParseCalibration(t *testing.T) {
	parse := func(in string) []string {
		if _, err := ParseBounds("t", []byte(in)); err != nil {
			return []string{err.Error()}
		}
		return nil
	}
	Calibrate(t, parse,
		Clean("good row", "A\tfloor\tf.go\tx=(\\d+)\n"),
		Mutant("unknown direction", "A\tmiddle\tf.go\tx=(\\d+)\n", "direction"),
		Mutant("no capture group", "A\tfloor\tf.go\tx=\\d+\n", "capture group"),
		Mutant("two groups", "A\tfloor\tf.go\t(x)=(\\d+)\n", "capture group"),
		Mutant("duplicate id", "A\tfloor\tf.go\tx=(\\d+)\nA\tceiling\tg.go\ty=(\\d+)\n", "unique"),
		Mutant("short row", "A\tfloor\tf.go\n", "4 tab-separated"),
	)
	pw := func(in string) []string {
		if _, err := ParseWaiver("A.50-60.tsv", []byte(in)); err != nil {
			return []string{err.Error()}
		}
		return nil
	}
	Calibrate(t, pw,
		Clean("good waiver", "A\t50\t60\t#12\treason\n"),
		Clean("removal waiver", "A\t50\tremoved\t#12\treason\n"),
		Mutant("no reason", "A\t50\t60\t#12\t \n", "reason"),
		Mutant("no PR", "A\t50\t60\t12\treason\n", "pr must be"),
		Mutant("non-numeric to", "A\t50\tlots\t#12\treason\n", "to"),
		Mutant("negative from", "A\t-5\t60\t#12\treason\n", "from"),
	)
	var b Bound
	b.Pattern = regexp.MustCompile(`x=(\d+)`)
	ex := func(in string) []string {
		if _, err := b.Extract([]byte(in)); err != nil {
			return []string{err.Error()}
		}
		return nil
	}
	Calibrate(t, ex,
		Clean("one match", "x=5"),
		Mutant("constant renamed (no match)", "y=5", "0 time"),
		Mutant("ambiguous (two matches)", "x=5\nx=6", "2 time"),
	)
}
