package guardrules

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Bound ratchet (RATCHET-MUTANT-1). A test bound is a number that makes a guard
// pass or fail: a ceiling (max growth, max appended lines) or a floor (the
// minimum a scan must still find, so a broken matcher cannot read as "clean").
// Moving a ceiling up or a floor down is the cheapest way to turn a red guard
// green without fixing anything, so the registry in RatchetBoundsFile lists each
// bound and TestBoundRatchet compares it with the value at the merge base:
// the safe direction is free, the unsafe one needs a row in RatchetWaiversDir.
const (
	// RatchetBoundsFile is the registry: id, direction, file, regexp.
	RatchetBoundsFile = "docs/ratchet/bounds.tsv"
	// RatchetWaiversDir holds one <id>.tsv per waived move; see ParseWaiver.
	RatchetWaiversDir = "docs/ratchet/waivers.d"
	// EnvRatchetBase overrides the base ref (default: merge base with origin/main).
	EnvRatchetBase = "KEYORIX_RATCHET_BASE"

	Floor   = "floor"
	Ceiling = "ceiling"

	// Removed is the value of a bound whose registry row or constant is gone;
	// a waiver names it as `removed`.
	Removed = -1
)

// Bound is one registry row. Pattern has one capture group holding the integer
// and must match exactly once in File.
type Bound struct {
	ID, Dir, File string
	Pattern       *regexp.Regexp
}

// ParseBounds parses the registry: tab-separated `id direction file regexp`,
// `#` comment lines and blank lines ignored.
func ParseBounds(name string, data []byte) ([]Bound, error) {
	var out []Bound
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 4 {
			return nil, fmt.Errorf("%s:%d: want 4 tab-separated columns (id, direction, file, regexp), got %d", name, n, len(f))
		}
		if f[1] != Floor && f[1] != Ceiling {
			return nil, fmt.Errorf("%s:%d: direction %q must be %q or %q", name, n, f[1], Floor, Ceiling)
		}
		re, err := regexp.Compile(f[3])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: regexp: %w", name, n, err)
		}
		if re.NumSubexp() != 1 {
			return nil, fmt.Errorf("%s:%d: regexp must have exactly one capture group, has %d", name, n, re.NumSubexp())
		}
		if f[0] == "" || f[2] == "" || seen[f[0]] {
			return nil, fmt.Errorf("%s:%d: id and file must be set and the id unique (%q)", name, n, f[0])
		}
		seen[f[0]] = true
		out = append(out, Bound{ID: f[0], Dir: f[1], File: f[2], Pattern: re})
	}
	return out, sc.Err()
}

// Extract returns the bound's value in src. It fails unless the pattern matches
// exactly once: zero means the constant moved or was renamed (the ratchet would
// be blind), two means the pattern is ambiguous.
func (b Bound) Extract(src []byte) (int, error) {
	m := b.Pattern.FindAllSubmatch(src, -1)
	if len(m) != 1 {
		return 0, fmt.Errorf("%s: pattern %q matches %d time(s) in %s, want exactly 1", b.ID, b.Pattern, len(m), b.File)
	}
	v, err := strconv.Atoi(string(m[0][1]))
	if err != nil {
		return 0, fmt.Errorf("%s: captured %q is not an integer: %w", b.ID, m[0][1], err)
	}
	return v, nil
}

// Waiver allows one specific unsafe move of one bound.
type Waiver struct {
	ID       string
	From, To int
	PR, Why  string
}

// ParseWaiver parses a waivers.d fragment: one tab-separated row
// `id from to pr reason`; `to` may be `removed`. The file is named <id>.tsv
// when it holds the only waiver of that id, or <id>.<from>-<to>.tsv.
func ParseWaiver(name string, data []byte) (Waiver, error) {
	var rows []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rows = append(rows, line)
	}
	if len(rows) != 1 {
		return Waiver{}, fmt.Errorf("%s: want exactly one row, got %d", name, len(rows))
	}
	f := strings.Split(rows[0], "\t")
	if len(f) != 5 {
		return Waiver{}, fmt.Errorf("%s: want 5 tab-separated columns (id, from, to, pr, reason), got %d", name, len(f))
	}
	from, err := strconv.Atoi(f[1])
	if err != nil {
		return Waiver{}, fmt.Errorf("%s: from %q is not an integer", name, f[1])
	}
	if from < 0 {
		return Waiver{}, fmt.Errorf("%s: from %q must be a non-negative integer", name, f[1])
	}
	to := Removed
	if f[2] != "removed" {
		if to, err = strconv.Atoi(f[2]); err != nil || to < 0 {
			return Waiver{}, fmt.Errorf("%s: to %q must be a non-negative integer or `removed`", name, f[2])
		}
	}
	if f[0] == "" || !strings.HasPrefix(f[3], "#") || strings.TrimSpace(f[4]) == "" {
		return Waiver{}, fmt.Errorf("%s: id and reason must be set and pr must be #NNNN", name)
	}
	if base := strings.TrimSuffix(filepath.Base(name), ".tsv"); base != f[0] && !strings.HasPrefix(base, f[0]+".") {
		return Waiver{}, fmt.Errorf("%s: file name must start with the id %q", name, f[0])
	}
	return Waiver{ID: f[0], From: from, To: to, PR: f[3], Why: f[4]}, nil
}

// LoadWaivers reads every *.tsv of dir (a missing dir is no waivers).
func LoadWaivers(dir string) ([]Waiver, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil {
		return nil, err
	}
	slices.Sort(files)
	var out []Waiver
	for _, p := range files {
		data, err := os.ReadFile(p) // #nosec G304 -- fixed directory
		if err != nil {
			return nil, err
		}
		w, err := ParseWaiver(p, data)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, nil
}

// Unsafe reports whether moving a bound of direction dir from base to cur
// weakens it: a ceiling that rose, a floor that fell, or either one removed.
func Unsafe(dir string, base, cur int) bool {
	switch {
	case cur == Removed:
		return base != Removed
	case base == Removed:
		return false // a new bound is never a weakening
	case dir == Ceiling:
		return cur > base
	default:
		return cur < base
	}
}

// RatchetMove is one bound as seen at the base and now (Removed = absent).
type RatchetMove struct {
	Bound    Bound
	Base, At int
	Waivers  []Waiver
}

// RatchetFindings returns the problems of one move: empty when the value did
// not move, moved the safe way, or the unsafe move has a waiver naming exactly
// this id, base value and new value.
func RatchetFindings(m RatchetMove) []string {
	if !Unsafe(m.Bound.Dir, m.Base, m.At) {
		return nil
	}
	for _, w := range m.Waivers {
		if w.ID == m.Bound.ID && w.From == m.Base && w.To == m.At {
			return nil
		}
	}
	return []string{fmt.Sprintf("%s (%s in %s) moved the unsafe way: %s -> %s. Restore the value, or add %s/%s.%d-%s.tsv "+
		"(id, from, to, #PR, reason) so a reviewer sees the weakening",
		m.Bound.ID, m.Bound.Dir, m.Bound.File, fmtBound(m.Base), fmtBound(m.At), RatchetWaiversDir, m.Bound.ID, m.Base, fmtBound(m.At))}
}

// RatchetRow is one base registry row joined with what the working tree says.
// Cur is the row with the same id now (nil: the row was deleted). BaseRowNow is
// the BASE row's own file and pattern evaluated in the working tree (Removed
// when it no longer matches exactly once), so a retargeted row cannot hide a
// constant that fell.
type RatchetRow struct {
	Base               Bound
	BaseVal            int
	Cur                *Bound
	CurVal, BaseRowNow int
	Waivers            []Waiver
}

// RatchetCompare judges one bound by its BASE row, never the row at HEAD: the
// direction, file and pattern of the registry are part of the bound, so editing
// them is itself a weakening. It reports a finding when
//   - the value moved the unsafe way under the base direction (reading the base
//     row's constant when the row was retargeted, else the current value);
//   - the direction changed (floor <-> ceiling);
//   - the row was retargeted and the original constant no longer matches exactly
//     once (it is then judged as removed).
//
// A waiver naming the id, the base value and the value now covers the value move
// and the row edit together.
func RatchetCompare(r RatchetRow) []string {
	at := Removed
	retargeted := false
	dirChanged := false
	if r.Cur != nil {
		retargeted = r.Cur.File != r.Base.File || r.Cur.Pattern.String() != r.Base.Pattern.String()
		dirChanged = r.Cur.Dir != r.Base.Dir
		at = r.CurVal
		if retargeted {
			at = r.BaseRowNow
		}
	}
	out := RatchetFindings(RatchetMove{Bound: r.Base, Base: r.BaseVal, At: at, Waivers: r.Waivers})
	if dirChanged && !waived(r.Waivers, r.Base.ID, r.BaseVal, at) {
		out = append(out, fmt.Sprintf("%s: direction changed %s -> %s in %s. Restore the row, or add %s/%s.%d-%s.tsv "+
			"(id, from, to, #PR, reason) so a reviewer sees the weakening",
			r.Base.ID, r.Base.Dir, r.Cur.Dir, RatchetBoundsFile, RatchetWaiversDir, r.Base.ID, r.BaseVal, fmtBound(at)))
	}
	return out
}

func waived(ws []Waiver, id string, from, to int) bool {
	for _, w := range ws {
		if w.ID == id && w.From == from && w.To == to {
			return true
		}
	}
	return false
}

func fmtBound(v int) string {
	if v == Removed {
		return "removed"
	}
	return strconv.Itoa(v)
}
