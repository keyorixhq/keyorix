package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const profA = `mode: set
ex/p/a.go:3.10,5.2 2 1
ex/p/a.go:6.10,8.2 3 0
ex/p/a.go:10.1,12.2 4 0
`

const profB = `mode: set
ex/p/a.go:3.10,5.2 2 1
ex/p/a.go:6.10,8.2 3 7
ex/p/a.go:10.1,12.2 4 0
ex/p/a.go:14.1,15.2 1 1
`

type fixedFuncs map[int]string

func (f fixedFuncs) FuncAt(_ string, line int) string {
	if n, ok := f[line]; ok {
		return n
	}
	return "other"
}

func TestParseProfileAndGap(t *testing.T) {
	a, err := ParseProfile(strings.NewReader(profA))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseProfile(strings.NewReader(profB))
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Blocks) != 3 || len(a.Covered) != 1 {
		t.Fatalf("profile A: blocks=%d covered=%d", len(a.Blocks), len(a.Covered))
	}
	g := Gap(a, b, fixedFuncs{6: "bigCount", 14: "tail"})
	if len(g) != 2 || g[0].Func != "ex/p/a.go:bigCount" || g[0].Stmts != 3 || g[1].Func != "ex/p/a.go:tail" {
		t.Fatalf("gap = %+v", g)
	}
	// the block the fuzz corpus never covered (10.1) must not appear
	for _, x := range g {
		for _, blk := range x.Blocks {
			if strings.Contains(blk, "10.1") {
				t.Fatalf("uncovered block reported: %s", blk)
			}
		}
	}
	if _, err := ParseProfile(strings.NewReader("mode: set\nnot a line\n")); err == nil {
		t.Fatal("malformed profile accepted")
	}
}

func TestAttributeStopsWhenAllGroupsHaveAnInput(t *testing.T) {
	groups := []Group{{Func: "f", Blocks: []string{"k1"}, Alloc: -1}, {Func: "g", Blocks: []string{"k2"}, Alloc: -1}}
	calls := 0
	Attribute(groups, []string{"i0", "i1", "i2", "i3"}, func(in string) (map[string]bool, int64) {
		calls++
		switch in {
		case "i1":
			return map[string]bool{"k1": true}, 111
		case "i2":
			return map[string]bool{"k1": true, "k2": true}, 222
		}
		return nil, 5
	})
	if calls != 3 || groups[0].First != "i1" || groups[0].Alloc != 111 || groups[1].First != "i2" || groups[1].Alloc != 222 {
		t.Fatalf("calls=%d groups=%+v", calls, groups)
	}
}

func TestSourceFuncsResolvesMethodsAndUnresolved(t *testing.T) {
	src := "package x\nvar v = 1\nfunc F() {\n}\ntype T struct{}\nfunc (t *T) M() {\n}\n"
	sf := &SourceFuncs{Open: func(string) ([]byte, error) { return []byte(src), nil }}
	if got := sf.FuncAt("x.go", 3); got != "F" {
		t.Fatalf("F: %q", got)
	}
	if got := sf.FuncAt("x.go", 6); got != "T.M" {
		t.Fatalf("method: %q", got)
	}
	if got := sf.FuncAt("x.go", 2); got != "<package level>" {
		t.Fatalf("pkg level: %q", got)
	}
	bad := &SourceFuncs{Open: func(string) ([]byte, error) { return nil, os.ErrNotExist }}
	if got := bad.FuncAt("x.go", 3); got != "<unresolved>" {
		t.Fatalf("unresolved must be visible, got %q", got)
	}
}

// ---- end to end on a fixture module -----------------------------------------

const fixtureParser = `package fx

// Parse sizes a slice from a claimed count before looking at the body: the shape
// of a length-claiming protocol. The large branch is bigCount.
func Parse(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	n := int(b[0])
	if n > 100 {
		return bigCount(n)
	}
	return n
}

func bigCount(n int) int {
	s := make([][]byte, n*1000)
	return len(s)
}
`

func fixtureTest(calibSeeds string) string {
	return `package fx

import "testing"

var fuzzSeeds = [][]byte{{}, {3}, {200}}

func TestCalib(t *testing.T) {
	t.Run("corpus", func(t *testing.T) {
		for _, s := range [][]byte{` + calibSeeds + `} {
			Parse(s)
		}
	})
}

func TestClasses(t *testing.T) {
	t.Run("fx", func(t *testing.T) {
		t.Log("CALGAP-CLASS fx len-at-max: no calibration seed matches")
	})
}

func FuzzParse(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) { Parse(b) })
}
`
}

func runFixture(t *testing.T, calibSeeds string) string {
	t.Helper()
	root := t.TempDir()
	pkg := filepath.Join(root, "fx")
	if err := os.MkdirAll(pkg, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"go.mod": "module example.com/fixture\n\ngo 1.21\n", "fx/p.go": fixtureParser, "fx/p_test.go": fixtureTest(calibSeeds)} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tg := target{ID: "fx", Pkg: "fx", CalibRun: "^TestCalib$/^corpus$", FuzzFunc: "FuzzParse", ClassRun: "^TestClasses$"}
	var rep bytes.Buffer
	out := t.TempDir()
	built := map[string]string{}
	defer func() {
		for _, b := range built {
			_ = os.Remove(b)
		}
	}()
	if _, err := runTarget(root, out, "", 50, tg, built, &rep); err != nil {
		t.Fatalf("runTarget: %v", err)
	}
	return rep.String()
}

// RED: calibration never sees a large claimed count, so bigCount is reported.
// GREEN: the same fixture with a large-count calibration seed reports no gap.
func TestCalibrationGapRedGreen(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a fixture module")
	}
	red := runFixture(t, "{}, {3}")
	if !strings.Contains(red, "calibration gap:") || !strings.Contains(red, "bigCount") {
		t.Fatalf("RED: want a gap in bigCount, got:\n%s", red)
	}
	t.Logf("RED report:\n%s", red)
	if !strings.Contains(red, "first input seed#2") {
		t.Fatalf("RED: gap must name the first input that reached it:\n%s", red)
	}
	if !strings.Contains(red, "hostile class missing: fx len-at-max") {
		t.Fatalf("RED: hostile class line from the class test not surfaced:\n%s", red)
	}
	green := runFixture(t, "{}, {3}, {200}")
	if strings.Contains(green, "calibration gap:") {
		t.Fatalf("GREEN: seed added, no gap expected, got:\n%s", green)
	}
}
