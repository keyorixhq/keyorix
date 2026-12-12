package main

// gap.go: the pure logic of the calibration-gap report (no processes, no files
// except source files handed in). Everything here is unit-tested on fixtures in
// gap_test.go; main.go only drives `go test` and feeds the results in.

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Block is one basic block of a Go cover profile: file:startLine.startCol,endLine.endCol.
type Block struct {
	File       string // import-path form, as the profile prints it
	Start, End int    // line numbers
	Key        string // the whole "file:range" string, unique per block
	Stmts      int
}

// Profile maps a block key to its block and whether it was executed.
type Profile struct {
	Blocks  map[string]Block
	Covered map[string]bool
}

// ParseProfile reads the text format of `go test -coverprofile` (modes set, count
// and atomic; a block listed several times, as merged profiles do, counts as covered
// when any line has a non-zero count).
func ParseProfile(r io.Reader) (Profile, error) {
	p := Profile{Blocks: map[string]Block{}, Covered: map[string]bool{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "mode:") {
				continue
			}
		}
		colon := strings.LastIndex(line, ":")
		if colon < 0 {
			return p, fmt.Errorf("bad profile line %q", line)
		}
		file, rest := line[:colon], line[colon+1:]
		f := strings.Fields(rest)
		if len(f) != 3 {
			return p, fmt.Errorf("bad profile line %q", line)
		}
		rng := strings.Split(f[0], ",")
		if len(rng) != 2 {
			return p, fmt.Errorf("bad range in %q", line)
		}
		s, err1 := strconv.Atoi(strings.SplitN(rng[0], ".", 2)[0])
		e, err2 := strconv.Atoi(strings.SplitN(rng[1], ".", 2)[0])
		n, err3 := strconv.Atoi(f[1])
		cnt, err4 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return p, fmt.Errorf("bad numbers in %q", line)
		}
		key := file + ":" + f[0]
		p.Blocks[key] = Block{File: file, Start: s, End: e, Key: key, Stmts: n}
		if cnt > 0 {
			p.Covered[key] = true
		}
	}
	return p, sc.Err()
}

// FuncMap resolves a block to the function that contains it.
type FuncMap interface {
	FuncAt(file string, line int) string
}

// SourceFuncs maps (import-path file, line) to "pkg/file.go:Func" using the source
// files themselves. Open returns the source of an import-path file name.
type SourceFuncs struct {
	Open  func(file string) ([]byte, error)
	cache map[string][]span
}

type span struct {
	name       string
	start, end int
}

// FuncAt returns the enclosing function name, or "<package level>" when the block
// is outside every function (a package-level var initialiser), or "<unresolved>"
// when the source cannot be read or parsed: never a silent drop.
func (s *SourceFuncs) FuncAt(file string, line int) string {
	if s.cache == nil {
		s.cache = map[string][]span{}
	}
	spans, ok := s.cache[file]
	if !ok {
		src, err := s.Open(file)
		if err == nil {
			fset := token.NewFileSet()
			var af *ast.File
			af, err = parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
			if err == nil {
				for _, d := range af.Decls {
					fd, isFn := d.(*ast.FuncDecl)
					if !isFn {
						continue
					}
					name := fd.Name.Name
					if fd.Recv != nil && len(fd.Recv.List) == 1 {
						name = recvName(fd.Recv.List[0].Type) + "." + name
					}
					spans = append(spans, span{name, fset.Position(fd.Pos()).Line, fset.Position(fd.End()).Line})
				}
			}
		}
		if err != nil {
			spans = []span{{"<unresolved>", 0, 1 << 30}}
		}
		s.cache[file] = spans
	}
	for _, sp := range spans {
		if line >= sp.start && line <= sp.end {
			return sp.name
		}
	}
	return "<package level>"
}

func recvName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return recvName(t.X)
	case *ast.IndexListExpr:
		return recvName(t.X)
	}
	return "?"
}

// Group is the set of blocks of one function that the fuzz corpus covers and the
// calibration corpus does not.
type Group struct {
	Func   string // "import/path/file.go:Func"
	Blocks []string
	Stmts  int
	// First is the fuzz input (name) that first reached any block of the group;
	// Alloc is its cold single-input allocation in bytes (-1: not measured).
	First string
	Alloc int64
	// Verified: every block is also reached by a separate entry that measures its
	// inputs against the finished budget (set by the driver, never by Gap).
	Verified bool
}

// Gap computes the blocks covered by fuzz and not by calibration, grouped by
// function and sorted by statement count, largest first. A block that is in the
// fuzz profile but absent from the calibration profile's block list (a package
// the calibration binary did not instrument) counts as a gap too: it is reported,
// not dropped.
func Gap(calib, fuzz Profile, fm FuncMap) []Group {
	by := map[string]*Group{}
	for key, b := range fuzz.Blocks {
		if !fuzz.Covered[key] || calib.Covered[key] {
			continue
		}
		fn := b.File + ":" + fm.FuncAt(b.File, b.Start)
		g := by[fn]
		if g == nil {
			g = &Group{Func: fn, Alloc: -1}
			by[fn] = g
		}
		g.Blocks = append(g.Blocks, key)
		g.Stmts += b.Stmts
	}
	out := make([]Group, 0, len(by))
	for _, g := range by {
		sort.Strings(g.Blocks)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Stmts != out[j].Stmts {
			return out[i].Stmts > out[j].Stmts
		}
		return out[i].Func < out[j].Func
	})
	return out
}

// Attribute walks the fuzz inputs in order; covered(input) returns the set of block
// keys that single cold input covered and its allocation. The first input whose
// blocks intersect a group is recorded for it. It stops when every group has one.
func Attribute(groups []Group, inputs []string, run func(input string) (map[string]bool, int64)) {
	pending := len(groups)
	idx := map[string]int{}
	for i, g := range groups {
		for _, b := range g.Blocks {
			idx[b] = i
		}
	}
	for _, in := range inputs {
		if pending == 0 {
			return
		}
		cov, alloc := run(in)
		for b := range cov {
			if i, ok := idx[b]; ok && groups[i].First == "" {
				groups[i].First, groups[i].Alloc = in, alloc
				pending--
			}
		}
	}
}
