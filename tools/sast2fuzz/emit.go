package sast2fuzz

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Target is the function a harness enters: the sink's enclosing function for
// a single alert, the chokepoint for a cluster.
type Target struct {
	PkgDir, PkgName string
	Name            string // function or method name
	Recv            string // "" for a function, "T" or "*T" for a method
	Params          []string
	Results         int
	Generic         bool // type parameters on the function or its receiver: never called or pinned
	InClosure       bool // the sink sits in a func literal inside Name
}

// Display is the target in pkg.Func / pkg.(*T).Method form.
func (t Target) Display() string {
	if t.Recv != "" {
		return t.PkgName + ".(" + t.Recv + ")." + t.Name
	}
	return t.PkgName + "." + t.Name
}

var fuzzable = map[string]string{ // type -> zero literal for f.Add
	"string": `""`, "[]byte": `[]byte(nil)`, "bool": "false",
	"int": "int(0)", "int8": "int8(0)", "int16": "int16(0)", "int32": "int32(0)", "int64": "int64(0)",
	"uint": "uint(0)", "uint8": "uint8(0)", "uint16": "uint16(0)", "uint32": "uint32(0)", "uint64": "uint64(0)",
	"byte": "byte(0)", "rune": "rune(0)", "float32": "float32(0)", "float64": "float64(0)",
}

const ctxType = "context.Context"

// Callable reports whether the harness can call the target with fuzzed
// primitives (plus a background context); a method is called on a zero
// receiver the reviewer must replace.
func (t Target) Callable() bool {
	if t.Generic || t.Name == "init" || t.Name == "main" {
		return false
	}
	for _, p := range t.Params {
		if _, ok := fuzzable[p]; !ok && p != ctxType {
			return false
		}
	}
	return true
}

// FindTarget parses the sink's file and returns its enclosing top-level function.
func FindTarget(root, file string, line int) (Target, error) {
	t := Target{PkgDir: path.Dir(file), PkgName: guessPkgName(path.Dir(file))}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(file)), nil, parser.SkipObjectResolution)
	if err != nil {
		return t, err
	}
	t.PkgName = f.Name.Name
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fset.Position(fd.Pos()).Line > line || fset.Position(fd.End()).Line < line {
			continue
		}
		t.Name = fd.Name.Name
		t.Generic = fd.Type.TypeParams != nil
		if fd.Recv != nil && len(fd.Recv.List) == 1 {
			rt := fd.Recv.List[0].Type
			if st, ok := rt.(*ast.StarExpr); ok {
				rt = st.X
				t.Recv = "*"
			}
			switch x := rt.(type) {
			case *ast.Ident:
				t.Recv += x.Name
			case *ast.IndexExpr, *ast.IndexListExpr:
				t.Recv += types.ExprString(x)
				t.Generic = true
			}
		}
		for _, fl := range fd.Type.Params.List {
			n := max(len(fl.Names), 1)
			for range n {
				t.Params = append(t.Params, types.ExprString(fl.Type))
			}
		}
		if fd.Type.Results != nil {
			for _, fl := range fd.Type.Results.List {
				t.Results += max(len(fl.Names), 1)
			}
		}
		if fd.Body != nil {
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if fl, ok := n.(*ast.FuncLit); ok && fset.Position(fl.Pos()).Line <= line && fset.Position(fl.End()).Line >= line {
					t.InClosure = true
				}
				return !t.InClosure
			})
		}
		return t, nil
	}
	return t, fmt.Errorf("%s:%d: no enclosing function (package-level initialiser?)", file, line)
}

func guessPkgName(dir string) string {
	b := strings.Map(func(r rune) rune {
		if r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(path.Base(dir)))
	if b == "" || b[0] >= '0' && b[0] <= '9' {
		return "main"
	}
	return b
}

// kindTemplate is the per-sink-kind part of a skeleton. Seeds are generic
// hostile shapes for the kind, never text taken from an alert.
type kindTemplate struct {
	Seeds   []string
	Fixture string
	Oracle  string
}

var templates = map[string]kindTemplate{
	KindPath: {
		Seeds:   []string{"../../../../etc/passwd", "a/../../b", "/abs/path", "dir/./file", "nul\x00byte", `..\..\windows`, "%2e%2e%2f"},
		Fixture: "root every path under t.TempDir() and hand the target that base; never point it at a real directory.",
		Oracle:  "the resolved path stays under the base (filepath.Rel has no \"..\" prefix) and nothing outside it is opened, created, renamed or removed.",
	},
	KindSQL: {
		Seeds:   []string{"' OR '1'='1", "1; DROP TABLE t--", `a" OR 1=1 --`, "%' --", "\x00"},
		Fixture: "a recording database/sql driver (or SQLite in t.TempDir()) that captures every query text the target sends.",
		Oracle:  "the query text is the same for every input: input reaches the driver only as a bound argument, never inside the SQL string.",
	},
	KindCommand: {
		Seeds:   []string{"; id", "$(id)", "`id`", "| cat /etc/passwd", "-oProxyCommand=x", "--help", "a\nb"},
		Fixture: "replace program lookup with a recorder (PATH = empty t.TempDir(), or the package's exec hook); the harness must never start a real process.",
		Oracle:  "argv[0] is a constant, no shell -c string contains the input, and the input never becomes an option (leading '-') unless the caller allows it.",
	},
	KindSSRF: {
		Seeds:   []string{"http://169.254.169.254/latest/meta-data/", "http://[::1]:80/", "http://0x7f000001/", "http://127.1/", "http://u@evil@10.0.0.1/", "file:///etc/passwd", "gopher://x/"},
		Fixture: "inject a netutil.Dialer whose Resolve and dial are recorders; no dial may leave the process (no real network).",
		Oracle:  "every dial goes through the guard, and a private, loopback, link-local or non-http(s) target is refused before any connection.",
	},
	KindDeser: {
		Seeds:   []string{`{"a":`, "[[[[[[[[[[[[", `{"a":1,"a":2}`, "\xef\xbb\xbf{}", "!!binary AAAA", `<!DOCTYPE x [<!ENTITY a "aaaa">]>`},
		Fixture: "feed the bytes to the decoder exactly as the caller does (same size cap, same target type).",
		Oracle:  "decode never panics, work and allocation stay bounded by the input size, and the decoded value is re-validated before use.",
	},
	KindCrypto: {
		Seeds:   []string{"", "\x00", strings.Repeat("\x00", 16), strings.Repeat("A", 32)},
		Fixture: "a fixed test key and nonce generated inside the harness; never a real key.",
		Oracle:  "round-trip holds, any single-bit tamper of ciphertext, tag or AAD is rejected, secret comparisons are constant-time, weak algorithms and short keys are refused.",
	},
}

// Harness is one generated file: an entry target plus the beacons of every
// alert it is meant to reach.
type Harness struct {
	Fuzz     string
	File     string // module-relative output path of the harness
	Target   Target
	TargetOK bool // Target was resolved from source
	Note     string
	Alerts   []Alert
	Cluster  string // cluster id, "" for a single-alert harness
}

// CoverPkg is the -coverpkg list: every package holding a beacon.
func (h Harness) CoverPkg() string {
	var dirs []string
	for _, a := range h.Alerts {
		dirs = append(dirs, "./"+path.Dir(a.File))
	}
	sort.Strings(dirs)
	return strings.Join(slices.Compact(dirs), ",")
}

func title(kind string) string { return strings.ToUpper(kind[:1]) + kind[1:] }

// Render produces the gofmt'ed skeleton source.
func (h Harness) Render() ([]byte, error) {
	var b bytes.Buffer
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	t := h.Target
	kinds := []string{}
	for _, a := range h.Alerts {
		kinds = append(kinds, a.Kind)
	}
	sort.Strings(kinds)
	kinds = slices.Compact(kinds)

	w("// sast2fuzz skeleton: UNTRUSTED, UNREVIEWED, INERT (f.Skip below). Generated by\n")
	w("// tools/sast2fuzz from static-analysis alerts. To promote it:\n")
	w("//  1. build the in-wall fixture (TODO(fixture)) so inputs start next to the sink;\n")
	w("//  2. write the oracle (TODO(oracle)); a violation calls\n")
	w("//     t.Fatalf(\"sast2fuzz-oracle alert=<id>: ...\") so the classifier attributes it;\n")
	w("//  3. red-proof the oracle, delete the f.Skip line, rename the file and register\n")
	w("//     the target in scripts/fuzzing/targets.d/.\n//\n")
	if h.Cluster != "" {
		w("// Cluster %s: entry is the chokepoint %s, which dominates every beacon below\n", h.Cluster, t.Display())
		w("// in the call graph (all paths from an entry point to each sink pass through it).\n")
	} else if h.TargetOK {
		w("// Entry: %s, the function that encloses the sink.\n", t.Display())
	}
	if h.Note != "" {
		w("// Note: %s\n", h.Note)
	}
	w("//\n")
	for _, a := range h.Alerts {
		w("//sast2fuzz:beacon id=%s kind=%s file=%s line=%d rules=%s\n", a.ID, a.Kind, a.File, a.Line, strings.Join(a.Rules, ","))
	}
	w("//\n// Reach (each beacon line covered on seed replay; run on a rig, never unreviewed on a workstation):\n")
	w("//   go test ./%s -run '^%s$' -coverpkg=%s -coverprofile=%s.cover\n", t.PkgDir, h.Fuzz, h.CoverPkg(), h.Fuzz)
	w("//   go run ./tools/sast2fuzz/cmd/sast2fuzz classify -manifest MANIFEST.tsv -cover %s.cover -log fuzz.log\n\n", h.Fuzz)
	w("package %s\n\n", t.PkgName)

	call := h.TargetOK && t.Callable()
	useCtx := call && slices.Contains(t.Params, ctxType)
	w("import (\n")
	if useCtx {
		w("\t\"context\"\n")
	}
	w("\t\"testing\"\n)\n\n")

	w("func %s(f *testing.F) {\n", h.Fuzz)
	w("\tf.Skip(\"sast2fuzz skeleton: fill the fixture and the oracle, red-proof, then delete this line\")\n\n")

	// Fuzz parameters and the seed column (first string or []byte parameter).
	var fparams []string // types
	var args []string    // call arguments
	if call {
		for _, p := range t.Params {
			if p == ctxType {
				args = append(args, "context.Background()")
				continue
			}
			args = append(args, fmt.Sprintf("p%d", len(fparams)))
			fparams = append(fparams, p)
		}
	} else {
		fparams = []string{"[]byte"}
	}
	seedCol := -1
	for i, p := range fparams {
		if p == "string" || p == "[]byte" {
			seedCol = i
			break
		}
	}
	w("\t// Seeds: generic hostile shapes for kind %s, not taken from any alert.\n", strings.Join(kinds, "+"))
	var seeds []string
	for _, k := range kinds {
		seeds = append(seeds, templates[k].Seeds...)
	}
	if seedCol < 0 {
		seeds = seeds[:1]
	}
	for _, s := range seeds {
		vals := make([]string, len(fparams))
		for i, p := range fparams {
			vals[i] = fuzzable[p]
			if i == seedCol {
				vals[i] = strconv.Quote(s)
				if p == "[]byte" {
					vals[i] = "[]byte(" + vals[i] + ")"
				}
			}
		}
		w("\tf.Add(%s)\n", strings.Join(vals, ", "))
	}

	sig := make([]string, len(fparams))
	for i, p := range fparams {
		sig[i] = fmt.Sprintf("p%d %s", i, p)
	}
	w("\n\tf.Fuzz(func(t *testing.T, %s) {\n", strings.Join(sig, ", "))
	for _, k := range kinds {
		w("\t\t// TODO(fixture) [%s]: %s\n", k, templates[k].Fixture)
	}
	switch {
	case call:
		lhs, fn := "", t.Name
		if t.Results > 0 {
			lhs = strings.Repeat("_, ", t.Results-1) + "_ = "
		}
		if r, ptr := strings.CutPrefix(t.Recv, "*"); t.Recv != "" {
			w("\t\t// TODO(fixture): replace this zero receiver with a valid one built next to the sink.\n")
			if ptr {
				w("\t\trecv := new(%s)\n", r)
			} else {
				w("\t\tvar recv %s\n", r)
			}
			fn = "recv." + t.Name
		}
		w("\t\t%s%s(%s)\n", lhs, fn, strings.Join(args, ", "))
	case h.TargetOK && !t.Generic && t.Name != "init":
		pin := t.Name
		if t.Recv != "" {
			pin = "(" + t.Recv + ")." + t.Name
		}
		w("\t\t// TODO(fixture): %s needs parameters (%s) the fuzzer cannot\n", t.Display(), strings.Join(t.Params, ", "))
		w("\t\t// supply directly: build a valid value next to the sink and derive the\n")
		w("\t\t// attacker-controlled part from p0. The pin below keeps the skeleton\n")
		w("\t\t// compiling only while the entry still exists.\n")
		w("\t\t_ = %s\n\t\t_ = p0\n", pin)
	default:
		w("\t\t// TODO(fixture): no callable entry was resolved; wire p0 into the sink's caller by hand.\n\t\t_ = p0\n")
	}
	for _, k := range kinds {
		w("\t\t// TODO(oracle) [%s]: %s\n", k, templates[k].Oracle)
	}
	ids := []string{}
	for _, a := range h.Alerts {
		ids = append(ids, a.ID)
	}
	w("\t\t// On violation: t.Fatalf(\"sast2fuzz-oracle alert=<id>: <what broke>\"), <id> one of: %s\n", strings.Join(ids, " "))
	w("\t})\n}\n")

	src, err := format.Source(b.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%s: generated source does not gofmt: %w", h.Fuzz, err)
	}
	return src, nil
}

// ManifestRow is one alert's line in MANIFEST.tsv.
type ManifestRow struct {
	Alert    Alert
	Fuzz     string
	Harness  string
	CoverPkg string
	Entry    string
	Status   string // emitted, emitted:<note>, skipped:<reason>
}

// Plan is the full deterministic output of emit or cluster.
type Plan struct {
	Module   string
	Rows     []ManifestRow
	Harness  []Harness
	Clusters []Cluster
}

// ModulePath reads the module line of root/go.mod.
func ModulePath(root string) (string, error) {
	f, err := os.Open(filepath.Join(root, "go.mod")) // #nosec G304 -- operator-named module root plus a constant name
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if m, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "module "); ok {
			return strings.Trim(strings.TrimSpace(m), `"`), nil
		}
	}
	return "", fmt.Errorf("%s/go.mod: no module line", root)
}

// Emit plans one harness per alert, entering at the sink's enclosing function.
func Emit(root, module string, alerts []Alert) *Plan {
	p := &Plan{Module: module}
	for _, a := range alerts {
		if a.Skip != "" {
			p.Rows = append(p.Rows, ManifestRow{Alert: a, Status: "skipped:" + a.Skip})
			continue
		}
		p.addHarness(root, a.Kind, a.ID, []Alert{a}, "", nil)
	}
	return p
}

// addHarness resolves the target (or uses entry when given) and records the
// harness plus a manifest row per alert.
func (p *Plan) addHarness(root, kind, id string, alerts []Alert, cluster string, entry *Target) {
	h := Harness{Alerts: alerts, Cluster: cluster}
	if cluster != "" {
		h.Fuzz = "FuzzSASTCluster_" + cluster
	} else {
		h.Fuzz = "FuzzSAST" + title(kind) + "_" + id
	}
	status := "emitted"
	if entry != nil {
		h.Target, h.TargetOK = *entry, true
	} else {
		t, err := FindTarget(root, alerts[0].File, alerts[0].Line)
		h.Target, h.TargetOK = t, err == nil
		switch {
		case err != nil && os.IsNotExist(err):
			status, h.Note = "emitted:no-source", "sink source not found under -root; package name guessed"
		case err != nil:
			status, h.Note = "emitted:no-entry", err.Error()
		case t.InClosure:
			h.Note = "the sink is inside a func literal of " + t.Display() + "; the fixture must make that closure run"
		}
	}
	if h.TargetOK && (!h.Target.Callable() || h.Target.Recv != "") {
		status += ":fixture-needed"
	}
	slug := strings.ToLower(strings.TrimPrefix(h.Fuzz, "FuzzSAST"))
	h.File = path.Join(h.Target.PkgDir, "sast2fuzz_"+slug+"_test.go")
	p.Harness = append(p.Harness, h)
	for _, a := range alerts {
		p.Rows = append(p.Rows, ManifestRow{Alert: a, Fuzz: h.Fuzz, Harness: h.File, CoverPkg: h.CoverPkg(), Entry: h.Target.Display(), Status: status})
	}
}

const manifestHeader = "id\tkind\tfile\tline\tentry\tharness\tfuzz\tcoverpkg\trules\tstatus"

// Manifest renders MANIFEST.tsv (sorted by file, line, kind).
func (p *Plan) Manifest() []byte {
	rows := slices.Clone(p.Rows)
	sort.SliceStable(rows, func(i, j int) bool { return alertLess(rows[i].Alert, rows[j].Alert) })
	var b bytes.Buffer
	fmt.Fprintf(&b, "# sast2fuzz manifest v1 module=%s\n%s\n", p.Module, manifestHeader)
	for _, r := range rows {
		a := r.Alert
		fmt.Fprintf(&b, "%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, dash(a.Kind), a.File, a.Line,
			dash(r.Entry), dash(r.Harness), dash(r.Fuzz), dash(r.CoverPkg), strings.Join(a.Rules, ","), r.Status)
	}
	return b.Bytes()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Files renders every output file keyed by its path relative to the output dir.
func (p *Plan) Files() (map[string][]byte, error) {
	out := map[string][]byte{"MANIFEST.tsv": p.Manifest()}
	for _, h := range p.Harness {
		src, err := h.Render()
		if err != nil {
			return nil, err
		}
		out[h.File] = src
	}
	if len(p.Clusters) > 0 {
		out["CLUSTERS.tsv"] = p.ClustersTSV()
	}
	return out, nil
}

// Write writes the plan under dir, refusing to overwrite a file that is not a
// previous sast2fuzz output.
func (p *Plan) Write(dir string) (int, error) {
	files, err := p.Files()
	if err != nil {
		return 0, err
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		dst := filepath.Join(dir, filepath.FromSlash(n))
		// #nosec G304 -- dir is the operator's -out; n is a manifest name or a module-relative package path (normURI refuses "..")
		if old, err := os.ReadFile(dst); err == nil && !bytes.HasPrefix(old, []byte("// sast2fuzz skeleton")) &&
			!bytes.HasPrefix(old, []byte("# sast2fuzz")) && !bytes.HasPrefix(old, []byte("cluster\t")) {
			return 0, fmt.Errorf("%s exists and is not sast2fuzz output; refusing to overwrite", dst)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return 0, err
		}
		if err := os.WriteFile(dst, files[n], 0o600); err != nil {
			return 0, err
		}
	}
	return len(names), nil
}
