package repro2http

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v4"
)

// Kind says how a corpus directory relates to an HTTP route.
type Kind string

const (
	// Converted: the entry decodes to one request of an operation that is in the
	// OpenAPI document, and the converter writes artefacts for it.
	Converted Kind = "converted"
	// ReachableNotConverted: the target drives HTTP routes, but the reproducer is
	// not one static request (a sequence, a schedule, an injected fault, a live
	// one-time code). Listed with the reason.
	ReachableNotConverted Kind = "http-reachable, not converted"
	// NotHTTP: the reproducer drives an internal function, a CLI, a gRPC method
	// or a parser behind a wall.
	NotHTTP Kind = "not HTTP-reachable"
)

// Row classifies one corpus directory (one fuzz target).
type Row struct {
	Dir    string // repo-relative, ".../testdata/fuzz/<Target>"
	Kind   Kind
	Reason string
}

// rule matches a corpus directory by exact path or by path prefix.
type rule struct {
	match  string
	prefix bool
	kind   Kind
	reason string
}

const (
	reasonInternal = "internal function or parser; the HTTP handler in front of it is covered by the request-level targets, the reproducer bytes are not a request"
	reasonThird    = "third-party library parser harness; no route of ours takes these bytes"
)

// rules are tried in order; the first match wins.
var rules = []rule{
	{"server/http/testdata/fuzz/FuzzHTTPRequestEchoCanary", false, Converted, "route, principal and request shape of the echo canary; one request"},
	{"server/http/testdata/fuzz/FuzzHTTPPGRequestEchoCanary", false, Converted, "same decoding as the echo canary on the PostgreSQL variant; one request"},
	{"server/middleware/testdata/fuzz/FuzzChiAuthzRouteDifferential", false, Converted, "method and raw path; one request against the route table"},
	{"server/http/handlers/testdata/fuzz/FuzzFederatedLoginHandlers", false, Converted, "first request of the flow (the login start); the later steps need state from its response and are not converted"},

	{"server/authzdiff/", true, ReachableNotConverted, "REST leg of a transport differential; the verdict depends on the grants of the principals of a fixture world, not on one request"},
	{"server/faultops/", true, ReachableNotConverted, "the outcome depends on an injected storage or IO fault that a network client cannot cause"},
	{"server/http/handlers/testdata/fuzz/FuzzLoginThrottleConcurrency", false, ReachableNotConverted, "a concurrency schedule over login endpoints; one request proves nothing"},
	{"server/http/handlers/testdata/fuzz/FuzzMFAResetStateMachine", false, ReachableNotConverted, "an ordered sequence with clock steps on live accounts"},
	{"server/http/handlers/testdata/fuzz/FuzzMFAStateChangeHostile", false, ReachableNotConverted, "needs one-time codes that only the fixture can mint"},
	{"server/http/handlers/testdata/fuzz/FuzzSCIMUserWriteStateChange", false, ReachableNotConverted, "a state-changing sequence on fixture users with a live bearer"},
	{"server/http/testdata/fuzz/FuzzConcurrentOpsLinearizable", false, ReachableNotConverted, "a concurrent program of operations judged on its history, not one request"},

	{"server/http/testdata/fuzz/FuzzConnectRefScopingGRPC", false, NotHTTP, "gRPC method; no REST route"},
	{"server/http/testdata/fuzz/FuzzMultiTenantIsolationGRPC", false, NotHTTP, "gRPC method; no REST route"},
	{"server/grpc/", true, NotHTTP, "gRPC only"},
	{"server/middleware/testdata/fuzz/FuzzAuthCacheDifferential", false, NotHTTP, "internal function (auth cache against its model)"},
	{"server/admin/", true, NotHTTP, "admin command input; no HTTP route"},
	{"cli/", true, NotHTTP, "CLI only"},
	{"migrate/", true, NotHTTP, "CLI only (migration tool)"},
	{"fuzz/thirdparty/", true, NotHTTP, reasonThird},
	{"scripts/", true, NotHTTP, "tooling input; no route"},
	{"internal/", true, NotHTTP, reasonInternal},
}

// Classify returns the row for a corpus directory, and false when no rule
// matches it (a new target that has not been classified yet).
func Classify(dir string) (Row, bool) {
	dir = filepath.ToSlash(dir)
	for _, r := range rules {
		if dir == r.match || r.prefix && strings.HasPrefix(dir, r.match) {
			return Row{Dir: dir, Kind: r.kind, Reason: r.reason}, true
		}
	}
	return Row{Dir: dir}, false
}

// Counted is a row with its number of committed entries.
type Counted struct {
	Row
	Entries int
}

// Inventory is the walk of every committed corpus directory under root.
type Inventory struct {
	Rows         []Counted
	Unclassified []string
	// Known lists the test files that hold hostile.Known entries (reproducers of
	// the hostile-upstream targets, kept in code, not in testdata) and how many
	// entries each holds.
	Known []KnownFile
}

// KnownFile is one test file with hostile.Known entries.
type KnownFile struct {
	Path    string
	Entries int
}

// reasonKnown is why every Known entry is not an HTTP route of ours: the program
// is a hostile UPSTREAM that our client (CLI, connector, rotation) talks to.
const reasonKnown = "hostile upstream program: the HTTP is our client talking to a fake upstream; no route of ours is driven"

// Totals returns directories and entries per kind.
func (inv *Inventory) Totals() (dirs, entries map[Kind]int) {
	dirs, entries = map[Kind]int{}, map[Kind]int{}
	for _, r := range inv.Rows {
		dirs[r.Kind]++
		entries[r.Kind] += r.Entries
	}
	return
}

// Walk finds every ".../testdata/fuzz/<Target>" directory under root (test
// fixtures of tools, under a "fixtures" directory, are not corpora) and
// classifies it.
func Walk(root string) (*Inventory, error) {
	var inv Inventory
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			if strings.HasSuffix(d.Name(), "_test.go") {
				if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "hostile.Known") { // #nosec G122 G304 -- read-only scan of the operator's own checkout, p comes from WalkDir under root
					rel, _ := filepath.Rel(root, p)
					inv.Known = append(inv.Known, KnownFile{filepath.ToSlash(rel), strings.Count(string(b), "Repro:")})
				}
			}
			return nil
		}
		switch d.Name() {
		case ".git", "node_modules", "fixtures", ".scratch", "tmp":
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if !strings.Contains(rel, "/testdata/fuzz/") || strings.Count(rel[strings.Index(rel, "/testdata/fuzz/")+len("/testdata/fuzz/"):], "/") != 0 {
			return nil
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			return err
		}
		n := 0
		for _, e := range ents {
			if !e.IsDir() {
				n++
			}
		}
		row, ok := Classify(rel)
		if !ok {
			inv.Unclassified = append(inv.Unclassified, rel)
			return nil
		}
		inv.Rows = append(inv.Rows, Counted{row, n})
		return nil
	})
	sort.Slice(inv.Rows, func(i, j int) bool { return inv.Rows[i].Dir < inv.Rows[j].Dir })
	sort.Strings(inv.Unclassified)
	sort.Slice(inv.Known, func(i, j int) bool { return inv.Known[i].Path < inv.Known[j].Path })
	return &inv, err
}

// Markdown renders the per-target table of the HTTP-relevant rows (everything
// except the not-HTTP rows, which are grouped) and the totals.
func (inv *Inventory) Markdown() string {
	var b strings.Builder
	dirs, ents := inv.Totals()
	b.WriteString("| Class | Corpus directories | Entries |\n|---|---|---|\n")
	for _, k := range []Kind{Converted, ReachableNotConverted, NotHTTP} {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", k, dirs[k], ents[k])
	}
	for _, k := range []Kind{Converted, ReachableNotConverted} {
		fmt.Fprintf(&b, "\n### %s\n\n| Corpus directory | Entries | Why |\n|---|---|---|\n", k)
		for _, r := range inv.Rows {
			if r.Kind == k {
				fmt.Fprintf(&b, "| `%s` | %d | %s |\n", r.Dir, r.Entries, r.Reason)
			}
		}
	}
	b.WriteString("\n### not HTTP-reachable (grouped by reason)\n\n| Reason | Corpus directories | Entries |\n|---|---|---|\n")
	type agg struct{ d, e int }
	by := map[string]*agg{}
	var keys []string
	for _, r := range inv.Rows {
		if r.Kind != NotHTTP {
			continue
		}
		if by[r.Reason] == nil {
			by[r.Reason] = &agg{}
			keys = append(keys, r.Reason)
		}
		by[r.Reason].d++
		by[r.Reason].e += r.Entries
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", k, by[k].d, by[k].e)
	}
	var kf, ke, kserver int
	for _, k := range inv.Known {
		kf++
		ke += k.Entries
		if strings.HasPrefix(k.Path, "server/") {
			kserver += k.Entries
		}
	}
	fmt.Fprintf(&b, "\n### Known entries of hostile targets\n\n| Test files with `hostile.Known` | Known entries (`Repro:`) | Under `server/` | Class |\n|---|---|---|---|\n| %d | %d | %d | not HTTP-reachable: %s |\n", kf, ke, kserver, reasonKnown)
	return b.String()
}

// --- OpenAPI operations ---

var pathParam = regexp.MustCompile(`\{[^}]*\}`)

// NormalizePath maps a chi pattern or an OpenAPI path to one comparison key:
// parameters become {} and a trailing slash is dropped.
func NormalizePath(p string) string {
	p = strings.ReplaceAll(p, "/*/", "/")
	p = pathParam.ReplaceAllString(p, "{}")
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// OpenAPIOps returns the set of "METHOD normalised-path" operations of an
// OpenAPI document.
func OpenAPIOps(doc []byte) (map[string]bool, error) {
	var d struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(doc, &d); err != nil {
		return nil, err
	}
	ops := map[string]bool{}
	for p, item := range d.Paths {
		for m := range item {
			if methods[strings.ToUpper(m)] {
				ops[strings.ToUpper(m)+" "+NormalizePath(p)] = true
			}
		}
	}
	if len(ops) == 0 {
		return nil, fmt.Errorf("no operations found in the document")
	}
	return ops, nil
}

// InSpec reports whether method and a request path or chi pattern name an
// operation of the document. A concrete path is matched segment by segment
// against the templates.
func InSpec(ops map[string]bool, method, path string) bool {
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	if ops[method+" "+NormalizePath(path)] {
		return true
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for k := range ops {
		m, tpl, _ := strings.Cut(k, " ")
		if m != method {
			continue
		}
		ts := strings.Split(strings.Trim(tpl, "/"), "/")
		if len(ts) != len(segs) {
			continue
		}
		ok := true
		for i := range ts {
			if ts[i] != "{}" && ts[i] != segs[i] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
