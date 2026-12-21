package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
)

const modulePrefix = "github.com/keyorixhq/keyorix/"

// DocRow is one hand-listed state or transition from an ADR or model comment.
type DocRow struct {
	Object string `json:"object"`
	Code   string `json:"code"`
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Source string `json:"source"`
	Quote  string `json:"quote"`
	Line   int    `json:"line"`
}

// ReadDoc parses the comparison TSV. Blank lines and lines starting with # are
// skipped; a row with the wrong number of columns, an unknown kind or a
// malformed transition is an error, so a typo cannot silently drop a row.
func ReadDoc(path string) ([]DocRow, error) {
	f, err := os.Open(path) // #nosec G304 -- comparison file named on the tool's command line
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var rows []DocRow
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		c := strings.Split(line, "\t")
		if len(c) != 6 {
			return nil, fmt.Errorf("%s:%d: %d columns, want 6", path, n, len(c))
		}
		r := DocRow{c[0], c[1], c[2], c[3], c[4], c[5], n}
		switch r.Kind {
		case "state":
		case "transition":
			if strings.Count(r.Value, ">") != 1 {
				return nil, fmt.Errorf("%s:%d: transition %q is not A>B", path, n, r.Value)
			}
		default:
			return nil, fmt.Errorf("%s:%d: unknown kind %q", path, n, r.Kind)
		}
		if r.Quote == "" || r.Source == "" {
			return nil, fmt.Errorf("%s:%d: source and quote are required", path, n)
		}
		rows = append(rows, r)
	}
	return rows, sc.Err()
}

// Finding is one row of the three comparison lists. Key is stable and is what
// the classification file refers to.
type Finding struct {
	List   string `json:"list"` // code-only | doc-only | transition
	Key    string `json:"key"`
	Type   string `json:"type"`
	Detail string `json:"detail"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
}

// Comparison is the diff of the scan against the hand-listed vocabulary.
type Comparison struct {
	CodeOnly    []Finding `json:"code_only"`
	DocOnly     []Finding `json:"doc_only"`
	Transitions []Finding `json:"transitions"`
	// NoDocRows lists scanned types for which the TSV has no row at all; their
	// states are neither confirmed nor refuted.
	NoDocRows []string `json:"no_doc_rows"`
	// JudgedSites counts the stores checked against documented transitions.
	JudgedSites int `json:"judged_sites"`
}

// Compare diffs res against rows. A transition finding exists only for a type
// whose doc rows include at least one transition: for the others the doc gives
// no machine, so every edge would be a false alarm.
func Compare(res *Result, rows []DocRow) *Comparison {
	docStates := map[string]map[string]bool{}
	docTrans := map[string]map[string]bool{}
	hasDoc := map[string]bool{}
	for _, r := range rows {
		if r.Code == "-" {
			continue
		}
		k := modulePrefix + r.Code
		hasDoc[k] = true
		if r.Kind == "state" {
			add(docStates, k, normState(r.Value))
		} else {
			add(docTrans, k, normState(r.Value))
		}
	}
	out := &Comparison{}
	byKey := map[string]EnumType{}
	for _, et := range res.Types {
		byKey[et.Key] = et
		dk := strings.TrimPrefix(et.Key, "field:")
		if !hasDoc[dk] {
			out.NoDocRows = append(out.NoDocRows, et.Key)
			continue
		}
		for _, c := range et.Consts {
			if !docStates[dk][canon(et, c.Name)] {
				out.CodeOnly = append(out.CodeOnly, Finding{List: "code-only", Key: et.Key + "=" + c.Name, Type: et.Key,
					Detail: fmt.Sprintf("assigned %d, referenced %d, declared in comment: %v", c.Assigned, c.Uses, c.Declared), File: c.File, Line: c.Line})
			}
		}
	}
	for _, r := range rows {
		if r.Code == "-" {
			out.DocOnly = append(out.DocOnly, Finding{List: "doc-only", Key: r.Object + "=" + r.Value, Type: "-",
				Detail: "no enum in code: " + r.Source})
			continue
		}
		et, ok := byKey["field:"+modulePrefix+r.Code]
		if !ok {
			et, ok = byKey[modulePrefix+r.Code]
		}
		if !ok {
			out.DocOnly = append(out.DocOnly, Finding{List: "doc-only", Key: r.Code + "=" + r.Value, Type: r.Code,
				Detail: "type not found by the scan: " + r.Source})
			continue
		}
		if r.Kind == "state" && hasConst(et, normState(r.Value)) && !assignedConst(et, normState(r.Value)) {
			out.DocOnly = append(out.DocOnly, Finding{List: "doc-only", Key: et.Key + "=" + r.Value, Type: et.Key,
				Detail: "named by " + r.Source + ", in the code vocabulary but never stored at a site the scan sees"})
		}
		if r.Kind == "state" && !hasConst(et, normState(r.Value)) {
			out.DocOnly = append(out.DocOnly, Finding{List: "doc-only", Key: et.Key + "=" + r.Value, Type: et.Key,
				Detail: "named by " + r.Source + ", absent from the code vocabulary"})
		}
	}
	for _, s := range res.Sites {
		dk := strings.TrimPrefix(s.Type, "field:")
		if len(docTrans[dk]) == 0 || s.Value == "" || strings.HasPrefix(s.Value, "<") {
			continue
		}
		out.JudgedSites++
		et := byKey[s.Type]
		to := constValue(et, s.Value)
		froms := s.From
		if len(froms) == 0 {
			froms = []string{"*"}
		}
		for _, f := range froms {
			edge := constValue(et, f) + ">" + to
			if f == "*" {
				// unguarded: judged by destination only
				if destinationKnown(docTrans[dk], to) || initialState(docTrans[dk], to) {
					continue
				}
			} else if docTrans[dk][edge] {
				continue
			}
			out.Transitions = append(out.Transitions, Finding{List: "transition", Key: fmt.Sprintf("%s:%s>%s@%s", s.Type, strings.TrimSuffix(constValue(et, f), ""), to, s.Func),
				Type: s.Type, Detail: fmt.Sprintf("%s in %s", edgeLabel(strings.TrimSuffix(constValue(et, f), ""), to), s.Kind), File: s.File, Line: s.Line})
		}
	}
	sort.Strings(out.NoDocRows)
	for _, l := range [][]Finding{out.CodeOnly, out.DocOnly, out.Transitions} {
		sort.SliceStable(l, func(i, j int) bool { return l[i].Key < l[j].Key })
	}
	return out
}

func edgeLabel(from, to string) string {
	if from == "*" {
		return "* -> " + to
	}
	return from + " -> " + to
}

func add(m map[string]map[string]bool, k, v string) {
	if m[k] == nil {
		m[k] = map[string]bool{}
	}
	m[k][v] = true
}

func hasConst(et EnumType, v string) bool {
	for _, c := range et.Consts {
		if canon(et, c.Name) == v {
			return true
		}
	}
	return false
}

// canon is the comparison form of a constant: lower case, with the type name
// stripped as a prefix (StatusActive of Status is active). String-field
// vocabularies already hold the value itself.
func canon(et EnumType, name string) string {
	n := normState(name)
	if et.Origin == "string-field" {
		return n
	}
	return strings.TrimPrefix(n, normState(et.Name))
}

// normState is the comparison form of a state name: lower case, no quotes, no
// underscores, so StateExpiringSoon and expiring_soon meet.
func normState(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.Trim(s, `"`)), "_", "")
}

// constValue maps a constant name to its value text when it has one, so typed
// constants (StatusActive) and string literals (active) compare in one space.
func constValue(et EnumType, name string) string {
	return canon(et, name)
}

func destinationKnown(trans map[string]bool, to string) bool {
	for t := range trans {
		if strings.HasSuffix(t, ">"+to) {
			return true
		}
	}
	return false
}

// initialState reports whether to is a source of a documented transition and
// the destination of none: a store of it is creation, not a transition.
func initialState(trans map[string]bool, to string) bool {
	src := false
	for t := range trans {
		a, b, _ := strings.Cut(t, ">")
		if b == to {
			return false
		}
		if a == to {
			src = true
		}
	}
	return src
}

func assignedConst(et EnumType, v string) bool {
	for _, c := range et.Consts {
		if canon(et, c.Name) == v {
			return c.Assigned > 0
		}
	}
	return false
}
