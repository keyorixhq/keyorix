package sqltenant

import (
	"sort"
	"strings"
)

// Kind is the statement's operation.
type Kind string

const (
	KindSelect Kind = "SELECT"
	KindUpdate Kind = "UPDATE"
	KindDelete Kind = "DELETE"
	KindInsert Kind = "INSERT"
	KindWith   Kind = "WITH"
	KindOther  Kind = "OTHER"
)

// Verdict is what the classifier could decide about a statement.
type Verdict int

const (
	// Untouched: not DML, or it names no tenant table. Nothing to judge.
	Untouched Verdict = iota
	// Judged: a simple single-table statement on a tenant table; the fields of Stmt are valid.
	Judged
	// Unknown: it names a tenant table but is a join, subselect, CTE, set operation,
	// or has a predicate shape the classifier will not guess at. Counted, never failed.
	Unknown
)

// TenantValue is the value an INSERT gives the tenant column in one row.
type TenantValue struct {
	Param   int    // 1-based bind parameter ordinal, 0 when not a parameter
	Literal string // a numeric literal
	Complex bool   // anything else (expression, DEFAULT): not judged
}

// Stmt is the classification of one statement.
type Stmt struct {
	Kind    Kind
	Verdict Verdict
	Why     string // reason of an Unknown verdict
	Tables  []string

	// Valid when Verdict == Judged.
	Table     string
	Column    string
	WhereCols []string // columns compared at the top level of WHERE, sorted
	// NoPredicate is true for a SELECT, UPDATE or DELETE whose WHERE has no
	// tenant-column comparison at all.
	NoPredicate bool
	// InsertRows holds, for an INSERT that lists the tenant column, one value per row.
	InsertRows []TenantValue
}

var sqlKeywords = map[string]bool{
	"select": true, "from": true, "where": true, "and": true, "or": true, "not": true, "null": true,
	"as": true, "join": true, "inner": true, "left": true, "right": true, "full": true, "cross": true,
	"natural": true, "on": true, "using": true, "group": true, "order": true, "by": true, "limit": true,
	"offset": true, "having": true, "union": true, "intersect": true, "except": true, "returning": true,
	"set": true, "values": true, "window": true, "for": true, "fetch": true, "distinct": true, "all": true,
	"exists": true, "in": true, "is": true, "like": true, "ilike": true, "between": true, "case": true,
	"when": true, "then": true, "else": true, "end": true, "default": true, "any": true, "some": true,
	"asc": true, "desc": true, "indexed": true, "do": true, "conflict": true,
}

var clauseEnd = map[string]bool{
	"group": true, "order": true, "limit": true, "having": true, "union": true, "intersect": true,
	"except": true, "returning": true, "offset": true, "window": true, "fetch": true, "for": true,
}

var cmpOps = map[string]bool{
	"=": true, "<>": true, "!=": true, "<": true, ">": true, "<=": true, ">=": true,
	"in": true, "is": true, "like": true, "ilike": true, "not": true, "between": true,
}

// Classify decides what it can about one statement against sc. It is deliberately
// conservative: anything it cannot decide is Unknown (or Untouched when no tenant
// table is named), never a verdict that could raise a finding.
func Classify(sql string, sc *Schema) Stmt {
	toks := tokenize(sql)
	st := Stmt{Kind: KindOther}
	first := -1
	for i, t := range toks {
		if t.kind == tIdent && !t.quoted {
			first = i
			break
		}
		if !t.isPunct("(") {
			break
		}
	}
	if first < 0 {
		return st
	}
	switch toks[first].text {
	case "select":
		st.Kind = KindSelect
	case "update":
		st.Kind = KindUpdate
	case "delete":
		st.Kind = KindDelete
	case "insert", "replace":
		st.Kind = KindInsert
	case "with":
		st.Kind = KindWith
	default:
		return st
	}

	var tables []string
	var comma, join, setop bool
	selects, depth := 0, 0
	insertColsAt := -1 // index just after the INSERT target table
	for i := first; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t.isPunct("("):
			depth++
		case t.isPunct(")"):
			depth--
		case t.is("join"):
			join = true
		case t.is("union"), t.is("intersect"), t.is("except"):
			setop = true
		case t.is("select"):
			selects++
		case t.is("update") && i == first,
			t.is("into") && st.Kind == KindInsert,
			t.is("from") && i+1 < len(toks) && toks[i+1].kind == tIdent && !toks[i+1].is("select"):
			j := i + 1
			if t.is("update") && j < len(toks) && toks[j].is("or") {
				j += 2 // UPDATE OR REPLACE
			}
			name, next := readTable(toks, j, t.is("into"))
			if name == "" {
				continue
			}
			tables = append(tables, name)
			if t.is("into") && insertColsAt < 0 {
				insertColsAt = next
			}
			if !t.is("into") && followedByComma(toks, next) {
				comma = true
			}
		}
	}
	st.Tables = uniqueSorted(tables)

	if st.Kind == KindOther || sc == nil {
		return st
	}
	var touched []string
	for _, tb := range st.Tables {
		if _, ok := sc.Tenant[tb]; ok {
			touched = append(touched, tb)
		}
	}
	if len(touched) == 0 {
		return st // Verdict stays Untouched
	}

	st.Verdict = Unknown
	switch {
	case st.Kind == KindWith:
		st.Why = "cte"
	case join:
		st.Why = "join"
	case setop:
		st.Why = "set-operation"
	case comma:
		st.Why = "comma-join"
	case (st.Kind == KindSelect && selects > 1) || (st.Kind != KindSelect && selects > 0):
		st.Why = "subselect"
	case len(st.Tables) > 1:
		st.Why = "multi-table"
	default:
		st.Verdict = Judged
		st.Table = touched[0]
		st.Column = sc.Tenant[st.Table]
	}
	if st.Verdict != Judged {
		return st
	}

	if st.Kind == KindInsert {
		classifyInsert(toks, insertColsAt, &st)
		return st
	}
	classifyWhere(toks, &st)
	return st
}

// readTable reads [schema.]table at toks[i] and returns the lowercase table name and
// the index after it (and after an alias).
func readTable(toks []token, i int, insertTarget bool) (string, int) {
	if i >= len(toks) || toks[i].kind != tIdent || (!toks[i].quoted && sqlKeywords[toks[i].text]) {
		return "", i
	}
	name := toks[i].text
	i++
	for i+1 < len(toks) && toks[i].isPunct(".") && toks[i+1].kind == tIdent {
		name = toks[i+1].text
		i += 2
	}
	if i < len(toks) && toks[i].isPunct("(") {
		if insertTarget {
			return name, i // INSERT INTO t (columns): the list is not an alias
		}
		return "", i // table-valued function
	}
	if i < len(toks) && toks[i].is("as") {
		i++
	}
	if i < len(toks) && toks[i].kind == tIdent && (toks[i].quoted || !sqlKeywords[toks[i].text]) && !toks[i].is("set") && !toks[i].is("values") {
		i++
	}
	return name, i
}

func followedByComma(toks []token, i int) bool { return i < len(toks) && toks[i].isPunct(",") }

func classifyWhere(toks []token, st *Stmt) {
	w, depth := -1, 0
	for i, t := range toks {
		switch {
		case t.isPunct("("):
			depth++
		case t.isPunct(")"):
			depth--
		case depth == 0 && t.is("where") && w < 0:
			w = i
		}
	}
	if w < 0 {
		st.NoPredicate = true
		return
	}
	end, depth := len(toks), 0
	for i := w + 1; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t.isPunct("("):
			depth++
		case t.isPunct(")"):
			depth--
		case depth == 0 && t.kind == tIdent && !t.quoted && clauseEnd[t.text]:
			end = i
		}
		if end != len(toks) {
			break
		}
	}
	where := toks[w+1 : end]

	var hasOr, pred, other bool
	cols := map[string]bool{}
	depth = 0
	for k, t := range where {
		switch {
		case t.isPunct("("):
			depth++
			continue
		case t.isPunct(")"):
			depth--
			continue
		case depth == 0 && t.is("or"):
			hasOr = true
		}
		if t.kind != tIdent || (!t.quoted && sqlKeywords[t.text]) {
			continue
		}
		next := token{}
		if k+1 < len(where) {
			next = where[k+1]
		}
		isCmp := (next.kind == tPunct || next.kind == tIdent && !next.quoted) && cmpOps[next.text]
		if depth == 0 && isCmp {
			cols[t.text] = true
		}
		if t.text != st.Column {
			continue
		}
		ok := depth == 0 && (next.isPunct("=") || next.is("in")) && k+2 < len(where) &&
			(where[k+2].kind == tParam || where[k+2].kind == tNumber || where[k+2].kind == tString ||
				where[k+2].isPunct("(") || where[k+2].is("any")) &&
			isWholeConjunct(where, k)
		if ok {
			pred = true
		} else {
			other = true
		}
	}
	for c := range cols {
		st.WhereCols = append(st.WhereCols, c)
	}
	sort.Strings(st.WhereCols)
	switch {
	case other:
		st.Verdict, st.Why = Unknown, "tenant-column-in-compound-predicate"
	case hasOr && pred:
		st.Verdict, st.Why = Unknown, "or-with-tenant-column"
	default:
		st.NoPredicate = !pred
	}
}

// isWholeConjunct reports whether the tenant comparison whose column token is
// where[k] is a complete top-level conjunct: preceded by the start of the WHERE
// (or AND/OR, the latter downgraded by the caller) and followed by its end or
// AND/OR. NOT, CASE, IS, arithmetic and the like around the comparison make it
// something other than "this row's tenant equals the value", so the caller
// treats those as unknown.
func isWholeConjunct(where []token, k int) bool {
	p := k - 1
	if p >= 1 && where[p].isPunct(".") && where[p-1].kind == tIdent {
		p -= 2 // skip the table qualifier
	}
	if p >= 0 && !where[p].is("and") && !where[p].is("or") {
		return false
	}
	j := k + 2 // first token of the value
	switch {
	case where[j].isPunct("("):
		j = closingParen(where, j)
	case where[j].is("any"):
		if j+1 >= len(where) || !where[j+1].isPunct("(") {
			return false
		}
		j = closingParen(where, j+1)
	}
	if j < 0 {
		return false
	}
	return j+1 >= len(where) || where[j+1].is("and") || where[j+1].is("or")
}

// closingParen returns the index of the parenthesis closing the one at open,
// or -1 when it is unbalanced.
func closingParen(toks []token, open int) int {
	depth := 0
	for i := open; i < len(toks); i++ {
		switch {
		case toks[i].isPunct("("):
			depth++
		case toks[i].isPunct(")"):
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func classifyInsert(toks []token, at int, st *Stmt) {
	unknown := func(why string) { st.Verdict, st.Why = Unknown, why }
	if at < 0 || at >= len(toks) || !toks[at].isPunct("(") {
		unknown("insert-without-column-list")
		return
	}
	var cols []string
	i := at + 1
	for ; i < len(toks) && !toks[i].isPunct(")"); i++ {
		if toks[i].kind == tIdent {
			cols = append(cols, toks[i].text)
		}
	}
	idx := -1
	for c, name := range cols {
		if name == st.Column {
			idx = c
		}
	}
	i++
	if i >= len(toks) || !toks[i].is("values") {
		unknown("insert-without-values")
		return
	}
	i++
	for i < len(toks) && toks[i].isPunct("(") {
		depth, col := 0, 0
		var expr []token
		j := i
		for ; j < len(toks); j++ {
			t := toks[j]
			if t.isPunct("(") {
				depth++
				if depth == 1 {
					continue
				}
			}
			if t.isPunct(")") {
				depth--
				if depth == 0 {
					break
				}
			}
			if depth == 1 && t.isPunct(",") {
				col++
				continue
			}
			if col == idx && idx >= 0 {
				expr = append(expr, t)
			}
		}
		if idx >= 0 {
			v := TenantValue{Complex: true}
			if len(expr) == 1 {
				switch expr[0].kind {
				case tParam:
					v = TenantValue{Param: expr[0].param}
				case tNumber:
					v = TenantValue{Literal: expr[0].text}
				}
			}
			st.InsertRows = append(st.InsertRows, v)
		}
		i = j + 1
		if i < len(toks) && toks[i].isPunct(",") {
			i++
		}
	}
}

func uniqueSorted(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[strings.ToLower(s)] = true
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
