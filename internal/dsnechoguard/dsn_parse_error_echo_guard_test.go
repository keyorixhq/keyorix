package dsnechoguard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// DSN-ECHO-FAMILY-1. pgconn.ParseConfigError.Error quotes the whole connection
// string and redacts only a password pgx itself can find; go-sql-driver/mysql's
// ParseDSN repeats the database name and the parameter values it rejects. An
// error from either parser that is wrapped into a returned error or a log call
// puts whatever was typed in the connection string (usually a password) into a
// log, an API response or the audit trail. internal/config fixed its sites in
// FIX-DSN-ECHO-2 (#5179); internal/dynamic and internal/rotation here
// (dynamic.DSNParseError). This guard keeps the class from coming back.
//
// What it recognises (syntax only, no type information; the list is the
// contract, a form not listed is NOT covered):
//
// Sources, a call resolved through the file's own imports, so an alias works and
// a different package's function of the same name does not match. A call whose
// first argument is a string literal is not a source (the string is the
// program's own constant, no operator-typed DSN can be in the error):
//   - github.com/jackc/pgx/v5:          ParseConfig, ParseConfigWithOptions
//   - github.com/jackc/pgx/v5/pgconn:   ParseConfig, ParseConfigWithOptions
//   - github.com/jackc/pgx/v5/pgxpool:  ParseConfig, ParseConfigWithOptions
//   - github.com/go-sql-driver/mysql:   ParseDSN
//   - github.com/redis/go-redis/v9:     ParseURL, ParseClusterURL, ParseFailoverURL
//     (DSN-ECHO-DYNAMIC-1: net/url's error inside quotes the raw URL, repeats the
//     text before a raw '/' in the password as `invalid port ":<prefix>"` and a
//     space makes it quote the whole URL as `invalid userinfo`; go-redis repeats
//     the rest of a password with a numeric prefix as `invalid URL path`)
//   - go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring: Parse,
//     ParseWithOptions, ParseAndValidate, ParseAndValidateWithOptions
//   - go.mongodb.org/mongo-driver/v2/mongo/options: `.Validate()` on
//     `options.Client().ApplyURI(d)`, written as one chain or on a name assigned
//     from that chain in the same function (`opts := ...ApplyURI(d)` then
//     `opts.Validate()`); the ApplyURI argument decides the literal rule
//   - net/url: Parse, ParseRequestURI, in files under internal/dynamic/ only
//     (INFOSEC-DSN-REFUSE-1: every admin_dsn there is a URL with a password; the
//     url.Error text quotes it, see the redis line above; elsewhere net/url parses
//     URLs that carry no password and the rule would be noise)
//
// The source's error is the LAST name on the left of `x, err := pkg.F(...)`,
// `x, err = ...` or `var x, err = ...`. It stays tainted from the end of that
// statement to the next assignment to the same name in the same top-level
// function (closures count as part of it), or to the end of the function.
//
// Sinks, anywhere in that range:
//   - the tainted name inside the arguments (any depth, so err.Error() and
//     slog.Any("e", err) count) of fmt.* (Errorf, Sprintf, Fprintf, ...),
//     errors.New, errors.Join, log.* and slog.*;
//   - the same inside the arguments of a method named Debug, Info, Warn,
//     Warning, Error, Fatal, Panic, Print, Printf, Println, Log, LogAttrs (and
//     their f/ln forms) on any receiver, which is how a *slog.Logger,
//     *log.Logger or zap-style logger is called;
//   - `return ..., err` or `return ..., err.Error()` (the error handed to the
//     caller unchanged);
//   - `return pkg.ParseConfig(...)` (the driver's error handed on directly).
//
// A tainted name inside a call to a function whose name ends in DSNParseError
// or DSNParseReason (dynamic.PostgresDSNParseError, MySQLDSNParseError,
// RedisDSNParseError, MongoDSNParseError, config.postgresDSNParseError, ...) or
// to netutil.RedactErrorURLs (it replaces a url.Error from a parse as a whole by
// a fixed text) is the sanctioned redaction and is not a use. errors.Is/As/AsType, strings.* and regexp.* on the error are not sinks.
//
// NOT covered: the error copied to another variable (`e := err`), stored in a
// struct field or composite literal (`&T{Err: err}`), sent on a channel, or
// returned from a closure the parser call does not sit in; a driver call made
// through a function value or an interface; parsers other than the ones listed
// (pgx v4, lib/pq, sql.Open's lazy DSN parse, mongo.Connect's own parse of
// options it validates again, net/url outside internal/dynamic/); a
// wrapper in another package that formats the error it receives. Exempted
// files below are skipped whole.

// scanRoots are the directories walked, relative to the module root. scripts is
// there so the scripts/drills exemption is live.
var scanRoots = []string{"internal", "server", "scripts"}

// skippedDirs are never entered.
var skippedDirs = map[string]bool{"node_modules": true, "testdata": true, "vendor": true, ".git": true, ".scratch": true}

// dsnEchoExemptions: reviewed files that call a recognised parser and may keep
// the driver's error text. Every row needs a reason; TestDSNEchoExemptionsAreLive
// fails when a file no longer exists or no longer holds a recognised call.
var dsnEchoExemptions = []struct{ prefix, reason string }{
	{"internal/config/", "owned by FIX-DSN-ECHO-2 (#5179): postgresDSNParseError redacts there"},
	{"internal/testutil/", "test utilities: DSNs come from KEYORIX_TEST_PG_DSN of the developer's own throwaway database and never reach a product log"},
	{"scripts/drills/tools/pgsql.go", "operator drill tool run by hand: prints to the operator's own terminal, the URL is the operator's argument"},
}

func exempt(rel string) (string, bool) {
	for _, e := range dsnEchoExemptions {
		if rel == e.prefix || (strings.HasSuffix(e.prefix, "/") && strings.HasPrefix(rel, e.prefix)) {
			return e.reason, true
		}
	}
	return "", false
}

// sources maps an import path to the call-name test for its parser functions.
var sources = map[string]func(name string) bool{
	"github.com/jackc/pgx/v5":         func(n string) bool { return strings.HasPrefix(n, "ParseConfig") },
	"github.com/jackc/pgx/v5/pgconn":  func(n string) bool { return strings.HasPrefix(n, "ParseConfig") },
	"github.com/jackc/pgx/v5/pgxpool": func(n string) bool { return strings.HasPrefix(n, "ParseConfig") },
	"github.com/go-sql-driver/mysql":  func(n string) bool { return n == "ParseDSN" },
	"github.com/redis/go-redis/v9": func(n string) bool {
		return n == "ParseURL" || n == "ParseClusterURL" || n == "ParseFailoverURL"
	},
	mongoConnstring: func(n string) bool { return strings.HasPrefix(n, "Parse") },
	"net/url":       func(n string) bool { return n == "Parse" || n == "ParseRequestURI" },
}

const (
	mongoConnstring = "go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"
	mongoOptions    = "go.mongodb.org/mongo-driver/v2/mongo/options"
)

// sourceScopes limits a source to files under a path prefix.
var sourceScopes = map[string]string{"net/url": "internal/dynamic/"}

// scopedImports drops the imports of sources whose scope rel is outside of.
func scopedImports(imports map[string]string, rel string) map[string]string {
	out := make(map[string]string, len(imports))
	for name, p := range imports {
		if scope, ok := sourceScopes[p]; ok && !strings.HasPrefix(rel, scope) {
			continue
		}
		out[name] = p
	}
	return out
}

var logMethods = map[string]bool{
	"Debug": true, "Debugf": true, "Debugln": true,
	"Info": true, "Infof": true, "Infoln": true,
	"Warn": true, "Warnf": true, "Warnln": true,
	"Warning": true, "Warningf": true, "Warningln": true,
	"Error": true, "Errorf": true, "Errorln": true,
	"Fatal": true, "Fatalf": true, "Fatalln": true,
	"Panic": true, "Panicf": true, "Panicln": true,
	"Print": true, "Printf": true, "Println": true,
	"Log": true, "LogAttrs": true,
}

type hit struct {
	file string
	line int
	msg  string
}

func (h hit) String() string { return fmt.Sprintf("%s:%d: %s", h.file, h.line, h.msg) }

// importNames maps each local import name of f to its path.
func importNames(f *ast.File) map[string]string {
	m := map[string]string{}
	for _, is := range f.Imports {
		p, err := strconv.Unquote(is.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(p)
		switch p { // the package name is not the last path element
		case "github.com/jackc/pgx/v5":
			name = "pgx"
		case "github.com/redis/go-redis/v9":
			name = "redis"
		}
		if is.Name != nil {
			name = is.Name.Name
		}
		m[name] = p
	}
	return m
}

func literalFirstArg(call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}

// applyURIChain reports whether e is `<options import>.<F>(...)...ApplyURI(d)`
// with d not a string literal.
func applyURIChain(imports map[string]string, e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ApplyURI" || literalFirstArg(call) {
		return false
	}
	for x := sel.X; ; {
		switch v := x.(type) {
		case *ast.CallExpr:
			x = v.Fun
		case *ast.SelectorExpr:
			if id, ok := v.X.(*ast.Ident); ok {
				return imports[id.Name] == mongoOptions
			}
			x = v.X
		default:
			return false
		}
	}
}

// parserCall reports whether call is a recognised parser call, and its name.
// optNames are the names the function assigned from an ApplyURI chain.
func parserCall(imports map[string]string, call *ast.CallExpr, optNames ...map[string]bool) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	if sel.Sel.Name == "Validate" && len(call.Args) == 0 {
		if applyURIChain(imports, sel.X) {
			return "options.ApplyURI(...).Validate", true
		}
		if id, ok := sel.X.(*ast.Ident); ok && len(optNames) > 0 && optNames[0][id.Name] {
			return id.Name + ".Validate (options.ApplyURI)", true
		}
	}
	x, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	if match, ok := sources[imports[x.Name]]; ok && match(sel.Sel.Name) {
		if literalFirstArg(call) {
			return "", false // a literal in the source: no operator-typed DSN to echo
		}
		return x.Name + "." + sel.Sel.Name, true
	}
	return "", false
}

type taint struct {
	name       string
	from, to   token.Pos
	parserName string
}

// errIdent is the name the error lands in: the last of two or more names, or
// the only one (`err := opts.Validate()`).
func errIdent(exprs []ast.Expr) string {
	if len(exprs) == 1 {
		if id, ok := exprs[0].(*ast.Ident); ok && id.Name != "_" {
			return id.Name
		}
		return ""
	}
	return lastIdent(exprs)
}

func lastIdent(exprs []ast.Expr) string {
	if len(exprs) < 2 {
		return ""
	}
	id, ok := exprs[len(exprs)-1].(*ast.Ident)
	if !ok || id.Name == "_" {
		return ""
	}
	return id.Name
}

// sanctioned reports whether call is a DSN-parse redactor.
func sanctioned(call *ast.CallExpr) bool {
	var n string
	switch f := call.Fun.(type) {
	case *ast.Ident:
		n = f.Name
	case *ast.SelectorExpr:
		n = f.Sel.Name
	}
	return strings.HasSuffix(n, "DSNParseError") || strings.HasSuffix(n, "DSNParseReason") || n == "RedactErrorURLs"
}

// mentions reports whether name appears in e outside a sanctioned redactor call.
func mentions(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		switch v := n.(type) {
		case *ast.CallExpr:
			if sanctioned(v) {
				return false
			}
		case *ast.Ident:
			if v.Name == name {
				found = true
			}
		}
		return !found
	})
	return found
}

func isSink(imports map[string]string, call *ast.CallExpr) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	if x, ok := sel.X.(*ast.Ident); ok {
		switch imports[x.Name] {
		case "fmt", "log", "log/slog":
			return x.Name + "." + sel.Sel.Name, true
		case "errors":
			if sel.Sel.Name == "New" || sel.Sel.Name == "Join" {
				return x.Name + "." + sel.Sel.Name, true
			}
		}
	}
	if logMethods[sel.Sel.Name] {
		return "log call ." + sel.Sel.Name, true
	}
	return "", false
}

// findInFunc scans one top-level function body.
func findInFunc(fset *token.FileSet, imports map[string]string, body *ast.BlockStmt, rel string) []hit {
	var hits []hit
	add := func(p token.Pos, format string, a ...any) {
		hits = append(hits, hit{rel, fset.Position(p).Line, fmt.Sprintf(format, a...)})
	}
	type assign struct {
		name string
		pos  token.Pos
	}
	var assigns []assign
	var taints []taint

	// Names assigned from an options ApplyURI chain (opts := options.Client().ApplyURI(d)).
	optNames := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if s, ok := n.(*ast.AssignStmt); ok && len(s.Lhs) == 1 && len(s.Rhs) == 1 {
			if id, ok := s.Lhs[0].(*ast.Ident); ok && applyURIChain(imports, s.Rhs[0]) {
				optNames[id.Name] = true
			}
		}
		return true
	})

	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			for _, l := range s.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					assigns = append(assigns, assign{id.Name, s.Pos()})
				}
			}
			if len(s.Rhs) == 1 {
				if call, ok := s.Rhs[0].(*ast.CallExpr); ok {
					if pn, ok := parserCall(imports, call, optNames); ok {
						if name := errIdent(s.Lhs); name != "" {
							taints = append(taints, taint{name: name, from: s.End(), parserName: pn})
						}
					}
				}
			}
		case *ast.ValueSpec:
			if len(s.Values) == 1 && len(s.Names) >= 2 {
				if call, ok := s.Values[0].(*ast.CallExpr); ok {
					if pn, ok := parserCall(imports, call, optNames); ok {
						if id := s.Names[len(s.Names)-1]; id.Name != "_" {
							taints = append(taints, taint{name: id.Name, from: s.End(), parserName: pn})
						}
					}
				}
			}
		}
		return true
	})
	for i := range taints {
		taints[i].to = body.End()
		for _, a := range assigns {
			if a.name == taints[i].name && a.pos >= taints[i].from && a.pos < taints[i].to {
				taints[i].to = a.pos
			}
		}
	}
	active := func(p token.Pos) []taint {
		var out []taint
		for _, t := range taints {
			if p >= t.from && p < t.to {
				out = append(out, t)
			}
		}
		return out
	}

	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.CallExpr:
			if sink, ok := isSink(imports, s); ok {
				for _, t := range active(s.Pos()) {
					for _, a := range s.Args {
						if mentions(a, t.name) {
							add(s.Pos(), "%s from %s flows into %s", t.name, t.parserName, sink)
							break
						}
					}
				}
			}
		case *ast.ReturnStmt:
			if len(s.Results) == 1 {
				if call, ok := s.Results[0].(*ast.CallExpr); ok {
					if pn, ok := parserCall(imports, call, optNames); ok {
						add(s.Pos(), "the error of %s is returned unchanged", pn)
					}
				}
			}
			for _, t := range active(s.Pos()) {
				for _, r := range s.Results {
					if id, ok := r.(*ast.Ident); ok && id.Name == t.name {
						add(s.Pos(), "%s from %s is returned unchanged", t.name, t.parserName)
					}
					if c, ok := r.(*ast.CallExpr); ok {
						if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(c.Args) == 0 {
							if id, ok := sel.X.(*ast.Ident); ok && id.Name == t.name {
								add(s.Pos(), "%s.Error() from %s is returned", t.name, t.parserName)
							}
						}
					}
				}
			}
		}
		return true
	})
	// A nested sink (logger.Error(..., slog.Any("e", err))) is one finding.
	seen := map[int]bool{}
	var uniq []hit
	for _, h := range hits {
		if !seen[h.line] {
			seen[h.line] = true
			uniq = append(uniq, h)
		}
	}
	return uniq
}

func findHits(fset *token.FileSet, f *ast.File, rel string) []hit {
	imports := scopedImports(importNames(f), rel)
	relevant := false
	for _, p := range imports {
		if _, ok := sources[p]; ok || p == mongoOptions {
			relevant = true
		}
	}
	if !relevant {
		return nil
	}
	var hits []hit
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
			hits = append(hits, findInFunc(fset, imports, fd.Body, rel)...)
		}
	}
	return hits
}

// hasParserCall reports whether f holds any recognised parser call.
func hasParserCall(f *ast.File) bool {
	imports := importNames(f)
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if _, ok := parserCall(imports, c); ok {
				found = true
			}
		}
		return !found
	})
	return found
}

// repoRoot is the module root, two levels above this package.
func repoRoot() string { return filepath.Join("..", "..") }

func scanRepo(t *testing.T) []hit {
	t.Helper()
	root := repoRoot()
	fset := token.NewFileSet()
	var hits []hit
	scanned := 0
	for _, r := range scanRoots {
		err := filepath.WalkDir(filepath.Join(root, r), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if skippedDirs[d.Name()] {
					return filepath.SkipDir
				}
				if _, statErr := os.Stat(filepath.Join(p, "go.mod")); statErr == nil {
					return filepath.SkipDir // a separate module
				}
				return nil
			}
			if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
				return nil
			}
			f, perr := parser.ParseFile(fset, p, nil, 0)
			if perr != nil {
				return fmt.Errorf("parsing %s: %w", rel, perr)
			}
			scanned++
			if _, skip := exempt(rel); skip {
				return nil
			}
			hits = append(hits, findHits(fset, f, rel)...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 500 {
		t.Fatalf("scanned only %d Go files; the walk root or skip list broke silently", scanned)
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].file != hits[j].file {
			return hits[i].file < hits[j].file
		}
		return hits[i].line < hits[j].line
	})
	return hits
}

func TestNoDSNParseErrorWrappedIntoErrorsOrLogs(t *testing.T) {
	g := guardrules.Rollout(t)
	for _, h := range scanRepo(t) {
		g.Errorf("%s -- the driver's parse error quotes the connection string (and with it the password): "+
			"return dynamic.PostgresDSNParseError(err) / MySQLDSNParseError(err) / RedisDSNParseError(err) or a fixed message, never the driver error", h)
	}
}

// TestDSNEchoExemptionsAreLive keeps the exemption list from outliving its code.
func TestDSNEchoExemptionsAreLive(t *testing.T) {
	root := repoRoot()
	for _, e := range dsnEchoExemptions {
		if e.reason == "" {
			t.Errorf("exemption %s has no reason", e.prefix)
		}
		live := false
		target := filepath.Join(root, filepath.FromSlash(e.prefix))
		_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, perr := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if perr == nil && hasParserCall(f) {
				live = true
			}
			return nil
		})
		if !live {
			t.Errorf("exemption %s: no file there calls a recognised parser any more: remove the row", e.prefix)
		}
	}
}

// TestDSNEchoScannerDetectsShapes is the red/green proof of the scanner: every
// violating form is flagged and the sanctioned or unrelated ones are not.
func TestDSNEchoScannerDetectsShapes(t *testing.T) {
	const header = `package fixture

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	pgc "github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"
)

var _ = redis.ParseURL
var _ = url.Parse
var _ = options.Client
var _ = connstring.Parse
var _ = errors.New
var _ = fmt.Sprint
var _ = slog.Info
var _ = strings.Contains
var _ = mysql.ParseDSN
var _ = pgx.ParseConfig
var _ = pgc.ParseConfig
var _ = pgxpool.ParseConfig
var logger *slog.Logger
`
	const inDynamic = "internal/dynamic/fixture.go" // inside the net/url scope
	cases := []struct {
		name string
		body string
		want int
		rel  string // default fixture.go
	}{
		{"pgx %w", `func f(d string) error { _, err := pgx.ParseConfig(d); if err != nil { return fmt.Errorf("x: %w", err) }; return nil }`, 1, ""},
		{"pgx %v", `func f(d string) error { _, err := pgx.ParseConfigWithOptions(d, pgx.ParseConfigOptions{}); if err != nil { return fmt.Errorf("x: %v", err) }; return nil }`, 1, ""},
		{"aliased pgconn Error()", `func f(d string) error { _, perr := pgc.ParseConfig(d); if perr != nil { return errors.New("x: " + perr.Error()) }; return nil }`, 1, ""},
		{"pgxpool", `func f(d string) error { _, err := pgxpool.ParseConfig(d); if err != nil { return fmt.Errorf("%w", err) }; return nil }`, 1, ""},
		{"mysql", `func f(d string) error { _, err := mysql.ParseDSN(d); if err != nil { return fmt.Errorf("x: %w", err) }; return nil }`, 1, ""},
		{"slog.Warn", `func f(d string) { _, err := mysql.ParseDSN(d); if err != nil { slog.Warn("bad", "err", err) } }`, 1, ""},
		{"slog.Any in logger method", `func f(d string) { _, err := pgx.ParseConfig(d); if err != nil { logger.Error("bad", slog.Any("e", err)) } }`, 1, ""},
		{"returned unchanged", `func f(d string) (int, error) { _, err := mysql.ParseDSN(d); if err != nil { return 0, err }; return 1, nil }`, 1, ""},
		{"return err.Error()", `func f(d string) string { _, err := mysql.ParseDSN(d); if err != nil { return err.Error() }; return "" }`, 1, ""},
		{"direct return", `func f(d string) (*pgx.ConnConfig, error) { return pgx.ParseConfig(d) }`, 1, ""},
		{"if-init form", `func f(d string) error { if _, err := mysql.ParseDSN(d); err != nil { return fmt.Errorf("x: %w", err) }; return nil }`, 1, ""},
		{"var form", `func f(d string) error { var _, err = mysql.ParseDSN(d); return fmt.Errorf("%w", err) }`, 1, ""},
		{"closure", `func f(d string) { _, err := pgx.ParseConfig(d); func() { slog.Info("x", "e", err) }() }`, 1, ""},
		{"redis %w", `func f(d string) error { _, err := redis.ParseURL(d); if err != nil { return fmt.Errorf("invalid redis admin URI: %w", err) }; return nil }`, 1, ""},
		{"redis ParseClusterURL", `func f(d string) error { _, err := redis.ParseClusterURL(d); if err != nil { return fmt.Errorf("x: %v", err) }; return nil }`, 1, ""},
		{"redis ParseFailoverURL Error()", `func f(d string) error { _, err := redis.ParseFailoverURL(d); if err != nil { return errors.New(err.Error()) }; return nil }`, 1, ""},
		{"redis returned unchanged", `func f(d string) (*redis.Options, error) { return redis.ParseURL(d) }`, 1, ""},
		{"redis log", `func f(d string) { _, err := redis.ParseURL(d); if err != nil { slog.Warn("bad", "err", err) } }`, 1, ""},
		{"redis name not imported", `func f(d string) error { _, err := rds.ParseURL(d); return fmt.Errorf("x: %w", err) }`, 0, ""}, // rds is not an import of the header: not a source

		{"mongo connstring %w", `func f(d string) error { _, err := connstring.Parse(d); if err != nil { return fmt.Errorf("x: %w", err) }; return nil }`, 1, ""},
		{"mongo ParseAndValidate returned", `func f(d string) (*connstring.ConnString, error) { return connstring.ParseAndValidate(d) }`, 1, ""},
		{"mongo ApplyURI chain Validate %w", `func f(d string) error { if err := options.Client().ApplyURI(d).Validate(); err != nil { return fmt.Errorf("invalid mongodb admin URI: %w", err) }; return nil }`, 1, ""},
		{"mongo ApplyURI via variable", `func f(d string) error { opts := options.Client().ApplyURI(d); if err := opts.Validate(); err != nil { return fmt.Errorf("x: %w", err) }; return nil }`, 1, ""},
		{"mongo Validate logged", `func f(d string) { opts := options.Client().ApplyURI(d); err := opts.Validate(); slog.Warn("bad", "err", err) }`, 1, ""},
		{"net/url %w in internal/dynamic", `func f(d string) error { u, err := url.Parse(d); if err != nil { return fmt.Errorf("invalid mongodb admin URI: %w", err) }; _ = u; return nil }`, 1, inDynamic},
		{"net/url ParseRequestURI returned in internal/dynamic", `func f(d string) (*url.URL, error) { return url.ParseRequestURI(d) }`, 1, inDynamic},

		{"sanctioned redactor", `func f(d string) error { _, err := pgx.ParseConfig(d); if err != nil { return fmt.Errorf("x: %w", PostgresDSNParseError(err)) }; return nil }`, 0, ""},
		{"redis sanctioned redactor", `func f(d string) error { _, err := redis.ParseURL(d); if err != nil { return fmt.Errorf("x: %w", dynamic.RedisDSNParseError(err)) }; return nil }`, 0, ""},
		{"redis error discarded", `func f(d string) bool { _, err := redis.ParseURL(d); if err != nil { return false }; return true }`, 0, ""},
		{"redis literal argument", `func f() error { _, err := redis.ParseURL("redis://localhost:6379/0"); if err != nil { return err }; return nil }`, 0, ""},
		{"redis other function", `func f(d string) error { _, err := redis.NewClient(d); return fmt.Errorf("x: %w", err) }`, 0, ""},
		{"fixed message", `func f(d string) error { _, err := pgx.ParseConfig(d); if err != nil { return errors.New("bad dsn") }; return nil }`, 0, ""},
		{"matching only", `func f(d string) bool { _, err := pgx.ParseConfig(d); return err != nil && strings.Contains(err.Error(), "x") }`, 0, ""},
		{"errors.As only", `func f(d string) bool { _, err := pgx.ParseConfig(d); var p *pgc.ParseConfigError; return errors.As(err, &p) }`, 0, ""},
		{"reassigned before use", `func f(d string) error { _, err := pgx.ParseConfig(d); if err != nil { return errors.New("bad") }; _, err = pgx.ConnectConfig(nil, nil); return fmt.Errorf("x: %w", err) }`, 0, ""},
		{"literal argument", `func f() error { _, err := pgxpool.ParseConfig("sslmode=disable"); if err != nil { return err }; return nil }`, 0, ""},
		{"other package same name", `func f(d string) error { _, err := other.ParseConfig(d); return fmt.Errorf("x: %w", err) }`, 0, ""},
		{"mongo sanctioned redactor", `func f(d string) error { opts := options.Client().ApplyURI(d); if err := opts.Validate(); err != nil { return fmt.Errorf("x: %w", dynamic.MongoDSNParseError(err)) }; return nil }`, 0, ""},
		{"mongo literal ApplyURI", `func f() error { if err := options.Client().ApplyURI("mongodb://localhost").Validate(); err != nil { return err }; return nil }`, 0, ""},
		{"other Validate", `func f(c interface{ Validate() error }) error { if err := c.Validate(); err != nil { return fmt.Errorf("x: %w", err) }; return nil }`, 0, ""},
		{"Validate on a name not from ApplyURI", `func f(d string) error { opts := options.Client(); if err := opts.Validate(); err != nil { return fmt.Errorf("x: %w", err) }; return nil }`, 0, ""},
		{"net/url outside internal/dynamic", `func f(d string) error { _, err := url.Parse(d); return fmt.Errorf("x: %w", err) }`, 0, "internal/core/fixture.go"},
		{"net/url RedactErrorURLs", `func f(d string) error { _, err := url.Parse(d); if err != nil { return fmt.Errorf("x: %w", netutil.RedactErrorURLs(err)) }; return nil }`, 0, inDynamic},
		{"net/url fixed reason", `func f(d string) error { _, err := url.Parse(d); if err != nil { return &DSNParseError{Backend: "postgresql", Reason: "x"} }; return nil }`, 0, inDynamic},
		{"net/url error discarded", `func f(d string) string { u, err := url.Parse(d); if err != nil { return d }; return u.Host }`, 0, inDynamic},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "fixture.go", header+c.body+"\n", 0)
			if err != nil {
				t.Fatalf("fixture does not parse: %v", err)
			}
			rel := c.rel
			if rel == "" {
				rel = "fixture.go"
			}
			if got := findHits(fset, f, rel); len(got) != c.want {
				t.Errorf("want %d hit(s), got %d: %v", c.want, len(got), got)
			}
		})
	}
}
