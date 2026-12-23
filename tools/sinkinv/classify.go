package main

import (
	"go/ast"
	"go/token"
	"slices"
	"strings"
)

// weights rank sink classes; join.go adds reachability, recency and ledger terms.
var weights = map[string]int{
	"exec": 9, "archive": 8, "template": 7, "sql-built": 8, "path": 6, "url-parse": 4, "url-outbound": 6,
	"redirect": 6, "xml": 6, "yaml": 6, "json-decode": 3, "crypto-compare": 7, "crypto-prim": 4,
	"reflect": 3, "unsafe": 6, "readall": 6,
}

var pathFuncs = map[string]bool{"Open": true, "OpenFile": true, "ReadFile": true, "WriteFile": true, "Create": true, "MkdirAll": true,
	"Mkdir": true, "Remove": true, "RemoveAll": true, "Rename": true, "ReadDir": true, "Symlink": true, "Readlink": true, "Chmod": true,
	"Walk": true, "WalkDir": true, "Glob": true}

var sqlMethods = map[string]bool{"Exec": true, "ExecContext": true, "Query": true, "QueryContext": true, "QueryRow": true,
	"QueryRowContext": true, "Prepare": true, "PrepareContext": true, "Raw": true}

var cryptoVerbs = []string{"New", "Sign", "Verify", "Parse", "Generate", "Encrypt", "Decrypt", "Derive", "Open", "Seal", "Key"}

func isLit(e ast.Expr) bool { _, ok := e.(*ast.BasicLit); return ok }

func exprName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprName(v.X) + "." + v.Sel.Name
	case *ast.CallExpr:
		return exprName(v.Fun)
	case *ast.IndexExpr:
		return exprName(v.X)
	case *ast.SliceExpr:
		return exprName(v.X)
	case *ast.StarExpr:
		return exprName(v.X)
	}
	return ""
}

// builtString reports whether e is a Sprintf call or a "+" chain with a literal.
func builtString(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.CallExpr:
		return exprName(v.Fun) == "fmt.Sprintf"
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return false
		}
		return isLit(v.X) || isLit(v.Y) || builtString(v.X) || builtString(v.Y)
	}
	return false
}

// classify matches one call expression against the sink table. It is syntax
// only: a package qualifier is resolved through the file's imports, a method
// call only by its name (and, for templates, the file importing a template pkg).
func classify(imports map[string]string, tmpl string, c *ast.CallExpr) (class, detail string) {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	name := sel.Sel.Name
	ip := ""
	if id, ok := sel.X.(*ast.Ident); ok {
		ip = imports[id.Name]
	}
	arg0 := func() ast.Expr {
		if len(c.Args) > 0 {
			return c.Args[0]
		}
		return nil
	}
	switch {
	case ip == "os/exec" && (name == "Command" || name == "CommandContext"):
		return "exec", "os/exec." + name
	case (ip == "os" || ip == "io/ioutil") && pathFuncs[name] && arg0() != nil && !isLit(arg0()):
		return "path", ip + "." + name + " non-constant path"
	case (ip == "path/filepath" || ip == "path") && (name == "Join" || pathFuncs[name]):
		for _, a := range c.Args {
			if !isLit(a) {
				return "path", ip + "." + name + " non-constant element"
			}
		}
	case ip == "archive/zip" || ip == "archive/tar":
		if name == "NewReader" || name == "OpenReader" {
			return "archive", ip + "." + name
		}
	case strings.HasPrefix(ip, "compress/") && name == "NewReader":
		return "archive", ip + "." + name + " (decompression)"
	case ip == "encoding/xml" && (name == "NewDecoder" || name == "Unmarshal"):
		return "xml", "xml." + name
	case strings.Contains(ip, "yaml") && (strings.HasPrefix(name, "Unmarshal") || name == "NewDecoder" || name == "Load"):
		return "yaml", "yaml." + name
	case ip == "encoding/json" && name == "NewDecoder":
		return "json-decode", "json.NewDecoder"
	case ip == "crypto/subtle":
		return "crypto-compare", "subtle." + name
	case ip == "bytes" && name == "Equal" && len(c.Args) == 2 && (secretName.MatchString(exprName(c.Args[0])) || secretName.MatchString(exprName(c.Args[1]))):
		return "crypto-compare", "bytes.Equal on " + exprName(c.Args[0]) + " / " + exprName(c.Args[1])
	case (strings.HasPrefix(ip, "crypto/") || strings.HasPrefix(ip, "golang.org/x/crypto/")) && !strings.Contains(ip, "crypto/rand") && !strings.Contains(ip, "crypto/sha") && ip != "crypto/md5":
		for _, v := range cryptoVerbs {
			if strings.HasPrefix(name, v) {
				return "crypto-prim", ip + "." + name
			}
		}
	case ip == "reflect":
		return "reflect", "reflect." + name
	case ip == "unsafe":
		return "unsafe", "unsafe." + name
	case ip == "net/http" && name == "Redirect":
		return "redirect", "http.Redirect"
	case ip == "net/http" && (strings.HasPrefix(name, "NewRequest") || name == "Get" || name == "Post" || name == "PostForm" || name == "Head"):
		a := arg0()
		if strings.HasPrefix(name, "NewRequest") && len(c.Args) > 1 {
			a = c.Args[len(c.Args)-2]
		}
		if a != nil && !isLit(a) {
			return "url-outbound", "http." + name + " non-constant URL"
		}
	case ip == "net/url" && (name == "Parse" || name == "ParseRequestURI"):
		return "url-parse", "url." + name
	case (ip == "io" || ip == "io/ioutil") && name == "ReadAll" && len(c.Args) == 1:
		if inner, ok := c.Args[0].(*ast.CallExpr); ok {
			if n := exprName(inner.Fun); strings.HasSuffix(n, "LimitReader") || strings.HasSuffix(n, "MaxBytesReader") {
				return
			}
		}
		return "readall", "ReadAll without a limit reader at the call"
	case ip == "" && (name == "Execute" || name == "ExecuteTemplate") && tmpl != "":
		return "template", tmpl + " " + name
	case ip == "" && sqlMethods[name]:
		if slices.ContainsFunc(c.Args, builtString) {
			return "sql-built", name + " with a built query string"
		}
	case ip == "" && (name == "Set" || name == "Add") && len(c.Args) == 2:
		if l, ok := c.Args[0].(*ast.BasicLit); ok && strings.EqualFold(strings.Trim(l.Value, `"`), "Location") {
			return "redirect", "Location header"
		}
	}
	return
}
