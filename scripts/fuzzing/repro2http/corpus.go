// Package repro2http turns committed fuzz reproducers that drive an HTTP route
// into tool-neutral request artefacts: a nuclei template and a ZAP raw request.
//
// The package is a library on purpose. The decoding of a reproducer into a
// request belongs to the harness that owns the corpus entry (the route index,
// principal and shape of one target mean nothing outside its fixture), so each
// harness package has a small test helper that decodes with its own functions
// and hands the result to this package. This package owns what is common: the
// Go fuzz corpus reader, the sanitiser, the refusal rules, the writers and the
// inventory of every committed corpus directory.
//
// Nothing here ever writes crash bytes anywhere but the sanitised artefact, and
// only after the sanitiser removed every secret-class value.
package repro2http

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// Value is one argument line of a corpus entry.
type Value struct {
	Type  string // "byte", "uint16", "string", "[]byte", ...
	Int   uint64 // integer kinds, two's complement for negatives
	Bytes []byte // string and []byte
}

// Entry is one parsed reproducer.
type Entry struct {
	Path   string // repo-relative path, for reports
	SHA256 string // hex sha256 of the file bytes, for reports
	Values []Value
}

const corpusHeader = "go test fuzz v1"

// ParseEntry reads a Go fuzz corpus file ("go test fuzz v1", one Go literal per
// line). Only the literal kinds the repo's targets use are accepted; anything
// else is an error, never a guess.
func ParseEntry(path string, data []byte) (*Entry, error) {
	sum := sha256.Sum256(data)
	e := &Entry{Path: path, SHA256: hex.EncodeToString(sum[:])}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != corpusHeader {
		return nil, fmt.Errorf("%s: missing %q header", path, corpusHeader)
	}
	for i, ln := range lines[1:] {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		v, err := parseValue(ln)
		if err != nil {
			return nil, fmt.Errorf("%s: line %d: %w", path, i+2, err)
		}
		e.Values = append(e.Values, v)
	}
	return e, nil
}

func parseValue(line string) (Value, error) {
	x, err := parser.ParseExpr(line)
	if err != nil {
		return Value{}, fmt.Errorf("not a Go expression")
	}
	call, ok := x.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return Value{}, fmt.Errorf("want one conversion call")
	}
	var typ string
	switch f := call.Fun.(type) {
	case *ast.Ident:
		typ = f.Name
	case *ast.ArrayType:
		id, ok := f.Elt.(*ast.Ident)
		if !ok || id.Name != "byte" || f.Len != nil {
			return Value{}, fmt.Errorf("unsupported slice type")
		}
		typ = "[]byte"
	default:
		return Value{}, fmt.Errorf("unsupported type expression")
	}
	arg := call.Args[0]
	neg := false
	if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.SUB {
		neg, arg = true, u.X
	}
	lit, ok := arg.(*ast.BasicLit)
	if !ok {
		return Value{}, fmt.Errorf("argument is not a literal")
	}
	v := Value{Type: typ}
	switch lit.Kind {
	case token.STRING:
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			return Value{}, err
		}
		if typ != "string" && typ != "[]byte" {
			return Value{}, fmt.Errorf("string literal for %s", typ)
		}
		v.Bytes = []byte(s)
	case token.CHAR:
		r, _, _, err := strconv.UnquoteChar(lit.Value[1:len(lit.Value)-1], '\'')
		if err != nil {
			return Value{}, err
		}
		v.Int = uint64(r) // #nosec G115 -- a rune is a non-negative code point
	case token.INT:
		n, err := strconv.ParseUint(lit.Value, 0, 64)
		if err != nil {
			return Value{}, err
		}
		v.Int = n
	default:
		return Value{}, fmt.Errorf("unsupported literal kind %s", lit.Kind)
	}
	if neg {
		v.Int = -v.Int
	}
	return v, nil
}

// Uint returns argument i as an unsigned integer.
func (e *Entry) Uint(i int) (uint64, error) {
	if i >= len(e.Values) {
		return 0, fmt.Errorf("%s: no argument %d", e.Path, i)
	}
	switch e.Values[i].Type {
	case "string", "[]byte":
		return 0, fmt.Errorf("%s: argument %d is %s, not an integer", e.Path, i, e.Values[i].Type)
	}
	return e.Values[i].Int, nil
}

// Bytes returns argument i (string or []byte) as bytes.
func (e *Entry) Bytes(i int) ([]byte, error) {
	if i >= len(e.Values) {
		return nil, fmt.Errorf("%s: no argument %d", e.Path, i)
	}
	if t := e.Values[i].Type; t != "string" && t != "[]byte" {
		return nil, fmt.Errorf("%s: argument %d is %s, not bytes", e.Path, i, t)
	}
	return bytes.Clone(e.Values[i].Bytes), nil
}
