package archdiff

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Arg is one typed value of a corpus entry, as written by `go test` in the
// "go test fuzz v1" format.
type Arg struct {
	Type string // "string", "[]byte", "int", "uint8", "float64", "bool", ...
	B    []byte // string and []byte values
	I    int64
	U    uint64
	F    float64
	Bool bool
}

// Bytes returns the raw bytes of a string or []byte argument, and the decimal text of a
// numeric one, so a probe can treat any argument as input text.
func (a Arg) Bytes() []byte {
	switch a.Type {
	case "string", "[]byte":
		return a.B
	case "bool":
		return []byte(strconv.FormatBool(a.Bool))
	case "float32", "float64":
		return []byte(strconv.FormatFloat(a.F, 'g', -1, 64))
	case "uint", "uint8", "uint16", "uint32", "uint64", "uintptr":
		return []byte(strconv.FormatUint(a.U, 10))
	default:
		return []byte(strconv.FormatInt(a.I, 10))
	}
}

// Seed is one replayable input. ID is the SHA-256 of the bytes that were committed (the
// corpus file, or the built-in seed); the bytes themselves are never written to a digest.
type Seed struct {
	ID     string
	Source string // "corpus" or "builtin"
	Args   []Arg
}

// Arg returns argument i, or an empty string argument when the seed has fewer.
func (s *Seed) Arg(i int) Arg {
	if i < len(s.Args) {
		return s.Args[i]
	}
	return Arg{Type: "string"}
}

// Bytes returns argument i as bytes (empty when absent).
func (s *Seed) Bytes(i int) []byte { return s.Arg(i).Bytes() }

// Str returns argument i as a string (empty when absent).
func (s *Seed) Str(i int) string { return string(s.Arg(i).Bytes()) }

// SeedID is the lowercase hex SHA-256 of b.
func SeedID(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

const corpusHeader = "go test fuzz v1"

// ParseCorpus parses the content of one corpus file.
func ParseCorpus(data []byte) ([]Arg, error) {
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != corpusHeader {
		return nil, fmt.Errorf("not a %q file", corpusHeader)
	}
	var args []Arg
	for i, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		a, err := parseArg(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+2, err)
		}
		args = append(args, a)
	}
	return args, nil
}

func parseArg(line string) (Arg, error) {
	expr, err := parser.ParseExpr(line)
	if err != nil {
		return Arg{}, err
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return Arg{}, fmt.Errorf("want type(value)")
	}
	var typ string
	switch f := call.Fun.(type) {
	case *ast.Ident:
		typ = f.Name
	case *ast.ArrayType:
		if id, ok := f.Elt.(*ast.Ident); ok && f.Len == nil && id.Name == "byte" {
			typ = "[]byte"
		}
	}
	if typ == "" {
		return Arg{}, fmt.Errorf("unsupported type expression")
	}
	switch typ {
	case "byte":
		typ = "uint8"
	case "rune":
		typ = "int32"
	}
	a := Arg{Type: typ}
	val := call.Args[0]
	switch typ {
	case "string", "[]byte":
		lit, ok := val.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return Arg{}, fmt.Errorf("want a string literal")
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			return Arg{}, err
		}
		a.B = []byte(s)
	case "bool":
		id, ok := val.(*ast.Ident)
		if !ok || (id.Name != "true" && id.Name != "false") {
			return Arg{}, fmt.Errorf("want true or false")
		}
		a.Bool = id.Name == "true"
	case "float32", "float64":
		f, err := parseFloatExpr(val)
		if err != nil {
			return Arg{}, err
		}
		a.F = f
	case "uint", "uint8", "uint16", "uint32", "uint64", "uintptr":
		lit, ok := val.(*ast.BasicLit)
		if !ok {
			return Arg{}, fmt.Errorf("want a literal")
		}
		u, err := parseUintLit(lit)
		if err != nil {
			return Arg{}, err
		}
		a.U = u
	case "int", "int8", "int16", "int32", "int64":
		neg := false
		if u, ok := val.(*ast.UnaryExpr); ok && (u.Op == token.SUB || u.Op == token.ADD) {
			neg = u.Op == token.SUB
			val = u.X
		}
		lit, ok := val.(*ast.BasicLit)
		if !ok {
			return Arg{}, fmt.Errorf("want a literal")
		}
		if lit.Kind == token.CHAR {
			r, _, _, err := strconv.UnquoteChar(lit.Value[1:len(lit.Value)-1], '\'')
			if err != nil {
				return Arg{}, err
			}
			a.I = int64(r)
		} else {
			u, err := parseUintLit(lit)
			if err != nil {
				return Arg{}, err
			}
			a.I = wrapInt64(u)
		}
		if neg {
			a.I = -a.I
		}
	default:
		return Arg{}, fmt.Errorf("unsupported type %s", typ)
	}
	return a, nil
}

// wrapInt64 reinterprets u as two's complement, so a uint literal above MaxInt64 wraps to a
// negative seed value on purpose. Both branches are range-checked, so no unchecked narrowing
// conversion is involved.
func wrapInt64(u uint64) int64 {
	if u <= math.MaxInt64 {
		return int64(u)
	}
	low := u - (math.MaxInt64 + 1)
	if low <= math.MaxInt64 {
		return math.MinInt64 + int64(low)
	}
	return 0 // unreachable: u-2^63 fits in 63 bits
}

func parseUintLit(lit *ast.BasicLit) (uint64, error) {
	if lit.Kind == token.CHAR {
		r, _, _, err := strconv.UnquoteChar(lit.Value[1:len(lit.Value)-1], '\'')
		return uint64(r), err // #nosec G115 -- a rune is a non-negative code point
	}
	if lit.Kind != token.INT {
		return 0, fmt.Errorf("want an integer literal")
	}
	return strconv.ParseUint(lit.Value, 0, 64)
}

func parseFloatExpr(e ast.Expr) (float64, error) {
	sign := 1.0
	if u, ok := e.(*ast.UnaryExpr); ok && (u.Op == token.SUB || u.Op == token.ADD) {
		if u.Op == token.SUB {
			sign = -1
		}
		e = u.X
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		f, err := strconv.ParseFloat(x.Value, 64)
		return sign * f, err
	case *ast.Ident:
		switch x.Name {
		case "Inf":
			return math.Inf(int(sign)), nil
		case "NaN":
			return math.NaN(), nil
		}
	}
	return 0, fmt.Errorf("unsupported float expression")
}

// LoadCorpusDir reads every regular file in dir as a corpus entry. A file that does not
// parse is returned in skipped (by file name), never silently dropped.
func LoadCorpusDir(dir string) (seeds []*Seed, skipped []string, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- the seed corpus directory named on the command line
		if err != nil {
			return nil, nil, err
		}
		args, perr := ParseCorpus(data)
		if perr != nil {
			skipped = append(skipped, e.Name()+": "+perr.Error())
			continue
		}
		seeds = append(seeds, &Seed{ID: SeedID(data), Source: "corpus", Args: args})
	}
	return seeds, skipped, nil
}

// Builtin returns the committed edge seeds that every probe replays in addition to its
// corpus: integer and float boundaries, multi-byte text, buffers whose length is not a
// multiple of the word size, and small documents of each format the probes parse. They
// are replayed as a single string argument.
func Builtin() []*Seed {
	raw := []string{
		"",
		"0",
		"-0",
		"1e308",
		"1e-324",
		"123456789.123456789",
		"0.1",
		"4294967296",
		"2147483648",
		"-2147483649",
		"9223372036854775807",
		"9223372036854775808",
		"18446744073709551616",
		"0x7fffffff",
		"2038-01-19T03:14:08Z",
		"1969-12-31T23:59:59.999999999Z",
		"héllo ✓ \U0001F600",
		"ß ǅ İ ı ǰ ﬃ K",
		"\xff\xfe\x80\xc0\xaf",
		"\x01\x02\x03\x04\x05\x06\x07\x08",
		"\x01\x02\x03\x04\x05\x06\x07\x08\x09",
		"\x00\x00\x00\x01\x00\x00\x00\x02\x80\x00\x00\x00\xff\xff\xff\xff\x7f",
		strings.Repeat("a", 65),
		strings.Repeat("0123456789abcdef", 8) + "x",
		`{"b":1,"a":2.5,"c":[true,null,"x"],"a2":{"z":1,"y":2}}`,
		"a: 1\nb: [1, 2.5, three]\nc: {x: y, k: 0x1F}\nd: 2001-12-14\n",
		`<a x="1"><b y="2">t&amp;t</b><c/></a>`,
		"\xa1\x01\x02",
		"http://[::1]:8080/a%20b?x=1&y=2#f",
		"::ffff:10.0.0.1",
		"169.254.169.254",
		"user@Example.COM",
		"Prod_Key-01",
		"{{secret:a/b}} {{ secret:c }}",
		"AAAA-BBBB-cccc-1234",
		"SGVsbG8sIHdvcmxkIQ==",
	}
	seeds := make([]*Seed, 0, len(raw))
	for _, s := range raw {
		seeds = append(seeds, &Seed{ID: SeedID([]byte(s)), Source: "builtin", Args: []Arg{{Type: "string", B: []byte(s)}}})
	}
	return seeds
}

// Dedupe drops seeds whose ID was already seen, keeping first occurrence order.
func Dedupe(seeds []*Seed) []*Seed {
	seen := map[string]bool{}
	out := seeds[:0:0]
	for _, s := range seeds {
		if seen[s.ID] {
			continue
		}
		seen[s.ID] = true
		out = append(out, s)
	}
	return out
}
