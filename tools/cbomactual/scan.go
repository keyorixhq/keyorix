package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Ref is one reference to a cryptographic primitive or algorithm identifier.
type Ref struct {
	File   string // module-relative, slash separated
	Line   int
	Func   string // enclosing top-level func ("pkg-level" outside one)
	Symbol string // crypto/aes.NewCipher, or "literal" for a string literal
	Kind   string // symbol | literal | rsa-bits
	Tokens []string
	Weak   []string // subset of tokens (or synthetic like RSA<2048) needing an allowlist row
	Scope  string   // product | tooling
}

// Unmapped is a reference to a function or constant of a crypto package that
// the table does not classify; it keeps the table honest.
type Unmapped struct{ File, Func, Symbol string }

var toolingPrefix = []string{"fuzz/", "fuzzkit/", "devtools/", "scripts/", "tools/", "cmd/statemapgen/", "internal/faultstorage/", "cli/internal/apiclient/testpki/", "cli/internal/sigverify/sigtest/", "internal/acmecert/acmefake/", "internal/fuzzutil/"}

func scopeOf(rel string) string {
	for _, p := range toolingPrefix {
		if strings.HasPrefix(rel, p) {
			return "tooling"
		}
	}
	return "product"
}

var cryptoPkg = regexp.MustCompile(`^(crypto(/.*)?|golang\.org/x/crypto/.*|github\.com/golang-jwt/jwt(/.*)?|github\.com/pquerna/otp(/.*)?)$`)

// ignoredPkgs hold no algorithm: constant-time compare, FIPS-mode probe, pkix
// name types, the abstract crypto interfaces.
var ignoredPkgs = map[string]bool{"crypto/subtle": true, "crypto/fips140": true, "crypto/x509/pkix": true}

// pkgToken is the token a referenced function of the package stands for.
var pkgToken = map[string]string{
	"crypto/aes": "AES", "crypto/md5": "MD5", "crypto/sha1": "SHA-1", "crypto/des": "DES",
	"crypto/rc4": "RC4", "crypto/hmac": "HMAC", "crypto/hkdf": "HKDF", "golang.org/x/crypto/hkdf": "HKDF",
	"crypto/pbkdf2": "PBKDF2", "golang.org/x/crypto/pbkdf2": "PBKDF2", "golang.org/x/crypto/bcrypt": "bcrypt",
	"golang.org/x/crypto/scrypt": "scrypt", "golang.org/x/crypto/argon2": "Argon2",
	"crypto/ecdsa": "ECDSA", "crypto/ed25519": "Ed25519", "crypto/rsa": "RSA", "crypto/rand": "CSPRNG",
	"golang.org/x/crypto/chacha20poly1305": "ChaCha20-Poly1305", "golang.org/x/crypto/ssh": "SSH",
	"golang.org/x/crypto/acme": "ACME", "golang.org/x/crypto/acme/autocert": "ACME",
	"github.com/pquerna/otp/totp": "TOTP", "github.com/pquerna/otp/hotp": "HOTP",
	"crypto/dsa": "DSA", "golang.org/x/crypto/md4": "MD4", "golang.org/x/crypto/blowfish": "Blowfish",
	"golang.org/x/crypto/cast5": "CAST5",
}

// shaPkgs: the hash family of the package is the token, the digest size
// comes from the function name (New384, Sum512_256).
var shaPkgs = map[string]string{"crypto/sha256": "SHA-256", "crypto/sha512": "SHA-512", "crypto/sha3": "SHA3"}

// tokensFor classifies a package-level object by import path, name and kind
// ('f' func, 'c' const, 'v' var).
func tokensFor(path, name string, kind byte) (toks []string, known bool) {
	isFunc, isConst, isVar := kind == 'f', kind == 'c', kind == 'v'
	switch {
	case path == "crypto/cipher" && isFunc:
		m := map[string]string{"NewGCM": "GCM", "NewGCMWithNonceSize": "GCM", "NewGCMWithTagSize": "GCM", "NewCBCEncrypter": "CBC", "NewCBCDecrypter": "CBC",
			"NewCTR": "CTR", "NewCFBEncrypter": "CFB", "NewCFBDecrypter": "CFB", "NewOFB": "OFB", "NewGCMWithRandomNonce": "GCM"}
		t, ok := m[name]
		return []string{t}, ok
	case path == "crypto" && isConst:
		t := Canon(strings.ReplaceAll(name, "_", "-")) // crypto.SHA256, SHA3_256 ...; a hash constant with no token (BLAKE2b_256) is UNMAPPED, not dropped
		return t, len(t) > 0
	case path == "crypto/tls" && (isConst || isVar):
		switch {
		case strings.HasPrefix(name, "TLS_"):
			return tlsSuite(name), true
		case strings.HasPrefix(name, "Version"), strings.HasPrefix(name, "Curve"), strings.HasPrefix(name, "X25519"), strings.HasPrefix(name, "SecP"):
			return Canon(name), true
		case strings.HasPrefix(name, "PKCS1With"), strings.HasPrefix(name, "PSSWith"), strings.HasPrefix(name, "ECDSAWith"), name == "Ed25519":
			return Canon(name), true
		}
		return nil, true // other constants/vars (RenegotiateNever, ...) hold no algorithm
	case path == "crypto/tls":
		return nil, true // functions: dial, config helpers; the algorithms are the constants above
	case path == "crypto/x509" && isConst:
		if strings.HasPrefix(name, "PEMCipher") { // PEMCipherDES, PEMCipher3DES, PEMCipherAES128 ...
			return Canon(strings.TrimPrefix(name, "PEMCipher")), true
		}
		if strings.Contains(name, "With") || name == "RSA" || name == "ECDSA" || name == "Ed25519" || name == "DSA" {
			return Canon(name), true
		}
		return nil, true
	case path == "crypto/x509":
		return nil, true // parsing and building: algorithm comes from the data or the constants above
	case strings.HasPrefix(path, "github.com/golang-jwt/jwt"):
		if strings.HasPrefix(name, "SigningMethod") && name != "SigningMethod" {
			sfx := strings.TrimPrefix(name, "SigningMethod")
			if sfx == "None" {
				return []string{"JWT-none"}, true
			}
			if t := Canon(sfx); t != nil {
				return t, true
			}
		}
		return nil, true
	case path == "github.com/pquerna/otp":
		if strings.HasPrefix(name, "Algorithm") && !isFunc {
			return Canon(strings.TrimPrefix(name, "Algorithm")), true
		}
		return nil, true
	case path == "crypto/elliptic" && isFunc:
		return Canon(name), name != "" // P256, P384, P521; others produce no token
	case path == "crypto/ecdh" && isFunc:
		if t := Canon(name); t != nil {
			return append(t, "ECDH"), true
		}
		return []string{"ECDH"}, true
	case path == "crypto/mlkem" || path == "crypto/mldsa":
		return Canon(strings.NewReplacer("Key", "", "Decapsulation", "", "Encapsulation", "", "New", "").Replace(name)), true
	}
	if _, ok := shaPkgs[path]; ok && !isFunc {
		return nil, true // Size, BlockSize
	}
	if t, ok := shaPkgs[path]; ok && isFunc {
		if c := Canon(name); c != nil && (strings.Contains(name, "224") || strings.Contains(name, "256") || strings.Contains(name, "384") || strings.Contains(name, "512")) {
			if path == "crypto/sha3" {
				return Canon("SHA3-" + digits(name)), true
			}
			return Canon("SHA-" + digits(name)), true
		}
		return []string{t}, true
	}
	if t, ok := pkgToken[path]; ok {
		toks = []string{t}
		switch path {
		case "crypto/rsa":
			for _, k := range []string{"OAEP", "PSS", "PKCS1v15"} {
				if strings.Contains(name, k) {
					toks = append(toks, k)
				}
			}
		case "crypto/ecdsa", "crypto/ed25519":
		}
		if !isFunc && path != "crypto/rand" {
			return nil, true // types, errors, size constants
		}
		if path == "crypto/rand" && name == "Reader" {
			return toks, true
		}
		return toks, true
	}
	return nil, false
}

func digits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	d := b.String()
	return d
}

// inRoot reports whether abs is a file below root (not a sibling such as
// root+"x").
func inRoot(abs, root string) bool {
	return strings.HasPrefix(abs, strings.TrimSuffix(root, "/")+"/")
}

// ScanPackages walks every non-test file of the loaded packages.
func ScanPackages(pkgs []*packages.Package, root string) (refs []Ref, unm []Unmapped) {
	seen := map[string]bool{}
	for _, p := range pkgs {
		if p.TypesInfo == nil {
			continue
		}
		for i, f := range p.Syntax {
			if i >= len(p.CompiledGoFiles) {
				continue
			}
			abs := p.CompiledGoFiles[i]
			if strings.HasSuffix(abs, "_test.go") || !inRoot(abs, root) {
				continue
			}
			rel := strings.TrimPrefix(strings.TrimPrefix(abs, root), "/")
			if seen[rel] {
				continue
			}
			seen[rel] = true
			r, u := scanFile(p, f, rel)
			refs, unm = append(refs, r...), append(unm, u...)
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		a, b := refs[i], refs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Symbol < b.Symbol
	})
	return refs, unm
}

func scanFile(p *packages.Package, f *ast.File, rel string) (refs []Ref, unm []Unmapped) {
	scope := scopeOf(rel)
	if strings.HasPrefix(rel, "tools/cbomactual/") {
		return nil, nil // the tool does not list its own vocabulary tables
	}
	fn := "pkg-level"
	emit := func(pos token.Pos, sym, kind string, toks []string) {
		r := Ref{File: rel, Line: p.Fset.Position(pos).Line, Func: fn, Symbol: sym, Kind: kind, Tokens: toks, Scope: scope}
		for _, t := range toks {
			if _, w := weakTokens[t]; w {
				r.Weak = append(r.Weak, t)
			}
		}
		refs = append(refs, r)
	}
	guessCalled := map[*ast.SelectorExpr]bool{}
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok {
			fn = fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				fn = recvName(fd.Recv.List[0].Type) + "." + fn
			}
		} else {
			fn = "pkg-level"
		}
		ast.Inspect(d, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				obj := p.TypesInfo.Uses[x]
				if obj == nil || obj.Pkg() == nil || obj.Parent() != obj.Pkg().Scope() {
					return true // not a package-level object
				}
				path := obj.Pkg().Path()
				if !cryptoPkg.MatchString(path) || ignoredPkgs[path] || path == p.PkgPath {
					return true
				}
				if _, isType := obj.(*types.TypeName); isType {
					return true
				}
				kind := byte('v')
				switch obj.(type) {
				case *types.Func:
					kind = 'f'
				case *types.Const:
					kind = 'c'
				}
				toks, known := tokensFor(path, obj.Name(), kind)
				if !known {
					unm = append(unm, Unmapped{rel, fn, path + "." + obj.Name()})
					return true
				}
				if len(toks) > 0 {
					emit(x.Pos(), path+"."+obj.Name(), "symbol", toks)
				}
			case *ast.SelectorExpr:
				// Fallback for a package whose source is not available (a module
				// missing from the cache): the import path is still known from the
				// file's import, the object is not. Kind is guessed from the use.
				id, ok := x.X.(*ast.Ident)
				if !ok || p.TypesInfo.Uses[x.Sel] != nil {
					return true
				}
				pn, ok := p.TypesInfo.Uses[id].(*types.PkgName)
				if !ok {
					return true
				}
				path := pn.Imported().Path()
				if !cryptoPkg.MatchString(path) || ignoredPkgs[path] || x.Sel.Name == "" || !ast.IsExported(x.Sel.Name) {
					return true
				}
				kind := byte('c')
				if guessCalled[x] {
					kind = 'f'
				}
				toks, known := tokensFor(path, x.Sel.Name, kind)
				if !known {
					unm = append(unm, Unmapped{rel, fn, path + "." + x.Sel.Name + " (unresolved)"})
				} else if len(toks) > 0 {
					emit(x.Pos(), path+"."+x.Sel.Name+" (unresolved)", "symbol", toks)
				}
			case *ast.CallExpr:
				if se, ok := x.Fun.(*ast.SelectorExpr); ok {
					guessCalled[se] = true
				}
				// rsa.GenerateKey(rand, bits): the size is a constant or it is unknown.
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "GenerateKey" && len(x.Args) == 2 {
					if o := p.TypesInfo.Uses[sel.Sel]; o != nil && o.Pkg() != nil && o.Pkg().Path() == "crypto/rsa" {
						if tv, ok := p.TypesInfo.Types[x.Args[1]]; ok && tv.Value != nil && tv.Value.Kind() == constant.Int {
							if bits, ok := constant.Int64Val(tv.Value); ok && bits < 2048 {
								emit(x.Pos(), "crypto/rsa.GenerateKey("+strconv.FormatInt(bits, 10)+")", "rsa-bits", []string{"RSA<2048"})
								refs[len(refs)-1].Weak = []string{"RSA<2048"}
							}
						}
					}
				}
			case *ast.BasicLit:
				if x.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(x.Value)
				if err != nil || len(s) > 64 || strings.ContainsAny(s, " \t\n") {
					return true // prose is not an identifier
				}
				if toks := literalTokens(s); len(toks) > 0 {
					emit(x.Pos(), strconv.Quote(s), "literal", toks)
				}
			}
			return true
		})
	}
	return refs, unm
}

// literalTokens: a space-free string that IS an algorithm identifier. Only
// shapes that are unambiguous count (JWT names, TLS suite names, x509/OID-ish
// names with an algorithm word as a whole segment), so path fragments and
// flags do not produce rows.
var literalShape = regexp.MustCompile(`^(?i)(TLS_[A-Z0-9_]+|(HS|RS|ES|PS)(256|384|512)|EdDSA|((S?CRAM-)?MD5|(S?CRAM-)?SHA-?1|(S?CRAM-)?SHA-?(224|256|384|512)|SHA3-?(224|256|384|512)|RC4|NTLM|3DES|DES|AES|HMAC|RSA|ECDSA|ECDH|ECB|CBC)([-_A-Za-z0-9]*))$`)

func literalTokens(s string) []string {
	if !literalShape.MatchString(s) {
		return nil
	}
	if strings.HasPrefix(s, "TLS_") {
		return tlsSuite(s)
	}
	return Canon(s)
}

func recvName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvName(t.X)
	case *ast.IndexExpr:
		return recvName(t.X)
	case *ast.Ident:
		return t.Name
	}
	return "?"
}
