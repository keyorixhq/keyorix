package localca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Source-level guards. They read this package's own non-test files with
// go/parser, so they fail when someone adds the leak, not when it is exercised.
//
// What they recognise (stated, so a reviewer can check the list rather than
// trust it): imports; calls spelled fmt.Print*, fmt.Fprint*, log.*, slog.*,
// os.*, or the print/println builtins; exported functions, methods and struct
// fields whose written type mentions []byte, string, any, interface{}, ecdsa.,
// crypto., big.Int or tls.Certificate. A key handed out through a type alias or
// a return type spelled some other way would not be seen here; the behavioural
// test below is the second line.
// ---------------------------------------------------------------------------

func packageFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", n), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files[n] = f
	}
	if len(files) < 6 {
		t.Fatalf("found only %d source files: wrong directory?", len(files))
	}
	return files
}

// The package does no I/O and has no logger: its imports are an allowlist.
var allowedImports = map[string]bool{
	"bytes": true, "crypto/aes": true, "crypto/cipher": true, "crypto/ecdsa": true, "crypto/elliptic": true,
	"crypto/pbkdf2": true, "crypto/rand": true, "crypto/sha256": true, "crypto/tls": true, "crypto/x509": true,
	"crypto/x509/pkix": true, "encoding/binary": true, "encoding/hex": true, "encoding/pem": true,
	"errors": true, "fmt": true, "math/big": true, "net": true, "net/netip": true, "slices": true, "strings": true, "time": true,
	"github.com/keyorixhq/keyorix/internal/clockcheck": true,
}

func TestSource_NoIOAndNoLogging(t *testing.T) {
	for name, f := range packageFiles(t) {
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if !allowedImports[p] {
				t.Errorf("%s imports %q: localca is pure (no file, network, database or logging imports); extend the allowlist only with a reason", name, p)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				if fn.Name == "print" || fn.Name == "println" {
					t.Errorf("%s: builtin %s call", name, fn.Name)
				}
			case *ast.SelectorExpr:
				if x, ok := fn.X.(*ast.Ident); ok && x.Name == "fmt" &&
					(strings.HasPrefix(fn.Sel.Name, "Print") || strings.HasPrefix(fn.Sel.Name, "Fprint")) {
					t.Errorf("%s: fmt.%s writes output; the package must not print", name, fn.Sel.Name)
				}
			}
			return true
		})
	}
}

// Every exported function or method whose result could carry key bytes (or any
// bytes or text) is named here with the reason it is safe. A new one fails the
// test until someone adds it on purpose.
var allowedBytesResults = map[string]string{
	"Names.DNS":                 "public names",
	"Names.All":                 "public names",
	"Error.Error":               "plain-words detail, never key material",
	"RootKeyMode.String":        "config spelling",
	"Secret.String":             "redacted",
	"Secret.GoString":           "redacted",
	"Secret.MarshalText":        "redacted",
	"Secret.MarshalJSON":        "redacted",
	"Fingerprint":               "SHA-256 of a public certificate",
	"RootKey.CertDER":           "public root certificate",
	"RootKey.ExportEncrypted":   "AES-256-GCM under the passphrase: the one way a root key leaves",
	"RootKey.SignIssuerAndZero": "returns the public issuer certificate, then wipes the root key",
	"Issuer.CertDER":            "public issuer certificate",
	"Issuer.RootDER":            "public root certificate",
	"Issuer.Seal":               "encrypted by the caller's Sealer",
	"Leaf.ChainDER":             "public certificates",
	"Leaf.TLSCertificate":       "the leaf key in memory for the listener; the leaf key is generated per renewal and never persisted",
}

var flaggedTypes = []string{"[]byte", "string", "any", "interface{}", "ecdsa.", "crypto.", "big.Int", "tls.Certificate"}

func mentionsFlagged(expr ast.Expr) (string, bool) {
	var b strings.Builder
	ast.Inspect(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ArrayType:
			if id, ok := x.Elt.(*ast.Ident); ok && id.Name == "byte" {
				b.WriteString("[]byte ")
			}
		case *ast.Ident:
			b.WriteString(x.Name + " ")
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				b.WriteString(id.Name + "." + x.Sel.Name + " ")
			}
		case *ast.InterfaceType:
			b.WriteString("interface{} ")
		}
		return true
	})
	s := b.String()
	for _, f := range flaggedTypes {
		switch f {
		case "string", "any":
			if slices.Contains(strings.Fields(s), f) {
				return f, true
			}
		default:
			if strings.Contains(s, f) {
				return f, true
			}
		}
	}
	return "", false
}

func recvName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func TestExportedAPI_NeverReturnsAKeyOrUnlistedBytes(t *testing.T) {
	seen := map[string]bool{}
	for name, f := range packageFiles(t) {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || !fd.Name.IsExported() || fd.Type.Results == nil {
				continue
			}
			recv := recvName(fd)
			if recv != "" && !ast.IsExported(recv) {
				continue
			}
			key := fd.Name.Name
			if recv != "" {
				key = recv + "." + fd.Name.Name
			}
			for _, r := range fd.Type.Results.List {
				what, bad := mentionsFlagged(r.Type)
				if !bad {
					continue
				}
				if what != "[]byte" && what != "string" && key != "Leaf.TLSCertificate" {
					t.Errorf("%s: %s returns a %s: no exported function may return a key-bearing type", name, key, what)
					continue
				}
				if _, ok := allowedBytesResults[key]; !ok {
					t.Errorf("%s: exported %s returns bytes or text and is not on the allowlist: confirm it can never be a private key and list it with the reason", name, key)
				}
				seen[key] = true
			}
		}
	}
	// The allowlist must not rot: every entry names something that still exists.
	for key := range allowedBytesResults {
		if !seen[key] {
			t.Errorf("allowlist entry %q matches no exported function that returns bytes or text: remove it", key)
		}
	}
}

var allowedByteFields = map[string]bool{
	"NewCA.RootCertDER": true, "NewCA.IssuerCertDER": true, "NewCA.RootKeyExport": true, // public certs; encrypted export
	"Error.Detail": true, "Error.Names": true,
	"CAParams.Names": true, "CAParams.BuildDate": true,
	"VerifyOptions.Names": true, "VerifyOptions.BuildDate": true, "LeafParams.BuildDate": true,
	"Leaf.Serial": true, "Leaf.SANs": true, "Leaf.Fingerprint": true,
}

func TestExportedFields_NeverHoldAKeyOrUnlistedBytes(t *testing.T) {
	for name, f := range packageFiles(t) {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, s := range gd.Specs {
				ts, ok := s.(*ast.TypeSpec)
				if !ok || !ts.Name.IsExported() {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, fld := range st.Fields.List {
					for _, fn := range fld.Names {
						if !fn.IsExported() {
							continue
						}
						what, bad := mentionsFlagged(fld.Type)
						if !bad {
							continue
						}
						key := ts.Name.Name + "." + fn.Name
						if what != "[]byte" && what != "string" {
							t.Errorf("%s: exported field %s is a %s", name, key, what)
						} else if !allowedByteFields[key] {
							t.Errorf("%s: exported field %s holds bytes or text and is not on the allowlist", name, key)
						}
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Behavioural guard: run the whole lifecycle, collect everything the package
// hands out (return values, error text, fmt of its values, log output), and
// search it for any form of any private key and for the passphrase.
// ---------------------------------------------------------------------------

type secretSet struct {
	name    string
	needles [][]byte
}

// needlesFor lists every form of key worth searching for: the 32-byte scalar raw,
// in hex (both cases) and in base64, and the PKCS#8 encoding raw and in base64.
func needlesFor(t *testing.T, label string, key *ecdsa.PrivateKey) secretSet {
	t.Helper()
	raw, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := mustPKCS8(t, key)
	s := secretSet{name: label}
	s.needles = append(s.needles, raw,
		[]byte(hex.EncodeToString(raw)), []byte(strings.ToUpper(hex.EncodeToString(raw))),
		[]byte(base64.StdEncoding.EncodeToString(raw)), []byte(base64.RawURLEncoding.EncodeToString(raw)),
		pkcs8, []byte(base64.StdEncoding.EncodeToString(pkcs8)),
		// what fmt prints for a []byte under %v and %#v
		[]byte(fmt.Sprintf("%v", raw)), []byte(fmt.Sprintf("%#v", raw)))
	return s
}

func TestNoFunctionLogsOrReturnsAPrivateKeyUnencrypted(t *testing.T) {
	var logs bytes.Buffer
	oldW, oldFlags := log.Writer(), log.Flags()
	oldSlog := slog.Default()
	log.SetOutput(&logs)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer func() { log.SetOutput(oldW); log.SetFlags(oldFlags); slog.SetDefault(oldSlog) }()

	const pass = "very-secret-passphrase-9731"
	var outputs [][]byte
	add := func(parts ...any) {
		for _, p := range parts {
			switch v := p.(type) {
			case []byte:
				outputs = append(outputs, v)
			case [][]byte:
				outputs = append(outputs, v...)
			case string:
				outputs = append(outputs, []byte(v))
			case error:
				if v != nil {
					outputs = append(outputs, []byte(v.Error()), []byte(fmt.Sprintf("%v|%+v|%#v|%q", v, v, v, v)))
				}
			default:
				outputs = append(outputs, []byte(fmt.Sprintf("%v|%+v|%#v|%s|%d", p, p, p, p, p)))
			}
		}
	}

	// Lifecycle 1, step by step, so the root scalar is observable here.
	root := newTestRoot(t, labNames)
	rootKey, err := root.signer()
	if err != nil {
		t.Fatal(err)
	}
	rootSecret := needlesFor(t, "root key", rootKey)
	blob, err := root.ExportEncrypted([]byte(pass))
	add(blob, err, root, *root, root.CertDER())
	issuerKey := genKey(t)
	issuerDER, err := root.SignIssuerAndZero(&issuerKey.PublicKey, testOpts(labNames))
	add(issuerDER, err, root)

	// Lifecycle 2, through the public API.
	p := CAParams{Names: labNames, Mode: RootKeyExport, Passphrase: Secret(pass), Clock: fixedClock(testNow)}
	ca, err := CreateCA(p)
	if err != nil {
		t.Fatal(err)
	}
	add(p, &p, ca.RootCertDER, ca.IssuerCertDER, ca.RootKeyExport, ca, *ca, ca.Issuer, *ca.Issuer, ca.Issuer.CertDER(), ca.Issuer.RootDER(), ca.Issuer.Names())
	issuerSecret := needlesFor(t, "issuer key", ca.Issuer.key)

	s := newGCMSealer(t)
	sealed, err := ca.Issuer.Seal(s, []byte("aad"))
	add(sealed, err)
	reopened, err := OpenIssuer(s, sealed, []byte("aad"), ca.IssuerCertDER, ca.RootCertDER, testOpts(labNames))
	add(err, reopened)

	leaf, err := ca.Issuer.IssueLeaf(LeafParams{Clock: fixedClock(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	leafSecret := needlesFor(t, "leaf key", leaf.key)
	add(leaf.ChainDER(), leaf, *leaf, leaf.Serial, leaf.SANs, leaf.Fingerprint)

	// Failure paths: their text must not contain keys or the passphrase either.
	_, e1 := OpenRootKeyExport(blob, []byte("wrong passphrase value"), ca.RootCertDER)
	_, e2 := OpenRootKeyExport(blob, []byte(pass), ca.RootCertDER) // right passphrase, wrong root
	e3 := VerifyRootKeyExport([]byte("-----BEGIN KEYORIX ENCRYPTED ROOT KEY-----\nAAAA\n-----END KEYORIX ENCRYPTED ROOT KEY-----\n"), []byte(pass), ca.RootCertDER)
	_, e4 := CreateCA(CAParams{Names: labNames, Passphrase: Secret(pass[:5]), Clock: fixedClock(testNow)})
	_, e5 := OpenIssuer(failSealer{}, sealed, nil, ca.IssuerCertDER, ca.RootCertDER, testOpts(labNames))
	_, e6 := root.ExportEncrypted([]byte(pass))
	e7 := VerifyLeaf([][]byte{leaf.ChainDER()[0]}, ca.RootCertDER, testOpts(labNames))
	add(e1, e2, e3, e4, e5, e6, e7)

	add(logs.Bytes())

	secrets := []secretSet{rootSecret, issuerSecret, leafSecret}
	pw := secretSet{name: "passphrase", needles: [][]byte{[]byte(pass), []byte(hex.EncodeToString([]byte(pass))), []byte(base64.StdEncoding.EncodeToString([]byte(pass)))}}
	secrets = append(secrets, pw)

	for i, out := range outputs {
		if bytes.Contains(out, []byte("PRIVATE KEY")) {
			t.Errorf("output %d contains a PRIVATE KEY PEM marker: %.80q", i, out)
		}
		for _, sec := range secrets {
			for _, n := range sec.needles {
				if len(n) >= 8 && bytes.Contains(out, n) {
					t.Errorf("output %d contains the %s (%d-byte form)", i, sec.name, len(n))
				}
			}
		}
	}
	if logs.Len() != 0 {
		t.Errorf("the package wrote %d bytes to the log: %.200q", logs.Len(), logs.String())
	}
	if len(outputs) < 30 {
		t.Fatalf("test collected only %d outputs: the lifecycle did not run", len(outputs))
	}
}

func mustPKCS8(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSecret_RedactsUnderEveryFormat(t *testing.T) {
	s := Secret("my passphrase value")
	type holder struct{ P Secret }
	for _, got := range []string{
		fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x %d", s, s, s, s, s, s, s),
		fmt.Sprintf("%+v %#v", holder{s}, holder{s}), fmt.Sprintf("%v", &holder{s}),
		fmt.Sprintf("%v", map[string]Secret{"k": s}), fmt.Sprintf("%v", []Secret{s}),
	} {
		if strings.Contains(got, "passphrase") || strings.Contains(got, "my ") || strings.Contains(got, "6d792070") {
			t.Errorf("a format leaked the secret: %q", got)
		}
		if !strings.Contains(got, "[redacted]") {
			t.Errorf("a format printed no marker: %q", got)
		}
	}
	js, err := json.Marshal(holder{s})
	if err != nil || strings.Contains(string(js), "passphrase") || strings.Contains(string(js), "bXkg") {
		t.Errorf("json leaked: %s %v", js, err)
	}
	sl := &bytes.Buffer{}
	slog.New(slog.NewTextHandler(sl, nil)).Info("x", "p", s, "h", holder{s})
	slog.New(slog.NewJSONHandler(sl, nil)).Info("x", "p", s, "h", holder{s})
	if strings.Contains(sl.String(), "passphrase") || strings.Contains(sl.String(), "bXkg") {
		t.Errorf("slog leaked: %s", sl.String())
	}
}

// Sanity of the scanner itself: planted leaks are found. A scan nobody has seen
// fail is not a guard.
func TestLeakScannerFindsPlantedLeaks(t *testing.T) {
	k := genKey(t)
	sec := needlesFor(t, "planted", k)
	raw, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	planted := [][]byte{
		raw,
		[]byte("prefix " + hex.EncodeToString(raw) + " suffix"),
		mustPKCS8(t, k),
	}
	for i, p := range planted {
		found := false
		for _, n := range sec.needles {
			if bytes.Contains(p, n) {
				found = true
			}
		}
		if !found {
			t.Errorf("planted leak %d not found by the needles", i)
		}
	}
}
