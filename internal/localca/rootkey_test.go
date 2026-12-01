package localca

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

const testPass = "correct horse battery staple"

func fixedClock(t time.Time) Clock { return func() time.Time { return t } }

func testOpts(names []string) VerifyOptions {
	return VerifyOptions{Names: names, Now: fixedClock(testNow)}
}

func newTestRoot(t *testing.T, names []string) *RootKey {
	t.Helper()
	r, err := NewRoot(names, 0, testOpts(names))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// keyBytes is the 32-byte big-endian private scalar, for "is it in there" scans.
func keyBytes(r *RootKey) []byte { return append([]byte(nil), r.scalar...) }

func TestParseRootKeyMode(t *testing.T) {
	var zero RootKeyMode
	if zero != RootKeyExport {
		t.Fatal("the zero RootKeyMode must be export: an absent setting is never discard")
	}
	for in, want := range map[string]RootKeyMode{"": RootKeyExport, "export": RootKeyExport, "discard": RootKeyDiscard} {
		got, err := ParseRootKeyMode(in)
		if err != nil || got != want {
			t.Errorf("ParseRootKeyMode(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"Discard", "EXPORT", "none", "keep", " discard"} {
		if _, err := ParseRootKeyMode(bad); err == nil {
			t.Errorf("ParseRootKeyMode(%q) must fail", bad)
		}
	}
	if RootKeyExport.String() != "export" || RootKeyDiscard.String() != "discard" {
		t.Error("String() must give the config spelling")
	}
}

func TestRootKeyExport_RoundTripAndPassphrase(t *testing.T) {
	r := newTestRoot(t, labNames)
	blob, err := r.ExportEncrypted([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRootKeyExport(blob, []byte(testPass), r.certDER); err != nil {
		t.Fatalf("read-back with the right passphrase: %v", err)
	}
	for name, pass := range map[string]string{
		"wrong passphrase":                 "another long passphrase!",
		"same passphrase, different case":  strings.ToUpper(testPass),
		"passphrase with a trailing space": testPass + " ",
	} {
		if err := VerifyRootKeyExport(blob, []byte(pass), r.certDER); !IsProblem(err, ProblemPassphraseWrong) {
			t.Errorf("%s: error = %v, want passphrase-wrong", name, err)
		}
	}
	if err := VerifyRootKeyExport(blob, []byte("short"), r.certDER); !IsProblem(err, ProblemPassphraseTooShort) {
		t.Errorf("short passphrase on open: %v", err)
	}
	if _, err := r.ExportEncrypted([]byte("short")); !IsProblem(err, ProblemPassphraseTooShort) {
		t.Errorf("short passphrase on export: %v", err)
	}
	if _, err := r.ExportEncrypted(nil); !IsProblem(err, ProblemPassphraseTooShort) {
		t.Errorf("empty passphrase on export: %v", err)
	}
}

func TestRootKeyExport_BlobHoldsNoPlaintextKey(t *testing.T) {
	r := newTestRoot(t, labNames)
	blob, err := r.ExportEncrypted([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, keyBytes(r)) {
		t.Fatal("the private scalar appears in the export blob in the clear")
	}
	key, err := r.signer()
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	if bytes.Contains(blob, der) || bytes.Contains(blob, der[:24]) {
		t.Fatal("the PKCS#8 encoding (or its header) appears in the export blob")
	}
	if strings.Contains(string(blob), "PRIVATE KEY") {
		t.Fatal("the export must not look like a plain private key PEM")
	}
	if !strings.HasPrefix(string(blob), "-----BEGIN KEYORIX ENCRYPTED ROOT KEY-----") {
		t.Fatalf("unexpected armor: %.60s", blob)
	}
	again, _ := r.ExportEncrypted([]byte(testPass))
	if bytes.Equal(blob, again) {
		t.Fatal("two exports of the same key must differ (random salt and nonce)")
	}
}

// rewrite decodes the export, lets f change the binary body, and re-armors it.
func rewrite(t *testing.T, blob []byte, f func([]byte) []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(blob)
	if b == nil {
		t.Fatal("not PEM")
	}
	return pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: f(append([]byte(nil), b.Bytes...))})
}

func TestRootKeyExport_Tampering(t *testing.T) {
	r := newTestRoot(t, labNames)
	blob, err := r.ExportEncrypted([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte(testPass)
	cases := []struct {
		name string
		blob []byte
		want Problem
	}{
		{"flipped ciphertext byte", rewrite(t, blob, func(b []byte) []byte { b[len(b)-20] ^= 1; return b }), ProblemPassphraseWrong},
		{"flipped tag byte", rewrite(t, blob, func(b []byte) []byte { b[len(b)-1] ^= 1; return b }), ProblemPassphraseWrong},
		{"flipped salt byte", rewrite(t, blob, func(b []byte) []byte { b[12] ^= 1; return b }), ProblemPassphraseWrong},
		{"flipped nonce byte", rewrite(t, blob, func(b []byte) []byte { b[10+saltLen] ^= 1; return b }), ProblemPassphraseWrong},
		{"truncated body", rewrite(t, blob, func(b []byte) []byte { return b[:len(b)-5] }), ProblemPassphraseWrong},
		{"body cut inside the header", rewrite(t, blob, func(b []byte) []byte { return b[:headerLen-2] }), ProblemExportMalformed},
		{"bad magic", rewrite(t, blob, func(b []byte) []byte { b[0] = 'X'; return b }), ProblemExportMalformed},
		{"unknown version", rewrite(t, blob, func(b []byte) []byte { b[4] = 9; return b }), ProblemExportMalformed},
		{"unknown kdf", rewrite(t, blob, func(b []byte) []byte { b[5] = 9; return b }), ProblemExportMalformed},
		{"iterations lowered", rewrite(t, blob, func(b []byte) []byte { binary.BigEndian.PutUint32(b[6:10], 1000); return b }), ProblemExportMalformed},
		{"iterations raised to a DoS value", rewrite(t, blob, func(b []byte) []byte { binary.BigEndian.PutUint32(b[6:10], 4_000_000_000); return b }), ProblemExportMalformed},
		{"iterations changed within range", rewrite(t, blob, func(b []byte) []byte { binary.BigEndian.PutUint32(b[6:10], ExportKDFIterations+1); return b }), ProblemPassphraseWrong},
		{"not PEM", []byte("hello"), ProblemExportMalformed},
		{"empty", nil, ProblemExportMalformed},
		{"wrong PEM type", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}), ProblemExportMalformed},
		{"trailing data", append(append([]byte(nil), blob...), []byte("junk")...), ProblemExportMalformed},
		{"armor header added", func() []byte {
			b, _ := pem.Decode(blob)
			return pem.EncodeToMemory(&pem.Block{Type: b.Type, Headers: map[string]string{"X": "y"}, Bytes: b.Bytes})
		}(), ProblemExportMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyRootKeyExport(tc.blob, pass, r.certDER)
			if !IsProblem(err, tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRootKeyExport_OtherRootIsAMismatch(t *testing.T) {
	a, b := newTestRoot(t, labNames), newTestRoot(t, labNames)
	blob, err := a.ExportEncrypted([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRootKeyExport(blob, []byte(testPass), b.certDER); !IsProblem(err, ProblemRootKeyMismatch) {
		t.Fatalf("error = %v, want root-key-mismatch", err)
	}
	if err := VerifyRootKeyExport(blob, []byte(testPass), []byte("junk")); !IsProblem(err, ProblemMalformedCert) {
		t.Fatalf("error = %v, want certificate-malformed", err)
	}
}

func TestNewRoot_Refusals(t *testing.T) {
	if _, err := NewRoot(nil, 0, testOpts(nil)); !IsProblem(err, ProblemNamesEmpty) {
		t.Errorf("no names: %v", err)
	}
	implausible := VerifyOptions{Names: labNames, Now: fixedClock(time.Unix(1, 0))}
	if _, err := NewRoot(labNames, 0, implausible); !IsProblem(err, ProblemClockImplausible) {
		t.Errorf("implausible clock: %v", err)
	}
	if _, err := NewRoot(labNames, -time.Hour, testOpts(labNames)); !IsProblem(err, ProblemLifetimeInvalid) {
		t.Errorf("negative lifetime: %v", err)
	}
}

func TestSignIssuerAndZero_WipesTheRootKey(t *testing.T) {
	r := newTestRoot(t, labNames)
	scalar := r.scalar // shares the backing array with the key held by the root
	if len(scalar) != 32 || bytes.Equal(scalar, make([]byte, 32)) {
		t.Fatal("test premise: a 32-byte non-zero scalar")
	}
	issuerKey := genKey(t)
	der, err := r.SignIssuerAndZero(&issuerKey.PublicKey, testOpts(labNames))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Zeroed() {
		t.Fatal("the root key must be wiped after signing")
	}
	if !bytes.Equal(scalar, make([]byte, 32)) {
		t.Fatal("the private scalar buffer was not overwritten with zeros")
	}
	// The issuer it signed is good.
	if err := VerifyIssuer(der, r.certDER, testOpts(labNames)); err != nil {
		t.Fatalf("issuer signed by SignIssuerAndZero: %v", err)
	}
	// And the wiped root can do nothing more.
	if _, err := r.ExportEncrypted([]byte(testPass)); !IsProblem(err, ProblemRootKeyGone) {
		t.Errorf("export after wipe: %v", err)
	}
	if _, err := r.SignIssuerAndZero(&issuerKey.PublicKey, testOpts(labNames)); !IsProblem(err, ProblemRootKeyGone) {
		t.Errorf("second signing after wipe: %v", err)
	}
}

func TestSignIssuerAndZero_WipesEvenOnFailure(t *testing.T) {
	issuerKey := genKey(t)
	cases := []struct {
		name string
		opts VerifyOptions
		want Problem
	}{
		{"implausible clock", VerifyOptions{Names: labNames, Now: fixedClock(time.Unix(1, 0))}, ProblemClockImplausible},
		{"no names", testOpts(nil), ProblemNamesEmpty},
		{"names the root does not permit", testOpts([]string{"other.lab.example"}), ProblemNameOutsideCA},
		{"root expired", testOpts(labNames), ProblemExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRoot(t, labNames)
			if tc.want == ProblemExpired {
				tc.opts.Now = fixedClock(testNow.Add(DefaultCALifetime + time.Hour))
			}
			if _, err := r.SignIssuerAndZero(&issuerKey.PublicKey, tc.opts); !IsProblem(err, tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if !r.Zeroed() {
				t.Fatal("the root key must be wiped even when signing fails")
			}
		})
	}
}

// ADR-126 2.3: re-issuing the issuer from the exported root keeps the root, so
// no client has to re-trust.
func TestReissueIssuerFromExport_KeepsTheRoot(t *testing.T) {
	r := newTestRoot(t, labNames)
	blob, err := r.ExportEncrypted([]byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	rootDER := r.CertDER()
	r.zero()

	later := testNow.Add(400 * 24 * time.Hour)
	opened, err := OpenRootKeyExport(blob, []byte(testPass), rootDER)
	if err != nil {
		t.Fatal(err)
	}
	newKey2 := genKey(t)
	o := VerifyOptions{Names: labNames, Now: fixedClock(later)}
	issuerDER, err := opened.SignIssuerAndZero(&newKey2.PublicKey, o)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := newIssuer(newKey2, issuerDER, rootDER, o)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	if got := iss.cert.NotAfter; !got.Equal(root.NotAfter) {
		t.Fatalf("re-issued issuer NotAfter = %s, want the root's %s", got, root.NotAfter)
	}
	leaf, err := iss.IssueLeaf(LeafParams{Clock: fixedClock(later)})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	inter := x509.NewCertPool()
	inter.AddCert(iss.cert)
	if _, err := leaf.cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: "keyorix.lab.example", CurrentTime: later}); err != nil {
		t.Fatalf("a leaf under the re-issued issuer must verify under the ORIGINAL root: %v", err)
	}
}
