package cmd

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// FuzzEncryptedExportEnvelope: the `secret export --format encrypted-json` file is an
// artifact another machine produced and the operator carries across an air gap, then feeds
// to `secret import --decrypt-with`. The oracle is the fail-closed one the backup targets
// use: a hostile or damaged envelope is either refused with an error (and nothing is
// imported), or it yields exactly the plaintext of a GENUINE envelope encrypted to this
// key. Mutation program (bytes -> ops on the decoded fields of a pristine envelope):
// bit flip, truncate, extend, empty, splice a field from a second genuine envelope
// (replay / cross-splice), non-base64 text, JSON type swap, URL-safe or unpadded base64,
// delete, nonce of another length, duplicate member name, whole-file truncation, wrong
// recipient key. Non-empty `raw` bypasses the program and is read as the file itself.
//
// Oracles: (O1) decryptExport never panics, apart from the triaged class below;
// (O5) success => plaintext equals one of the two genuine plaintexts, and never under the
// wrong key; (O6) the pristine envelope decrypts to its plaintext; (O7) neither the error
// text nor the import refusal repeats a secret value; and the import gate holds: for any
// input collectImportEntries recognises as an envelope it must not return entries without
// --decrypt-with, and decryptExport success implies the gate recognises the file as an
// envelope (so an import never parses an envelope as a flat secrets file).
//
// Does NOT verify: that `algorithm`, `format` casing or any other unauthenticated header
// field is bound to the ciphertext (it is not: a header change that leaves the three
// base64 fields intact still decrypts, and that is accepted here because the plaintext is
// unchanged); authenticity of the sender (anyone holding the PUBLIC key can build a valid
// envelope, by design of RSA-OAEP + AES-GCM without a signature); the import API calls.
func FuzzEncryptedExportEnvelope(f *testing.F) {
	fx := newEnvelopeFixture(f)

	// pristine control (O6), outside the fuzz loop so a broken fixture fails loudly
	got, err := decryptExport(fx.envA, fx.privPath)
	if err != nil || !bytes.Equal(got, fx.plainA) {
		f.Fatalf("liveness: pristine envelope did not decrypt to its plaintext: err=%v", err)
	}

	f.Add([]byte{}, []byte{})
	f.Add([]byte{0, 0, 0}, []byte{})         // bit flip, field 0
	f.Add([]byte{4, 1, 0}, []byte{})         // truncate field 4 (ciphertext)
	f.Add([]byte{3, 9, 5}, []byte{})         // nonce of another length (see Known)
	f.Add([]byte{4, 4, 0}, []byte{})         // splice ciphertext from envelope B
	f.Add([]byte{2, 3, 0}, []byte{})         // empty encrypted_key
	f.Add([]byte{1, 8, 0}, []byte{})         // delete algorithm (header only: still decrypts)
	f.Add([]byte{0, 10, 0}, []byte{})        // duplicate member name
	f.Add([]byte{0, 11, 7}, []byte{})        // whole-file truncation
	f.Add([]byte{0, 12, 0}, []byte{})        // wrong recipient key
	f.Add([]byte{}, []byte(`{"format":""}`)) // raw
	f.Add([]byte{}, []byte("\xef\xbb\xbf"+string(fx.envA)))
	f.Add([]byte{}, fx.envB)

	f.Fuzz(func(t *testing.T, prog, raw []byte) {
		file := raw
		wrongKey := false
		if len(raw) == 0 {
			file, wrongKey = fx.mutate(t, prog)
		}
		priv := fx.privPath
		if wrongKey {
			priv = fx.wrongPrivPath
		}

		plain, panicked, derr := safeDecrypt(file, priv)
		if panicked != "" {
			if strings.Contains(panicked, knownEnvelopePanicNonce) {
				t.Logf("FUZZ-KNOWN[envelope-nonce-length-panic] %s", panicked)
				return
			}
			t.Fatalf("O1 decryptExport panicked on a %d-byte file (prog=%x): %s", len(file), prog, panicked)
		}
		if derr == nil {
			if wrongKey {
				t.Fatalf("O5 decrypted under the WRONG recipient key (prog=%x)", prog)
			}
			if !bytes.Equal(plain, fx.plainA) && !bytes.Equal(plain, fx.plainB) {
				t.Fatalf("O5 accepted an envelope but returned plaintext that is neither genuine one (%d bytes, prog=%x)", len(plain), prog)
			}
			if !isEncryptedExportEnvelope(file) {
				t.Fatalf("gate: decryptExport accepted a file isEncryptedExportEnvelope does not recognise (prog=%x): import would parse it as a flat secrets file", prog)
			}
		} else if strings.Contains(derr.Error(), envelopeCanary) {
			t.Fatalf("O7 error text repeats a secret value: %v", derr)
		}

		// import gate: no --decrypt-with => an envelope is refused and yields no entries.
		if isEncryptedExportEnvelope(file) {
			entries, gerr := fx.collect(t, file, "")
			if gerr == nil || len(entries) != 0 {
				t.Fatalf("gate: envelope imported without --decrypt-with: entries=%d err=%v", len(entries), gerr)
			}
			if strings.Contains(gerr.Error(), envelopeCanary) {
				t.Fatalf("O7 refusal repeats a secret value: %v", gerr)
			}
		}
	})
}

// knownEnvelopePanicNonce is the message of the triaged panic: cipher.AEAD.Open panics
// (it does not return an error) when the nonce is not NonceSize bytes, and decryptExport
// passes the envelope's decoded nonce through unchecked
// (cli/cmd/secret_export_encrypt.go: gcm.Open(nil, nonce, ...)).
const knownEnvelopePanicNonce = "incorrect nonce length given to GCM"

const envelopeCanary = "kx-envelope-canary-7f3a91"

// TestKnownEnvelopeNonceLengthPanic is the reproducer for the entry above. It goes red when
// decryptExport is fixed to refuse a wrong-length nonce; then delete the Known handling in
// FuzzEncryptedExportEnvelope and this test.
func TestKnownEnvelopeNonceLengthPanic(t *testing.T) {
	fx := newEnvelopeFixture(t)
	var env map[string]any
	if err := json.Unmarshal(fx.envA, &env); err != nil {
		t.Fatal(err)
	}
	env["nonce"] = base64.StdEncoding.EncodeToString([]byte("short"))
	file, _ := json.Marshal(env)
	_, panicked, err := safeDecrypt(file, fx.privPath)
	if !strings.Contains(panicked, knownEnvelopePanicNonce) {
		t.Fatalf("known finding no longer reproduces (panic=%q err=%v): the nonce check was fixed, remove the Known entry", panicked, err)
	}
}

// TestEnvelopeDirectedTamperRefused is the deterministic floor under the fuzz target:
// one directed tamper per authenticated field, each must be refused with no plaintext,
// and the wrong recipient key must be refused. The fuzz oracles are only as good as a
// refusal that is really produced, so this also pins that the pristine control passes.
func TestEnvelopeDirectedTamperRefused(t *testing.T) {
	fx := newEnvelopeFixture(t)
	if _, p, err := safeDecrypt(fx.envA, fx.privPath); p != "" || err != nil {
		t.Fatalf("control failed: panic=%q err=%v", p, err)
	}
	cases := map[string][]byte{
		"flip ciphertext bit":       {4, 0, 0},
		"truncate ciphertext":       {4, 1, 3},
		"extend ciphertext":         {4, 2, 3},
		"empty ciphertext":          {4, 3, 0},
		"splice ciphertext from B":  {4, 4, 0},
		"flip nonce bit":            {3, 0, 0},
		"splice nonce from B":       {3, 4, 0},
		"flip wrapped key bit":      {2, 0, 5},
		"splice wrapped key from B": {2, 4, 0},
		"empty wrapped key":         {2, 3, 0},
		"non-base64 ciphertext":     {4, 5, 0},
		"delete ciphertext":         {4, 8, 0},
		"wrong format":              {0, 3, 0},
		"whole-file truncation":     {0, 11, 40},
		"wrong recipient key":       {0, 12, 0},
	}
	for name, prog := range cases {
		t.Run(name, func(t *testing.T) {
			file, wrong := fx.mutate(t, prog)
			priv := fx.privPath
			if wrong {
				priv = fx.wrongPrivPath
			}
			plain, p, err := safeDecrypt(file, priv)
			if p != "" {
				t.Fatalf("panicked: %s", p)
			}
			if err == nil || plain != nil {
				t.Fatalf("tampered envelope accepted (%d plaintext bytes)", len(plain))
			}
			if strings.Contains(err.Error(), envelopeCanary) {
				t.Fatalf("error repeats a secret value: %v", err)
			}
		})
	}
}

type envelopeFixture struct {
	privPath, wrongPrivPath string
	envA, envB              []byte
	plainA, plainB          []byte
	dir                     string
}

var (
	envKeysOnce sync.Once
	envKeyA     *rsa.PrivateKey
	envKeyB     *rsa.PrivateKey
	envKeysErr  error
)

func newEnvelopeFixture(tb testing.TB) *envelopeFixture {
	tb.Helper()
	envKeysOnce.Do(func() {
		envKeyA, envKeysErr = rsa.GenerateKey(rand.Reader, 2048)
		if envKeysErr == nil {
			envKeyB, envKeysErr = rsa.GenerateKey(rand.Reader, 2048)
		}
	})
	if envKeysErr != nil {
		tb.Fatalf("generate fixture key: %v", envKeysErr)
	}
	dir := tb.TempDir()
	write := func(name, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			tb.Fatal(err)
		}
		return p
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&envKeyA.PublicKey)
	if err != nil {
		tb.Fatal(err)
	}
	fx := &envelopeFixture{dir: dir}
	pubPath := write("pub.pem", "PUBLIC KEY", pubDER)
	fx.privPath = write("priv.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(envKeyA))
	fx.wrongPrivPath = write("wrong.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(envKeyB))

	fx.plainA = []byte(fmt.Sprintf("{\n  \"DB_PASSWORD\": %q,\n  \"API_TOKEN\": \"synthetic-a\"\n}\n", envelopeCanary))
	fx.plainB = []byte("{\n  \"OTHER\": \"synthetic-b\"\n}\n")
	if fx.envA, err = encryptExport(fx.plainA, pubPath); err != nil {
		tb.Fatal(err)
	}
	if fx.envB, err = encryptExport(fx.plainB, pubPath); err != nil {
		tb.Fatal(err)
	}
	return fx
}

var envelopeFields = []string{"format", "algorithm", "encrypted_key", "nonce", "ciphertext"}

// mutate applies the program to envelope A and returns the file bytes plus whether the
// wrong recipient key must be used.
func (fx *envelopeFixture) mutate(t *testing.T, prog []byte) (file []byte, wrongKey bool) {
	var a, b map[string]any
	if err := json.Unmarshal(fx.envA, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(fx.envB, &b); err != nil {
		t.Fatal(err)
	}
	var dupKey, dupVal string
	truncateTo := -1
	for i := 0; i+2 < len(prog) && i < 9; i += 3 {
		field := envelopeFields[int(prog[i])%len(envelopeFields)]
		kind, arg := prog[i+1]%13, int(prog[i+2])
		cur, _ := a[field].(string)
		dec, derr := base64.StdEncoding.DecodeString(cur)
		set := func(raw []byte) { a[field] = base64.StdEncoding.EncodeToString(raw) }
		switch kind {
		case 0:
			if derr == nil && len(dec) > 0 {
				dec[arg%len(dec)] ^= 1 << (arg % 8)
				set(dec)
			} else {
				a[field] = cur + "A"
			}
		case 1:
			if derr == nil && len(dec) > 0 {
				set(dec[:arg%len(dec)])
			} else if len(cur) > 0 {
				a[field] = cur[:arg%len(cur)]
			}
		case 2:
			set(append(dec, bytes.Repeat([]byte{byte(arg)}, 1+arg%17)...))
		case 3:
			a[field] = ""
		case 4:
			a[field] = b[field]
		case 5:
			a[field] = "!!not base64!!"
		case 6:
			a[field] = []any{nil, float64(arg)}[arg%2]
		case 7:
			if derr == nil {
				a[field] = strings.TrimRight(base64.URLEncoding.EncodeToString(dec), "=")
			}
		case 8:
			delete(a, field)
		case 9:
			a["nonce"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, arg%33))
		case 10:
			dupKey, dupVal = field, fmt.Sprint(b[field])
		case 11:
			truncateTo = arg
		case 12:
			wrongKey = true
		}
	}
	file, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if dupKey != "" {
		// a second member of the same name, appended before the closing brace
		if i := bytes.LastIndexByte(file, '}'); i > 0 {
			file = append(append(append([]byte{}, file[:i]...), []byte(fmt.Sprintf(",\n  %q: %q\n", dupKey, dupVal))...), file[i:]...)
		}
	}
	if truncateTo >= 0 && len(file) > 0 {
		file = file[:truncateTo%len(file)]
	}
	return file, wrongKey
}

// collect runs the real import gate (collectImportEntries) on the file with the
// given --decrypt-with, restoring the package globals afterwards.
func (fx *envelopeFixture) collect(t *testing.T, file []byte, decryptWith string) ([]secretEntry, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "in.json")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Skipf("could not write fixture: %v", err)
	}
	oldFile, oldWith, oldFmt := importFile, importDecryptWith, importFormat
	defer func() { importFile, importDecryptWith, importFormat = oldFile, oldWith, oldFmt }()
	importFile, importDecryptWith, importFormat = path, decryptWith, "json"
	return collectImportEntries()
}

// safeDecrypt runs decryptExport and reports a panic as text instead of crashing.
func safeDecrypt(file []byte, privPath string) (plain []byte, panicked string, err error) {
	defer func() {
		if r := recover(); r != nil {
			panicked = fmt.Sprint(r)
		}
	}()
	plain, err = decryptExport(file, privPath)
	return plain, "", err
}
