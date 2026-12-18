package libconformance

import (
	"crypto/x509"
	"testing"

	"github.com/digitorus/pkcs7"
)

// FuzzPKCS7VerifyWithOptsCost is the COST oracle of (*PKCS7).VerifyWithOpts (the call
// internal/notary/notary.go makes on TSA-reply bytes). FuzzPKCS7VerifyWithOpts judges crashes,
// hangs and a chain-trust differential; nothing judged what a verification costs. See
// pkcs7_cost_common_test.go for the two oracles (growth over scaled variants; calibrated
// resource vector).
//
// Input: (content, extra certificates, extra signed attributes). A well-formed token signed by
// the verify harness leaf is built from the library's own producer with the content repeated,
// N extra certificates in the certificate bag and N extra signed attributes; the measured call
// is pkcs7.Parse + VerifyWithOpts(chain to the harness root, fixed time), the accept path
// (TestPKCS7CostFixturesAccept proves every scaled token really verifies, so the cost measured
// is a successful verification and not an early reject).
//
// Classes covered: allocation and process-CPU growth in content length, certificate count and
// signed-attribute count (shape); absolute allocation/malloc ceiling, files, dials, network
// bytes, leaked goroutines (vector).
//
// Classes NOT covered: cost of a hostile ASN.1 shape (tokens here are well-formed; Parse
// targets own that), chain-building cost on adversarial intermediates (the extra certificates
// are unrelated self-signed certs, not a path-building graph), RSA/DSA signer cost (the
// signer is ECDSA P-256), detached-content verification (Verify is attached), and the parse
// share of the cost (Parse runs inside the measured call; the two cannot be separated through
// the []byte-in oracle API).

const (
	pkcs7VerifyCostBudgetPath = "testdata/resguard-pkcs7-verifywithopts-cost.json"
	pkcs7VerifyCostMinUnit    = 16 << 10
)

func pkcs7VerifyCostOp(tb testing.TB) pkcs7CostOp {
	tb.Helper()
	pki := pkcs7CostVerifyPKI(tb)
	opts := x509.VerifyOptions{Roots: pki.roots, CurrentTime: verifyFuzzFixedTime}
	return pkcs7CostOp{
		name:       "PKCS7VerifyWithOptsCost",
		budgetPath: pkcs7VerifyCostBudgetPath,
		minUnit:    pkcs7VerifyCostMinUnit,
		maxCount:   pkcs7CostMaxCount,
		timeDiv:    8,
		prepare: func(tb testing.TB, s pkcs7CostSpec) []byte {
			tb.Helper()
			sd, err := pkcs7.NewSignedData(s.content)
			if err != nil {
				tb.Fatalf("NewSignedData: %v", err)
			}
			cfg := pkcs7.SignerInfoConfig{ExtraSignedAttributes: pkcs7CostAttrs(s.attrs)}
			if err := sd.AddSignerChain(pki.leaf, pki.leafKey, nil, cfg); err != nil {
				tb.Fatalf("AddSignerChain: %v", err)
			}
			for _, c := range pkcs7CostExtraCerts(tb, s.certs) {
				sd.AddCertificate(c)
			}
			out, err := sd.Finish()
			if err != nil {
				tb.Fatalf("Finish: %v", err)
			}
			return out
		},
		run: func(token []byte) {
			if p7, err := pkcs7.Parse(token); err == nil {
				_ = p7.VerifyWithOpts(opts)
			}
		},
	}
}

func FuzzPKCS7VerifyWithOptsCost(f *testing.F) {
	op := pkcs7VerifyCostOp(f)
	addPKCS7CostSeeds(f, []byte("pkcs7-verify-cost-seed-content"))
	b := loadPKCS7CostBudget(f, op)
	env := newPKCS7CostEnv(f)
	op.run(op.prepare(f, pkcs7CostSpec{content: []byte("warm")})) // cold-process warm-up, unmetered
	f.Fuzz(func(t *testing.T, content []byte, certs, attrs uint8) {
		pkcs7CostFuzzBody(t, op, env, b, clampPKCS7CostSpec(content, certs, attrs, op.maxCount))
	})
}

func TestPKCS7CostFixturesAccept_VerifyWithOpts(t *testing.T) {
	op := pkcs7VerifyCostOp(t)
	pki := pkcs7CostVerifyPKI(t)
	for _, f := range []int{1, 2, 4, 8} {
		for _, s := range []pkcs7CostSpec{{content: []byte("x")}, {content: []byte("x"), certs: 4, attrs: 4}} {
			tok := op.prepare(t, op.scaled(s, f))
			p7, err := pkcs7.Parse(tok)
			if err != nil {
				t.Fatalf("factor %d: Parse: %v", f, err)
			}
			if err := p7.VerifyWithOpts(x509.VerifyOptions{Roots: pki.roots, CurrentTime: verifyFuzzFixedTime}); err != nil {
				t.Fatalf("factor %d certs=%d attrs=%d: the scaled token does not verify, so the cost measured is a reject path: %v", f, s.certs, s.attrs, err)
			}
		}
	}
}

func TestCalibrate_PKCS7VerifyWithOptsCost(t *testing.T) {
	runPKCS7CostCalibrate(t, pkcs7VerifyCostOp(t))
}

func TestPositiveControl_PKCS7VerifyWithOptsCost(t *testing.T) {
	runPKCS7CostPositiveControls(t, pkcs7VerifyCostOp(t))
}

func TestRealLibraryQuiet_PKCS7VerifyWithOptsCost(t *testing.T) {
	runPKCS7CostQuiet(t, pkcs7VerifyCostOp(t))
}

func TestPositiveControlCount_PKCS7VerifyWithOptsCost(t *testing.T) {
	runPKCS7CostCountPositiveControl(t, pkcs7VerifyCostOp(t))
}
