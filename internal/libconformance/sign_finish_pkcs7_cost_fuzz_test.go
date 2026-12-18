package libconformance

import (
	"crypto/x509"
	"testing"

	"github.com/digitorus/pkcs7"
)

// FuzzPKCS7SignedDataFinishCost is the COST oracle of (*SignedData).Finish and the signing
// pipeline in front of it. See pkcs7_cost_common_test.go for the two oracles.
//
// Input: (content, extra certificates, extra signed attributes). The measured call is
// NewSignedData(content) + AddSignerChain(leaf, key, nil, cfg with N extra signed attributes) +
// AddCertificate x N + Finish. Finish alone cannot be isolated: the boundedwork API measures one
// func([]byte), so the whole composite is the unit, and the constant ECDSA signature only raises
// the floor. TestPKCS7CostFixturesAccept_SignedDataFinish proves every scaled token verifies
// against the harness root (the success path is measured).
//
// Classes covered: allocation and CPU growth in content length, certificate count and
// attribute count (shape); absolute alloc/malloc ceiling, files, dials, network bytes, leaked
// goroutines (vector).
//
// Classes NOT covered: RSA/PSS signers, detached signatures, unauthenticated attributes,
// RemoveAuthenticatedAttributes, multiple signers, a certificate chain longer than the leaf
// (AddSignerChain parents), and the random nonce of ECDSA (the cost does not depend on it).
const (
	pkcs7FinishCostBudgetPath = "testdata/resguard-pkcs7-finish-cost.json"
	pkcs7FinishCostMinUnit    = 64 << 10
)

func pkcs7FinishCostOp(tb testing.TB) pkcs7CostOp {
	tb.Helper()
	pki := pkcs7CostVerifyPKI(tb)
	return pkcs7CostOp{
		name:       "PKCS7SignedDataFinishCost",
		budgetPath: pkcs7FinishCostBudgetPath,
		minUnit:    pkcs7FinishCostMinUnit,
		maxCount:   pkcs7CostMaxCount,
		timeDiv:    32,
		prepare: func(tb testing.TB, s pkcs7CostSpec) []byte {
			tb.Helper()
			pkcs7CostExtraCerts(tb, s.certs) // build the extra certificates outside the measured call
			return s.encode()
		},
		run: func(in []byte) {
			s := decodePKCS7CostSpec(in)
			_ = pkcs7CostSign(pki, s)
		},
	}
}

// pkcs7CostSign is the measured body; it returns nil on any error.
func pkcs7CostSign(pki *verifyFuzzPKI, s pkcs7CostSpec) []byte {
	sd, err := pkcs7.NewSignedData(s.content)
	if err != nil {
		return nil
	}
	cfg := pkcs7.SignerInfoConfig{ExtraSignedAttributes: pkcs7CostAttrs(s.attrs)}
	if err := sd.AddSignerChain(pki.leaf, pki.leafKey, nil, cfg); err != nil {
		return nil
	}
	pkcs7CostCertMu.Lock()
	extra := pkcs7CostExtraCert[:s.certs]
	pkcs7CostCertMu.Unlock()
	for _, c := range extra {
		sd.AddCertificate(c)
	}
	out, err := sd.Finish()
	if err != nil {
		return nil
	}
	return out
}

func FuzzPKCS7SignedDataFinishCost(f *testing.F) {
	op := pkcs7FinishCostOp(f)
	addPKCS7CostSeeds(f, []byte("pkcs7-finish-cost-seed-content"))
	b := loadPKCS7CostBudget(f, op)
	env := newPKCS7CostEnv(f)
	op.run(op.prepare(f, pkcs7CostSpec{content: []byte("warm")}))
	f.Fuzz(func(t *testing.T, content []byte, certs, attrs uint8) {
		pkcs7CostFuzzBody(t, op, env, b, clampPKCS7CostSpec(content, certs, attrs, op.maxCount))
	})
}

func TestPKCS7CostFixturesAccept_SignedDataFinish(t *testing.T) {
	op := pkcs7FinishCostOp(t)
	pki := pkcs7CostVerifyPKI(t)
	for _, f := range []int{1, 2, 8} {
		s := op.scaled(pkcs7CostSpec{content: []byte("fixture"), certs: 3, attrs: 3}, f)
		op.prepare(t, s)
		tok := pkcs7CostSign(pki, s)
		if tok == nil {
			t.Fatalf("factor %d: signing failed (the measured call would be an error path)", f)
		}
		p7, err := pkcs7.Parse(tok)
		if err != nil {
			t.Fatalf("factor %d: Parse: %v", f, err)
		}
		if err := p7.VerifyWithOpts(x509.VerifyOptions{Roots: pki.roots, CurrentTime: verifyFuzzFixedTime}); err != nil {
			t.Fatalf("factor %d: the token does not verify: %v", f, err)
		}
	}
}

func TestCalibrate_PKCS7SignedDataFinishCost(t *testing.T) {
	runPKCS7CostCalibrate(t, pkcs7FinishCostOp(t))
}

func TestPositiveControl_PKCS7SignedDataFinishCost(t *testing.T) {
	runPKCS7CostPositiveControls(t, pkcs7FinishCostOp(t))
}

func TestRealLibraryQuiet_PKCS7SignedDataFinishCost(t *testing.T) {
	runPKCS7CostQuiet(t, pkcs7FinishCostOp(t))
}

func TestPositiveControlCount_PKCS7SignedDataFinishCost(t *testing.T) {
	runPKCS7CostCountPositiveControl(t, pkcs7FinishCostOp(t))
}
