package libconformance

import (
	"crypto/x509"
	"testing"

	"github.com/digitorus/pkcs7"
)

// FuzzPKCS7EncryptCost is the COST oracle of pkcs7.Encrypt. See pkcs7_cost_common_test.go for the
// two oracles.
//
// Input: (content, recipients, ignored). The input to the measured call is the encoded spec;
// Encrypt is called with the content repeated and `certs` (at least 1) copies of the harness
// RSA-2048 recipient. A producer's input is the content, so the shape oracle scales content
// length and recipient count together (each recipient costs one RSA public-key operation).
//
// Classes covered: allocation and CPU growth in content length and recipient count (shape);
// absolute alloc/malloc ceiling, files, dials, network bytes, leaked goroutines (vector).
//
// Classes NOT covered: KEM (ML-KEM) recipients, non-default content algorithms, recipients with
// other key types, and any dependence on the recipient certificate's content (the harness
// certificate is fixed). The size of the OUTPUT is not judged against the input except through
// the allocation meters.
const (
	pkcs7EncryptCostBudgetPath = "testdata/resguard-pkcs7-encrypt-cost.json"
	pkcs7EncryptCostMinUnit    = 32 << 10
	pkcs7EncryptCostMaxCount   = 8
)

func pkcs7EncryptCostOp(tb testing.TB) pkcs7CostOp {
	tb.Helper()
	rc := pkcs7CostRecipient(tb)
	return pkcs7CostOp{
		name:       "PKCS7EncryptCost",
		budgetPath: pkcs7EncryptCostBudgetPath,
		minUnit:    pkcs7EncryptCostMinUnit,
		maxCount:   pkcs7EncryptCostMaxCount,
		countDiv:   2,
		timeDiv:    16,
		prepare:    func(_ testing.TB, s pkcs7CostSpec) []byte { return s.encode() },
		run: func(in []byte) {
			s := decodePKCS7CostSpec(in)
			recips := make([]*x509.Certificate, max(s.certs, 1))
			for i := range recips {
				recips[i] = rc.cert
			}
			_, _ = pkcs7.Encrypt(s.content, recips)
		},
	}
}

func FuzzPKCS7EncryptCost(f *testing.F) {
	op := pkcs7EncryptCostOp(f)
	addPKCS7CostSeeds(f, []byte("pkcs7-encrypt-cost-seed-content"))
	b := loadPKCS7CostBudget(f, op)
	env := newPKCS7CostEnv(f)
	op.run(op.prepare(f, pkcs7CostSpec{content: []byte("warm")}))
	f.Fuzz(func(t *testing.T, content []byte, certs, attrs uint8) {
		pkcs7CostFuzzBody(t, op, env, b, clampPKCS7CostSpec(content, certs, attrs, op.maxCount))
	})
}

func TestPKCS7CostFixturesAccept_Encrypt(t *testing.T) {
	op := pkcs7EncryptCostOp(t)
	rc := pkcs7CostRecipient(t)
	for _, f := range []int{1, 2, 8} {
		s := op.scaled(pkcs7CostSpec{content: []byte("fixture"), certs: 3}, f)
		env, err := pkcs7.Encrypt(s.content, []*x509.Certificate{rc.cert})
		if err != nil {
			t.Fatalf("factor %d: Encrypt: %v (the measured call would be an error path)", f, err)
		}
		p7, err := pkcs7.Parse(env)
		if err != nil {
			t.Fatalf("factor %d: Parse: %v", f, err)
		}
		if got, err := p7.Decrypt(rc.cert, rc.key); err != nil || string(got) != string(s.content) {
			t.Fatalf("factor %d: the envelope Encrypt built does not decrypt to its input (err %v)", f, err)
		}
	}
}

func TestCalibrate_PKCS7EncryptCost(t *testing.T) { runPKCS7CostCalibrate(t, pkcs7EncryptCostOp(t)) }

func TestPositiveControl_PKCS7EncryptCost(t *testing.T) {
	runPKCS7CostPositiveControls(t, pkcs7EncryptCostOp(t))
}

func TestRealLibraryQuiet_PKCS7EncryptCost(t *testing.T) {
	runPKCS7CostQuiet(t, pkcs7EncryptCostOp(t))
}

func TestPositiveControlCount_PKCS7EncryptCost(t *testing.T) {
	runPKCS7CostCountPositiveControl(t, pkcs7EncryptCostOp(t))
}
