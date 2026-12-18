package libconformance

import (
	"testing"

	"github.com/digitorus/pkcs7"
)

// FuzzPKCS7EncryptUsingPSKCost is the COST oracle of pkcs7.EncryptUsingPSK. See
// pkcs7_cost_common_test.go for the two oracles.
//
// Input: content only, encrypted with the 8-byte harness key (default DES-CBC). The shape oracle
// repeats the content x1,x2,x4,x8 from 32 KiB.
//
// Classes covered: allocation and CPU growth in content length (shape); absolute alloc/malloc
// ceiling, files, dials, network bytes, leaked goroutines (vector).
//
// Classes NOT covered: wrong-size or empty keys (a cheap error path, in FuzzPKCS7EncryptUsingPSK),
// AES-GCM (package variable not changed by the harness), PSK of fuzzed length.
const (
	pkcs7EncryptPSKCostBudgetPath = "testdata/resguard-pkcs7-encryptpsk-cost.json"
	pkcs7EncryptPSKCostMinUnit    = 32 << 10
)

func pkcs7EncryptPSKCostOp(tb testing.TB) pkcs7CostOp {
	tb.Helper()
	return pkcs7CostOp{
		name:       "PKCS7EncryptUsingPSKCost",
		budgetPath: pkcs7EncryptPSKCostBudgetPath,
		minUnit:    pkcs7EncryptPSKCostMinUnit,
		timeDiv:    16,
		prepare:    func(_ testing.TB, s pkcs7CostSpec) []byte { return s.encode() },
		run: func(in []byte) {
			_, _ = pkcs7.EncryptUsingPSK(decodePKCS7CostSpec(in).content, pkcs7CostPSK)
		},
	}
}

func FuzzPKCS7EncryptUsingPSKCost(f *testing.F) {
	op := pkcs7EncryptPSKCostOp(f)
	f.Add([]byte("pkcs7-encrypt-psk-cost-seed-content"))
	f.Add([]byte{})
	f.Add(make([]byte, 1024))
	b := loadPKCS7CostBudget(f, op)
	env := newPKCS7CostEnv(f)
	op.run(op.prepare(f, pkcs7CostSpec{content: []byte("warm")}))
	f.Fuzz(func(t *testing.T, content []byte) {
		pkcs7CostFuzzBody(t, op, env, b, clampPKCS7CostSpec(content, 0, 0, 0))
	})
}

func TestPKCS7CostFixturesAccept_EncryptUsingPSK(t *testing.T) {
	op := pkcs7EncryptPSKCostOp(t)
	for _, f := range []int{1, 2, 8} {
		s := op.scaled(pkcs7CostSpec{content: []byte("fixture")}, f)
		env, err := pkcs7.EncryptUsingPSK(s.content, pkcs7CostPSK)
		if err != nil {
			t.Fatalf("factor %d: EncryptUsingPSK: %v (the measured call would be an error path)", f, err)
		}
		p7, err := pkcs7.Parse(env)
		if err != nil {
			t.Fatalf("factor %d: Parse: %v", f, err)
		}
		if got, err := p7.DecryptUsingPSK(pkcs7CostPSK); err != nil || string(got) != string(s.content) {
			t.Fatalf("factor %d: the envelope does not decrypt to its input (err %v)", f, err)
		}
	}
}

func TestCalibrate_PKCS7EncryptUsingPSKCost(t *testing.T) {
	runPKCS7CostCalibrate(t, pkcs7EncryptPSKCostOp(t))
}

func TestPositiveControl_PKCS7EncryptUsingPSKCost(t *testing.T) {
	runPKCS7CostPositiveControls(t, pkcs7EncryptPSKCostOp(t))
}

func TestRealLibraryQuiet_PKCS7EncryptUsingPSKCost(t *testing.T) {
	runPKCS7CostQuiet(t, pkcs7EncryptPSKCostOp(t))
}
