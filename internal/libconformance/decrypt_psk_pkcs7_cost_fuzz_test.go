package libconformance

import (
	"testing"

	"github.com/digitorus/pkcs7"
)

// FuzzPKCS7DecryptUsingPSKCost is the COST oracle of (*PKCS7).DecryptUsingPSK. See
// pkcs7_cost_common_test.go for the two oracles.
//
// Input: content only. The EncryptedData envelope is built by pkcs7.EncryptUsingPSK (default
// DES-CBC, the 8-byte harness key) over the content repeated; the measured call is Parse +
// DecryptUsingPSK with the right key. TestPKCS7CostFixturesAccept_DecryptUsingPSK proves the
// scaled envelopes decrypt to the original content.
//
// Classes covered: allocation and CPU growth in content length (shape); absolute alloc/malloc
// ceiling, files, dials, network bytes, leaked goroutines (vector).
//
// Classes NOT covered: a wrong or empty key (the error path is cheap by construction and is in
// FuzzPKCS7DecryptUsingPSK), AES-GCM (selected by a package variable the harness does not
// change), a PSK of fuzzed length, hostile ASN.1 shapes (Parse targets).
const (
	pkcs7DecryptPSKCostBudgetPath = "testdata/resguard-pkcs7-decryptpsk-cost.json"
	pkcs7DecryptPSKCostMinUnit    = 32 << 10
)

func pkcs7DecryptPSKCostOp(tb testing.TB) pkcs7CostOp {
	tb.Helper()
	return pkcs7CostOp{
		name:       "PKCS7DecryptUsingPSKCost",
		budgetPath: pkcs7DecryptPSKCostBudgetPath,
		minUnit:    pkcs7DecryptPSKCostMinUnit,
		timeDiv:    16,
		prepare: func(tb testing.TB, s pkcs7CostSpec) []byte {
			tb.Helper()
			env, err := pkcs7.EncryptUsingPSK(s.content, pkcs7CostPSK)
			if err != nil {
				tb.Fatalf("EncryptUsingPSK: %v", err)
			}
			return env
		},
		run: func(env []byte) {
			if p7, err := pkcs7.Parse(env); err == nil {
				_, _ = p7.DecryptUsingPSK(pkcs7CostPSK)
			}
		},
	}
}

func FuzzPKCS7DecryptUsingPSKCost(f *testing.F) {
	op := pkcs7DecryptPSKCostOp(f)
	f.Add([]byte("pkcs7-decrypt-psk-cost-seed-content"))
	f.Add([]byte{})
	f.Add(make([]byte, 1024))
	b := loadPKCS7CostBudget(f, op)
	env := newPKCS7CostEnv(f)
	op.run(op.prepare(f, pkcs7CostSpec{content: []byte("warm")}))
	f.Fuzz(func(t *testing.T, content []byte) {
		pkcs7CostFuzzBody(t, op, env, b, clampPKCS7CostSpec(content, 0, 0, 0))
	})
}

func TestPKCS7CostFixturesAccept_DecryptUsingPSK(t *testing.T) {
	op := pkcs7DecryptPSKCostOp(t)
	for _, f := range []int{1, 2, 8} {
		s := op.scaled(pkcs7CostSpec{content: []byte("fixture")}, f)
		p7, err := pkcs7.Parse(op.prepare(t, s))
		if err != nil {
			t.Fatalf("factor %d: Parse: %v", f, err)
		}
		got, err := p7.DecryptUsingPSK(pkcs7CostPSK)
		if err != nil || string(got) != string(s.content) {
			t.Fatalf("factor %d: DecryptUsingPSK = %d bytes, err %v; want the %d-byte original", f, len(got), err, len(s.content))
		}
	}
}

func TestCalibrate_PKCS7DecryptUsingPSKCost(t *testing.T) {
	runPKCS7CostCalibrate(t, pkcs7DecryptPSKCostOp(t))
}

func TestPositiveControl_PKCS7DecryptUsingPSKCost(t *testing.T) {
	runPKCS7CostPositiveControls(t, pkcs7DecryptPSKCostOp(t))
}

func TestRealLibraryQuiet_PKCS7DecryptUsingPSKCost(t *testing.T) {
	runPKCS7CostQuiet(t, pkcs7DecryptPSKCostOp(t))
}
