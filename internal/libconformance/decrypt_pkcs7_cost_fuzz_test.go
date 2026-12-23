package libconformance

import (
	"testing"

	"github.com/digitorus/pkcs7"
)

// FuzzPKCS7DecryptCost is the COST oracle of (*PKCS7).Decrypt (RSA recipient). See
// pkcs7_cost_common_test.go for the two oracles.
//
// Input: (content, decoy recipients, ignored). The envelope is built by pkcs7.Encrypt for
// `certs` decoy recipients (the harness RSA key under distinct serials, so Decrypt has to walk
// and reject each RecipientInfo) followed by the real recipient; the content is repeated. The
// measured call is Parse + Decrypt(recipient cert, key). TestPKCS7CostFixturesAccept_Decrypt
// proves the scaled envelopes decrypt to the original content (the success path is what is
// measured).
//
// Classes covered: allocation and CPU growth in content length and recipient count (shape);
// absolute alloc/malloc ceiling, files, dials, network bytes, leaked goroutines (vector).
//
// Classes NOT covered: ML-KEM recipients (FuzzPKCS7DecryptMLKEM*), non-default content
// algorithms (AES-CBC/GCM are selected by a package variable the harness does not change), the
// PKCS#1 v1.5 padding-failure path (the key always matches), hostile ASN.1 shapes (Parse
// targets), and the RSA private-key operation itself, a constant cost that only sets the
// floor. The attrs value is ignored.
const (
	pkcs7DecryptCostBudgetPath = "testdata/resguard-pkcs7-decrypt-cost.json"
	pkcs7DecryptCostMinUnit    = 32 << 10
	pkcs7DecryptCostMaxCount   = 8
)

func pkcs7DecryptCostOp(tb testing.TB) pkcs7CostOp {
	tb.Helper()
	rc := pkcs7CostRecipient(tb)
	return pkcs7CostOp{
		name:       "PKCS7DecryptCost",
		budgetPath: pkcs7DecryptCostBudgetPath,
		minUnit:    pkcs7DecryptCostMinUnit,
		maxCount:   pkcs7DecryptCostMaxCount,
		countDiv:   2,
		timeDiv:    16,
		prepare: func(tb testing.TB, s pkcs7CostSpec) []byte {
			tb.Helper()
			recips := append(pkcs7CostDecoyRecipients(tb, rc, s.certs), rc.cert)
			env, err := pkcs7.Encrypt(s.content, recips)
			if err != nil {
				tb.Fatalf("Encrypt: %v", err)
			}
			return env
		},
		run: func(env []byte) {
			if p7, err := pkcs7.Parse(env); err == nil {
				_, _ = p7.Decrypt(rc.cert, rc.key)
			}
		},
	}
}

func FuzzPKCS7DecryptCost(f *testing.F) {
	op := pkcs7DecryptCostOp(f)
	addPKCS7CostSeeds(f, []byte("pkcs7-decrypt-cost-seed-content"))
	b := loadPKCS7CostBudget(f, op)
	env := newPKCS7CostEnv(f)
	op.run(op.prepare(f, pkcs7CostSpec{content: []byte("warm")}))
	f.Fuzz(func(t *testing.T, content []byte, certs, attrs uint8) {
		pkcs7CostFuzzBody(t, op, env, b, clampPKCS7CostSpec(content, certs, attrs, op.maxCount))
	})
}

func TestPKCS7CostFixturesAccept_Decrypt(t *testing.T) {
	op := pkcs7DecryptCostOp(t)
	rc := pkcs7CostRecipient(t)
	for _, f := range []int{1, 2, 8} {
		s := op.scaled(pkcs7CostSpec{content: []byte("fixture"), certs: 3}, f)
		p7, err := pkcs7.Parse(op.prepare(t, s))
		if err != nil {
			t.Fatalf("factor %d: Parse: %v", f, err)
		}
		got, err := p7.Decrypt(rc.cert, rc.key)
		if err != nil || string(got) != string(s.content) {
			t.Fatalf("factor %d: Decrypt = %d bytes, err %v; want the %d-byte original (the measured path is not the success path)", f, len(got), err, len(s.content))
		}
	}
}

func TestCalibrate_PKCS7DecryptCost(t *testing.T) { runPKCS7CostCalibrate(t, pkcs7DecryptCostOp(t)) }

func TestPositiveControl_PKCS7DecryptCost(t *testing.T) {
	runPKCS7CostPositiveControls(t, pkcs7DecryptCostOp(t))
}

func TestRealLibraryQuiet_PKCS7DecryptCost(t *testing.T) {
	runPKCS7CostQuiet(t, pkcs7DecryptCostOp(t))
}

func TestPositiveControlCount_PKCS7DecryptCost(t *testing.T) {
	runPKCS7CostCountPositiveControl(t, pkcs7DecryptCostOp(t))
}
