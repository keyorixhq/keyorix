package wycheproof

import (
	"math/big"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/rules"
)

// Planted defects for the surfaces added by ORACLE-WYCHEPROOF-1 (RULES.md
// section 3). Each lenient variant wraps the real function and loosens exactly
// one rule; the suite must fail on it and the log names the vectors it failed
// on. The control must stay green.

// plantedES512Reduce accepts r or s reduced modulo the group order, so r+n and
// s+n verify.
func plantedES512Reduce(jwk rules.JWK, msg, sig []byte) bool {
	const nb = 66
	if len(sig) != 2*nb {
		return false
	}
	n := curveOrders[nb]
	r := new(big.Int).Mod(new(big.Int).SetBytes(sig[:nb]), n)
	s := new(big.Int).Mod(new(big.Int).SetBytes(sig[nb:]), n)
	return keyorixJWTVerify("ES512")(jwk, msg, append(r.FillBytes(make([]byte, nb)), s.FillBytes(make([]byte, nb))...))
}

func TestPlantedDefectsES512(t *testing.T) {
	var f sigFile
	loadVectors(t, "ecdsa_secp521r1_sha512_p1363_test.json", &f)
	f.TestGroups = f.TestGroups[:1]
	f.TestGroups[0].Tests = f.TestGroups[0].Tests[:24]
	cases := []struct {
		name   string
		v      jwtVerify
		expect bool
	}{
		{"control/keyorix-es512", keyorixJWTVerify("ES512"), false},
		{"planted/accepts-r-s-mod-n", plantedES512Reduce, true},
	}
	for _, c := range cases {
		r := newReport(c.name, false)
		sigSuite(r, c.v, refVerify("ES512"), &f, 66, true)
		logPlanted(t, r, c.expect)
	}
}

// plantedNoCurveCheck admits any pair of coordinates of the right size.
func plantedNoCurveCheck(c ecpointCurve, x, y []byte) bool {
	return len(x) == c.size && len(y) == c.size
}

func TestPlantedDefectsECPoint(t *testing.T) {
	c := ecpointCurves[0]
	var f ecpointFile
	loadVectors(t, c.file, &f)
	for gi := range f.TestGroups { // invalid vectors only, so the log names vectors and not mutations
		g := &f.TestGroups[gi]
		kept := g.Tests[:0]
		for _, tc := range g.Tests {
			if tc.Result == resInvalid {
				kept = append(kept, tc)
			}
		}
		g.Tests = kept
	}
	cases := []struct {
		name   string
		p      ecpointParse
		expect bool
	}{
		{"control/keyorix-parsejwk", keyorixECPointParse, false},
		{"planted/no-on-curve-check", plantedNoCurveCheck, true},
	}
	for _, cs := range cases {
		r := newReport(cs.name, false)
		ecpointSuite(r, c, &f, cs.p)
		logPlanted(t, r, cs.expect)
	}
}

// logPlanted reports a planted run: it logs the failure count and the first
// failing vector ids, fails if a planted variant went undetected, and fails if
// a control was not green.
func logPlanted(t *testing.T, r *Report, expect bool) {
	t.Helper()
	t.Logf("%s: failures=%d %s", r.Name, r.Failures(), r.Summary())
	for i, msg := range r.fails {
		if i == 3 {
			break
		}
		t.Logf("  caught: %s", msg)
	}
	if expect && r.Failures() == 0 {
		t.Errorf("%s: suite did not catch the planted defect", r.Name)
	}
	if !expect && r.Failures() != 0 {
		r.Err(t)
	}
}
