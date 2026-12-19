package wycheproof

import (
	"crypto/ecdh"
	"encoding/base64"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/rules"
	"github.com/keyorixhq/keyorix/internal/wycheproof/wvec"
)

type ecpointFile struct {
	TestGroups []struct {
		Curve string
		Tests []struct {
			TcID   int
			Flags  []string
			Public wvec.Hex
			Result string
		}
	}
}

type ecpointCurve struct {
	crv  string
	size int
	ecdh ecdh.Curve
	file string
}

var ecpointCurves = []ecpointCurve{
	{"P-256", 32, ecdh.P256(), "ecdh_secp256r1_ecpoint_test.json"},
	{"P-384", 48, ecdh.P384(), "ecdh_secp384r1_ecpoint_test.json"},
	{"P-521", 66, ecdh.P521(), "ecdh_secp521r1_ecpoint_test.json"},
}

// ecpointParse is the operation under test: true means the point was admitted.
type ecpointParse func(c ecpointCurve, x, y []byte) bool

func keyorixECPointParse(c ecpointCurve, x, y []byte) bool {
	b64 := base64.RawURLEncoding.EncodeToString
	_, err := rules.ParseJWK(rules.JWK{Kty: "EC", Crv: c.crv, X: b64(x), Y: b64(y)})
	return err == nil
}

// ecpointSuite runs the vectors and the point mutations. A point is in scope
// when it is an uncompressed SEC1 point of the curve's size: that is the only
// encoding a JWK can carry. Compressed and wrong-length encodings have no
// Keyorix decision point and are counted, not fed.
func ecpointSuite(r *Report, c ecpointCurve, f *ecpointFile, parse ecpointParse) {
	ref := func(x, y []byte) bool {
		if len(x) != c.size || len(y) != c.size {
			return false
		}
		_, err := c.ecdh.NewPublicKey(append(append([]byte{4}, x...), y...))
		return err == nil
	}
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			id := "tc" + itoa(tc.TcID)
			p := tc.Public
			if len(p) != 1+2*c.size || p[0] != 4 {
				r.Count("out_of_scope_encoding_"+tc.Result, 1)
				continue
			}
			x, y := p[1:1+c.size], p[1+c.size:]
			r.Judge(id, tc.Result, tc.Flags, true, func() bool { return parse(c, x, y) })
			if tc.Result != resValid {
				continue
			}
			rej := func(label string, mx, my []byte) {
				r.RejectRef(id+" "+label, func() bool { return parse(c, mx, my) }, func() bool { return ref(mx, my) })
			}
			for i := 0; i < 16; i++ {
				rej("ybit"+itoa(i), x, flipBit(y, i))
				rej("xbit"+itoa(i), flipBit(x, i), y)
				rej("ybit-tail"+itoa(i), x, flipBit(y, c.size*8-1-i))
			}
			rej("y-swapped-x", y, x)
			rej("y-zero", x, make([]byte, c.size))
			rej("x-zero", make([]byte, c.size), y)
			rej("x-ff", repeat(0xff, c.size), y)
			rej("y-ff", x, repeat(0xff, c.size))
		}
	}
}

// TestParseJWKECPoints feeds the public points of the ECDH vectors through
// rules.ParseJWK, the function that admits identity-provider JWKS keys.
func TestParseJWKECPoints(t *testing.T) {
	for _, c := range ecpointCurves {
		t.Run(c.crv, func(t *testing.T) {
			var f ecpointFile
			loadVectors(t, c.file, &f)
			r := newReport("jwk-ecpoint/"+c.crv, true)
			ecpointSuite(r, c, &f, keyorixECPointParse)
			t.Logf("%s: %s", r.Name, r.Summary())
			r.Err(t)
		})
	}
}
