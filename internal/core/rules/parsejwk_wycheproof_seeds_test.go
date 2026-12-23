package rules

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/keyorixhq/keyorix/internal/wycheproof/wvec"
)

// addWycheproofECSeeds adds public points from the Wycheproof ECDH point files
// to FuzzParseJWK's corpus, as JWK JSON. Without the vectors (WYCHEPROOF_DIR
// unset) it adds nothing, unless WYCHEPROOF_REQUIRE=1; any other load error (a
// checksum mismatch, a corrupt file) fails the fuzz test. Per curve it takes the first valid points and the
// first invalid uncompressed points, a few hundred bytes in all, far below the
// 64 KiB bound for seed material.
func addWycheproofECSeeds(f *testing.F) {
	const perClass = 6
	b64 := base64.RawURLEncoding.EncodeToString
	for _, c := range []struct {
		crv, file string
		size      int
	}{
		{"P-256", "ecdh_secp256r1_ecpoint_test.json", 32},
		{"P-384", "ecdh_secp384r1_ecpoint_test.json", 48},
		{"P-521", "ecdh_secp521r1_ecpoint_test.json", 66},
	} {
		var vf struct {
			TestGroups []struct {
				Tests []struct {
					Public wvec.Hex
					Result string
				}
			}
		}
		if err := wvec.Load(c.file, &vf); err != nil {
			if errors.Is(err, wvec.ErrMissing) && os.Getenv("WYCHEPROOF_REQUIRE") != "1" {
				return
			}
			f.Fatal(err)
		}
		taken := map[string]int{}
		for _, g := range vf.TestGroups {
			for _, tc := range g.Tests {
				p := tc.Public
				if len(p) != 1+2*c.size || p[0] != 4 || taken[tc.Result] >= perClass {
					continue
				}
				taken[tc.Result]++
				j, err := json.Marshal(JWK{Kty: "EC", Crv: c.crv, X: b64(p[1 : 1+c.size]), Y: b64(p[1+c.size:])})
				if err == nil {
					f.Add(j)
				}
			}
		}
	}
}
