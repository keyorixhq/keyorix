package pqwrap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/keyorixhq/keyorix/internal/wycheproof/wvec"
)

type mlkemEncapsFile struct {
	TestGroups []struct {
		ParameterSet string
		Tests        []struct {
			TcID   int
			Flags  []string
			Ek     wvec.Hex
			Result string
		}
	}
}

// TestWycheproofPQWrapParsePublicKey feeds the ML-KEM encapsulation-key vectors
// through ParsePublicKey, which admits a recipient key into the hybrid wrap.
// The key is framed as Keyorix stores it (suite, a valid X25519 public key,
// encapsulation key). A valid vector must parse and round-trip through Bytes; an
// invalid one (modulus overflow, wrong length) must be refused.
func TestWycheproofPQWrapParsePublicKey(t *testing.T) {
	cases := []struct {
		file, set string
		suite     Suite
	}{
		{"mlkem_768_encaps_test.json", "ML-KEM-768", SuiteX25519MLKEM768},
		{"mlkem_1024_encaps_test.json", "ML-KEM-1024", SuiteX25519MLKEM1024},
	}
	x25519Pub := bytes.Repeat([]byte{9}, x25519Size)
	for _, c := range cases {
		t.Run(c.set, func(t *testing.T) {
			var f mlkemEncapsFile
			if err := wvec.Load(c.file, &f); err != nil {
				if errors.Is(err, wvec.ErrMissing) && os.Getenv("WYCHEPROOF_REQUIRE") != "1" {
					t.Skip(err.Error())
				}
				t.Fatal(err)
			}
			stats := map[string]int{}
			for _, g := range f.TestGroups {
				if g.ParameterSet != c.set {
					t.Fatalf("file %s holds parameter set %q, want %q", c.file, g.ParameterSet, c.set)
				}
				for _, tc := range g.Tests {
					b := binary.BigEndian.AppendUint16(nil, uint16(c.suite))
					b = append(append(b, x25519Pub...), tc.Ek...)
					pub, err := ParsePublicKey(b)
					stats["vectors"]++
					stats["vectors_"+tc.Result]++
					switch tc.Result {
					case "valid":
						if err != nil {
							t.Errorf("%s tc%d: valid key rejected (flags %v): %v", c.set, tc.TcID, tc.Flags, err)
						} else if !bytes.Equal(pub.Bytes(), b) {
							t.Errorf("%s tc%d: key does not round-trip", c.set, tc.TcID)
						}
					case "invalid":
						if err == nil {
							t.Errorf("%s tc%d: INVALID key accepted (flags %v)", c.set, tc.TcID, tc.Flags)
						}
					default:
						if err == nil {
							stats["acceptable_accepted"]++
						} else {
							stats["acceptable_rejected"]++
						}
					}
				}
			}
			t.Logf("%s: %v", c.set, stats)
		})
	}
}
