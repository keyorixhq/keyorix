package pqwrap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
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

var encapsCases = []struct {
	file, set string
	suite     Suite
}{
	{"mlkem_768_encaps_test.json", "ML-KEM-768", SuiteX25519MLKEM768},
	{"mlkem_1024_encaps_test.json", "ML-KEM-1024", SuiteX25519MLKEM1024},
}

// parseKey is the operation under test: it returns the key's wire form when the
// input is admitted.
type parseKey func(b []byte) ([]byte, error)

func keyorixParseKey(b []byte) ([]byte, error) {
	pub, err := ParsePublicKey(b)
	if err != nil {
		return nil, err
	}
	return pub.Bytes(), nil
}

func loadEncapsVectors(t *testing.T, file string) *mlkemEncapsFile {
	t.Helper()
	var f mlkemEncapsFile
	if err := wvec.Load(file, &f); err != nil {
		if errors.Is(err, wvec.ErrMissing) && os.Getenv("WYCHEPROOF_REQUIRE") != "1" {
			t.Skip(err.Error())
		}
		t.Fatal(err)
	}
	return &f
}

// encapsOracle frames each encapsulation key as Keyorix stores a recipient key
// (suite, a valid X25519 public key, encapsulation key). A valid vector must
// parse and round-trip; an invalid one (modulus overflow, wrong length) must be
// refused.
func encapsOracle(f *mlkemEncapsFile, set string, suite Suite, parse parseKey) (stats map[string]int, fails []string) {
	stats = map[string]int{}
	x25519Pub := bytes.Repeat([]byte{9}, x25519Size)
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			b := binary.BigEndian.AppendUint16(nil, uint16(suite))
			b = append(append(b, x25519Pub...), tc.Ek...)
			wire, err := parse(b)
			stats["vectors"]++
			stats["vectors_"+tc.Result]++
			switch tc.Result {
			case "valid":
				if err != nil {
					fails = append(fails, fmt.Sprintf("%s tc%d: valid key rejected (flags %v): %v", set, tc.TcID, tc.Flags, err))
				} else if !bytes.Equal(wire, b) {
					fails = append(fails, fmt.Sprintf("%s tc%d: key does not round-trip", set, tc.TcID))
				}
			case "invalid":
				if err == nil {
					fails = append(fails, fmt.Sprintf("%s tc%d: INVALID key accepted (flags %v)", set, tc.TcID, tc.Flags))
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
	return stats, fails
}

// TestWycheproofPQWrapParsePublicKey feeds the ML-KEM encapsulation-key vectors
// through ParsePublicKey, which admits a recipient key into the hybrid wrap.
func TestWycheproofPQWrapParsePublicKey(t *testing.T) {
	for _, c := range encapsCases {
		t.Run(c.set, func(t *testing.T) {
			f := loadEncapsVectors(t, c.file)
			stats, fails := encapsOracle(f, c.set, c.suite, keyorixParseKey)
			t.Logf("%s: %v", c.set, stats)
			for _, m := range fails {
				t.Error(m)
			}
		})
	}
}

// plantedLengthOnly admits any key of the right length and suite: the
// encapsulation-key check is gone.
func plantedLengthOnly(b []byte) ([]byte, error) {
	if len(b) < 2 {
		return nil, errors.New("short")
	}
	params, ok := suites[Suite(binary.BigEndian.Uint16(b))]
	if !ok || len(b) != 2+x25519Size+params.ekSize {
		return nil, errors.New("length")
	}
	return b, nil
}

// TestWycheproofPQWrapParsePublicKeyPlanted shows the oracle is not vacuous: the
// control is the real function and stays green, the planted variant must fail
// on named vectors.
func TestWycheproofPQWrapParsePublicKeyPlanted(t *testing.T) {
	c := encapsCases[0]
	f := loadEncapsVectors(t, c.file)
	if _, fails := encapsOracle(f, c.set, c.suite, keyorixParseKey); len(fails) != 0 {
		t.Fatalf("control is not green: %v", fails)
	}
	stats, fails := encapsOracle(f, c.set, c.suite, plantedLengthOnly)
	t.Logf("planted/no-encapsulation-key-check: failures=%d %v", len(fails), stats)
	for i := 0; i < len(fails) && i < 3; i++ {
		t.Logf("  caught: %s", fails[i])
	}
	if len(fails) == 0 {
		t.Error("planted/no-encapsulation-key-check: suite did not catch the planted defect")
	}
}
