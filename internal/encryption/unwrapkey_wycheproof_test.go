package encryption

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/keyorixhq/keyorix/internal/wycheproof/wvec"
)

type unwrapGCMFile struct {
	TestGroups []struct {
		IvSize, KeySize, TagSize int
		Tests                    []struct {
			TcID                  int
			Flags                 []string
			Key, Iv, Aad, Msg, Ct wvec.Hex
			Tag                   wvec.Hex
			Result                string
		}
	}
}

func loadUnwrapVectors(t *testing.T) *unwrapGCMFile {
	t.Helper()
	var f unwrapGCMFile
	if err := wvec.Load("aes_gcm_test.json", &f); err != nil {
		if errors.Is(err, wvec.ErrMissing) && os.Getenv("WYCHEPROOF_REQUIRE") != "1" {
			t.Skip(err.Error())
		}
		t.Fatal(err)
	}
	return &f
}

// unwrapOracle feeds the AES-GCM vectors through unwrap. The wrapped form is
// nonce || ct || tag with a 96-bit nonce, a 128-bit tag and no AAD, so only
// vectors of that shape are in scope; every other valid vector must be
// rejected. Keyorix only derives 256-bit KEKs, so a valid vector with a 128- or
// 192-bit key is not pinned either way: both outcomes are counted, an accept
// must return the expected plaintext, and every mutation of it must still be
// refused. That keeps a later hardening of unwrapKey to 256-bit KEKs green. It
// returns the counters and the failures.
func unwrapOracle(f *unwrapGCMFile, unwrap func(wrapped, kek []byte) ([]byte, error)) (stats map[string]int, fails []string) {
	stats = map[string]int{}
	failf := func(format string, a ...any) {
		if len(fails) < 40 {
			fails = append(fails, fmt.Sprintf(format, a...))
		}
	}
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			inScope := g.IvSize == 96 && g.TagSize == 128 && len(tc.Aad) == 0
			kek256 := len(tc.Key) == 32
			wrapped := append(append(bytes.Clone(tc.Iv), tc.Ct...), tc.Tag...)
			got, err := unwrap(bytes.Clone(wrapped), bytes.Clone(tc.Key))
			accepted := err == nil
			stats["vectors"]++
			stats["vectors_"+tc.Result]++
			switch tc.Result {
			case "valid":
				switch {
				case !inScope:
					stats["out_of_scope"]++
					if accepted {
						failf("tc%d: out-of-scope valid vector accepted (flags %v)", tc.TcID, tc.Flags)
					}
				case !kek256 && !accepted:
					stats["kek_not_256_rejected"]++
				case !kek256 && !bytes.Equal(got, tc.Msg):
					failf("tc%d: wrong plaintext (%d-bit KEK)", tc.TcID, len(tc.Key)*8)
				case !kek256:
					stats["kek_not_256_accepted"]++
				case !accepted:
					failf("tc%d: valid vector rejected (flags %v): %v", tc.TcID, tc.Flags, err)
				case !bytes.Equal(got, tc.Msg):
					failf("tc%d: wrong plaintext", tc.TcID)
				}
			case "invalid":
				if accepted {
					failf("tc%d: INVALID vector accepted (flags %v)", tc.TcID, tc.Flags)
				}
			case "acceptable":
				if accepted {
					stats["acceptable_accepted"]++
				} else {
					stats["acceptable_rejected"]++
				}
			default:
				failf("tc%d: unknown result class %q", tc.TcID, tc.Result)
			}
			if tc.Result != "valid" || !inScope || len(wrapped) == 0 {
				continue
			}
			// Any change to the wrapped bytes must be refused: every bit of the
			// nonce and tag, the first 128 bits of the ciphertext, and every
			// truncation or extension by one byte.
			reject := func(label string, w []byte) {
				stats["mutations"]++
				if _, err := unwrap(w, bytes.Clone(tc.Key)); err == nil {
					failf("tc%d %s: mutated wrapped key accepted", tc.TcID, label)
				}
			}
			for i := 0; i < len(wrapped)*8; i++ {
				byteIdx := i / 8
				inCt := byteIdx >= len(tc.Iv) && byteIdx < len(wrapped)-len(tc.Tag)
				if inCt && byteIdx-len(tc.Iv) >= 16 {
					continue
				}
				m := bytes.Clone(wrapped)
				m[byteIdx] ^= 1 << (i % 8)
				reject("bit"+strconv.Itoa(i), m)
			}
			reject("trunc1", wrapped[:len(wrapped)-1])
			reject("ext1", append(bytes.Clone(wrapped), 0))
			reject("only-nonce", wrapped[:len(tc.Iv)])
			reject("empty", nil)
		}
	}
	return stats, fails
}

// TestWycheproofUnwrapKey runs the vectors through unwrapKey, the function that
// opens a KEK-wrapped DEK.
func TestWycheproofUnwrapKey(t *testing.T) {
	f := loadUnwrapVectors(t)
	stats, fails := unwrapOracle(f, unwrapKey)
	t.Logf("unwrapKey: %v", stats)
	for _, m := range fails {
		t.Error(m)
	}
	// The KEK size is not pinned: unwrapKey hardened to 256-bit KEKs must pass too.
	only256 := func(wrapped, kek []byte) ([]byte, error) {
		if len(kek) != 32 {
			return nil, errors.New("KEK is not 256 bits")
		}
		return unwrapKey(wrapped, kek)
	}
	if _, fails := unwrapOracle(f, only256); len(fails) != 0 {
		t.Errorf("a 256-bit-only unwrapKey fails the oracle: %v", fails)
	}
}

// plantedUnwrapNoTag opens the ciphertext without checking the tag: the
// counter-mode keystream GCM uses, starting at counter 2.
func plantedUnwrapNoTag(wrapped, kek []byte) ([]byte, error) {
	if len(wrapped) < wrappedKeyNonceSize+16 {
		return nil, errors.New("short")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	iv := append(bytes.Clone(wrapped[:wrappedKeyNonceSize]), 0, 0, 0, 2)
	ct := wrapped[wrappedKeyNonceSize : len(wrapped)-16]
	out := make([]byte, len(ct))
	cipher.NewCTR(block, iv).XORKeyStream(out, ct)
	return out, nil
}

// TestWycheproofUnwrapKeyPlanted shows the oracle is not vacuous: the control
// is the real function and stays green, the planted variant must fail on named
// vectors.
func TestWycheproofUnwrapKeyPlanted(t *testing.T) {
	f := loadUnwrapVectors(t)
	if _, fails := unwrapOracle(f, unwrapKey); len(fails) != 0 {
		t.Fatalf("control is not green: %v", fails)
	}
	stats, fails := unwrapOracle(f, plantedUnwrapNoTag)
	t.Logf("planted/no-tag-check: failures>=%d %v", len(fails), stats)
	for i := 0; i < len(fails) && i < 3; i++ {
		t.Logf("  caught: %s", fails[i])
	}
	if len(fails) == 0 {
		t.Error("planted/no-tag-check: suite did not catch the planted defect")
	}
}
