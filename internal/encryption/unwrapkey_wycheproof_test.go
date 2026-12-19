package encryption

import (
	"bytes"
	"errors"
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

// TestWycheproofUnwrapKey feeds the AES-GCM vectors through unwrapKey, the
// function that opens a KEK-wrapped DEK. The wrapped form is nonce || ct || tag
// with a 96-bit nonce, a 128-bit tag and no AAD, so only vectors of that shape
// are in scope; every other valid vector must be rejected. Any AES key size the
// standard library accepts is in scope: unwrapKey does not pin the KEK size.
func TestWycheproofUnwrapKey(t *testing.T) {
	var f unwrapGCMFile
	if err := wvec.Load("aes_gcm_test.json", &f); err != nil {
		if errors.Is(err, wvec.ErrMissing) && os.Getenv("WYCHEPROOF_REQUIRE") != "1" {
			t.Skip(err.Error())
		}
		t.Fatal(err)
	}
	stats := map[string]int{}
	fails := 0
	failf := func(format string, a ...any) {
		fails++
		if fails <= 40 {
			t.Errorf(format, a...)
		}
	}
	for _, g := range f.TestGroups {
		for _, tc := range g.Tests {
			inScope := g.IvSize == 96 && g.TagSize == 128 && len(tc.Aad) == 0
			wrapped := append(append(bytes.Clone(tc.Iv), tc.Ct...), tc.Tag...)
			got, err := unwrapKey(bytes.Clone(wrapped), bytes.Clone(tc.Key))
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
				if _, err := unwrapKey(w, bytes.Clone(tc.Key)); err == nil {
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
	t.Logf("unwrapKey: %v", stats)
	if fails > 40 {
		t.Errorf("... and %d more failures", fails-40)
	}
}
