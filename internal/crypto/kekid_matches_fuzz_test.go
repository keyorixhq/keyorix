package crypto

import (
	"bytes"
	"testing"
)

// FuzzKEKIDMatchesDifferential pins kekIDMatches (tpm_blob.go) to a plain byte
// comparison against the identifier derived from the same KEK. Refined by hand
// from sast-emit tuple se8e1d58bf (crypto-compare).
//
// Oracle: for every kek, want
//   - positive control: the identifier tpmKEKID derives from kek is accepted;
//   - differential: kekIDMatches(kek, want) equals bytes.Equal(id, want);
//   - tamper: the identifier with one bit flipped, at any position, is refused.
//
// Not proven: timing (internal/fuzzutil/timingct does that) and that the blob's
// kek_id field is the one being compared.
func FuzzKEKIDMatchesDifferential(f *testing.F) {
	kek := bytes.Repeat([]byte{7}, KEKSize)
	id, err := tpmKEKID(kek)
	if err != nil {
		f.Fatalf("seed kek id: %v", err)
	}
	last := byte(len(id) - 1)
	lastDiffers := append([]byte(nil), id...)
	lastDiffers[len(id)-1] ^= 0x80
	f.Add(kek, id, byte(0), byte(0))
	f.Add(kek, lastDiffers, byte(7), last)
	f.Add(kek, id[:len(id)-1], byte(0), last)
	f.Add(kek, append(append([]byte(nil), id...), 0), byte(1), byte(0))
	f.Add([]byte{}, []byte{}, byte(0), byte(0))
	f.Add([]byte("short"), []byte(nil), byte(3), byte(5))

	f.Fuzz(func(t *testing.T, kek, want []byte, bit, at byte) {
		id, err := tpmKEKID(kek)
		if err != nil {
			if kekIDMatches(kek, want) {
				t.Fatalf("kekIDMatches accepted a kek the id derivation refused (%v)", err)
			}
			return
		}
		if !kekIDMatches(kek, id) {
			t.Fatalf("positive control: kekIDMatches refused the identifier derived from the same kek")
		}
		if got, ref := kekIDMatches(kek, want), bytes.Equal(id, want); got != ref {
			t.Fatalf("kekIDMatches differs from byte equality: got %v, reference %v (want len %d, id len %d)", got, ref, len(want), len(id))
		}
		bad := append([]byte(nil), id...)
		bad[int(at)%len(bad)] ^= 1 << (bit % 8)
		if kekIDMatches(kek, bad) {
			t.Fatalf("kekIDMatches accepted an identifier with bit %d of byte %d flipped", bit%8, int(at)%len(bad))
		}
	})
}
