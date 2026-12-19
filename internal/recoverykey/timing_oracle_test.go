package recoverykey

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/timingct"
)

// TestTimingOracle_Verify measures Verify on fresh key/hash pairs: class 0 is a key
// with the hash of that same key (accepted), class 1 a key with the hash of another key
// (rejected). The key is hashed before the compare, so there is no prefix to steer;
// the check is that accept and reject cost the same. Both classes use fresh inputs
// because a repeated key trains the input normalisation branches. Opt-in: KEYORIX_TIMING=1.
func TestTimingOracle_Verify(t *testing.T) {
	probe, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	keyLen := len(probe)
	gen := func(dst []byte, wrongHash bool) {
		k, err := Generate()
		if err != nil || len(k) != keyLen {
			t.Fatalf("Generate: %v (len %d, want %d)", err, len(k), keyLen)
		}
		hashed := k
		if wrongHash {
			if hashed, err = Generate(); err != nil {
				t.Fatal(err)
			}
		}
		copy(dst, k)
		copy(dst[keyLen:], Hash(hashed))
	}
	res := timingct.Run(t, timingct.Target{
		Name:   "recoverykey.Verify",
		Fixed:  make([]byte, keyLen+len(Hash(probe))),
		Class0: func(dst []byte) { gen(dst, false) },
		Random: func(dst []byte) { gen(dst, true) },
		Op:     func(in []byte) { _ = Verify(string(in[:keyLen]), string(in[keyLen:])) },
	}, timingct.Config{Batches: 30000, BatchSize: 8})
	if res.Leak {
		t.Fatalf("timing differs by class: %s", res)
	}
}
