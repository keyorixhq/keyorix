package crypto

import (
	"crypto/rand"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/timingct"
)

// TestTimingOracle_KEKIDMatches measures a wrong KEK against the blob's check value,
// near-match key against fresh keys. The check value is a hash of the key, so the
// classes are two kinds of wrong key. Opt-in: KEYORIX_TIMING=1.
func TestTimingOracle_KEKIDMatches(t *testing.T) {
	good := make([]byte, 32)
	if _, err := rand.Read(good); err != nil {
		t.Fatal(err)
	}
	want, err := tpmKEKID(good)
	if err != nil {
		t.Fatal(err)
	}
	res := timingct.Run(t, timingct.Target{
		Name:  "crypto.kekIDMatches",
		Fixed: timingct.NearMatch(good),
		Op:    func(in []byte) { _ = kekIDMatches(in, want) },
	}, timingct.Config{BatchSize: 16})
	if res.Leak {
		t.Fatalf("timing differs by class: %s", res)
	}
}
