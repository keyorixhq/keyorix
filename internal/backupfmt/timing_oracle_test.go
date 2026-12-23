package backupfmt

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/timingct"
)

// TestTimingOracle_VerifyManifestSignature measures a signature wrong in its last
// digit against signatures wrong from the first digit. Opt-in: KEYORIX_TIMING=1.
func TestTimingOracle_VerifyManifestSignature(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	m := Manifest{FormatVersion: 1, Backend: "logical-v1"}
	if err := SignManifest(&m, key); err != nil {
		t.Fatal(err)
	}
	res := timingct.Run(t, timingct.Target{
		Name:   "backupfmt.VerifyManifestSignature",
		Fixed:  timingct.NearMatchHex([]byte(m.Signature)),
		Random: timingct.RandomHex,
		Op: func(in []byte) {
			c := m
			c.Signature = string(in)
			_ = VerifyManifestSignature(c, key)
		},
	}, timingct.Config{BatchSize: 8})
	if res.Leak {
		t.Fatalf("timing differs by class: %s", res)
	}
}
