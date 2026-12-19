package auditverify

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/timingct"
)

// TestTimingOracle_CheckpointSignatureValid measures a signature wrong in its last
// digit against signatures wrong from the first digit. Opt-in: KEYORIX_TIMING=1.
func TestTimingOracle_CheckpointSignatureValid(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	cp := &Checkpoint{ID: 1, ChainedEvents: 10, HeadID: 10, HeadHash: "aa", KeyVersion: "v1"}
	cp.Signature = SignCheckpoint(cp, key)
	res := timingct.Run(t, timingct.Target{
		Name:   "auditverify.CheckpointSignatureValid",
		Fixed:  timingct.NearMatchHex([]byte(cp.Signature)),
		Random: timingct.RandomHex,
		Op: func(in []byte) {
			c := *cp
			c.Signature = string(in)
			_ = CheckpointSignatureValid(&c, key)
		},
	}, timingct.Config{BatchSize: 8})
	if res.Leak {
		t.Fatalf("timing differs by class: %s", res)
	}
}
