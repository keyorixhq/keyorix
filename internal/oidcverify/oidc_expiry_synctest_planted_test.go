//go:build synctestplanted

package oidcverify

import (
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// Planted-defect check for FuzzOIDCExpirySchedule (SYNCTEST-HARNESS-1,
// docs/fuzzing/synctest-preregistration.md): an expiry off by one tick. The
// verifier's clock is made to lag the real (bubble) clock by one JWT tick
// (one second, golang-jwt's TimePrecision) through SetClockForTesting, so it
// keeps accepting a token for one second after exp+leeway. The oracle must
// catch it from the hand-written seeds alone, and must stay silent on the
// same seeds against the unmodified verifier (the known-good control, which
// is why this file runs the seeds and the fuzz target itself is never run
// here). Run with: go test -tags synctestplanted -run SynctestPlanted ./internal/oidcverify/

func TestSynctestPlantedOIDCExpiryOffByOneTickIsCaught(t *testing.T) {
	key := oidcScheduleKey(t)
	caught := 0
	for i, seed := range oidcScheduleSeeds() {
		steps := synctestfuzz.Decode(seed, oidcOpCount, oidcMaxSteps, oidcAdvances)
		var err error
		synctestfuzz.Run(t, func(*testing.T) { err = runOIDCSchedule(steps, key, time.Second) })
		if err != nil {
			caught++
			t.Logf("seed %d caught the planted defect: %v", i, err)
			if !strings.Contains(err.Error(), "accepted") && !strings.Contains(err.Error(), "rejected") {
				t.Errorf("seed %d failed for an unexpected reason: %v", i, err)
			}
		}
	}
	if caught == 0 {
		t.Fatal("no seed caught a verifier clock lagging one second: the expiry oracle is blind to an off-by-one-tick expiry")
	}
}

func TestSynctestPlantedOIDCExpiryKnownGoodControl(t *testing.T) {
	key := oidcScheduleKey(t)
	for i, seed := range oidcScheduleSeeds() {
		steps := synctestfuzz.Decode(seed, oidcOpCount, oidcMaxSteps, oidcAdvances)
		var err error
		synctestfuzz.Run(t, func(*testing.T) { err = runOIDCSchedule(steps, key, 0) })
		if err != nil {
			t.Errorf("seed %d fails against the unmodified verifier (oracle false positive): %v", i, err)
		}
	}
}
