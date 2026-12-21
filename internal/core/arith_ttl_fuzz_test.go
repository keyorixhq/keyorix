package core

import (
	"fmt"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/arithcheck"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Arithmetic oracle for lease TTL resolution (ARITH-1).
//
// dynamicTTL turns a caller-supplied seconds value (HTTP ttl_seconds, gRPC
// ttl_seconds) and two configured seconds values into a time.Duration by
// multiplying by time.Second, then clamps it. time.Duration is int64
// nanoseconds, so the multiplication wraps for about 9.2e9 seconds and up. The
// oracle recomputes the whole resolution with math/big (seconds * 1e9 in a big
// integer, clamps as big comparisons) and requires:
//
//   - an override above maxDynamicTTLSeconds is refused, anything else is not;
//   - the returned duration equals the big-integer result exactly, and is
//     never zero or negative (a negative TTL would put ExpiresAt in the past).
//
// Domain: DefaultTTLSeconds and MaxTTLSeconds as CreateDynamicSecretConfig
// accepts them (at most maxDynamicTTLSecondsAsInt). Values above that are
// rejected at creation, so a config row holding one is outside what this
// harness judges. The install-wide ceiling is any int64 nanosecond count.
//
// It does not verify RenewLease's hard cap (lease.IssuedAt plus MaxTTLSeconds,
// which needs storage), the expiry the lease is stored with, or what the
// backend does with the TTL.

var ttlSecond = big.NewInt(int64(time.Second))

func ttlNanos(seconds int) *big.Int {
	return new(big.Int).Mul(arithcheck.Big(seconds), ttlSecond)
}

// dynamicTTLViolation returns the first oracle failure for the inputs, or nil.
func dynamicTTLViolation(resolve func(*KeyorixCore, *models.DynamicSecretConfig, int) (time.Duration, error), override, defaultSec, maxSec int, installMax time.Duration) error {
	c := &KeyorixCore{dynamicMaxLeaseTTL: installMax}
	cfg := &models.DynamicSecretConfig{DefaultTTLSeconds: defaultSec, MaxTTLSeconds: maxSec}

	wantErr := override > maxDynamicTTLSecondsAsInt
	want := big.NewInt(int64(defaultDynamicTTL))
	switch {
	case override > 0 && !wantErr:
		want = ttlNanos(override)
	case override <= 0 && defaultSec > 0:
		want = ttlNanos(defaultSec)
	}
	if maxSec > 0 {
		if m := ttlNanos(maxSec); want.Cmp(m) > 0 {
			want = m
		}
	}
	ceiling := big.NewInt(int64(installMax))
	if installMax <= 0 {
		ceiling = big.NewInt(int64(defaultMaxLeaseTTL))
	}
	if want.Cmp(ceiling) > 0 {
		want = ceiling
	}

	got, err := resolve(c, cfg, override)
	switch {
	case wantErr && err == nil:
		return fmt.Errorf("override %d s is above the %d s ceiling but was accepted (returned %s, Duration product fits: %v)",
			override, int64(maxDynamicTTLSeconds), got, arithcheck.MulFits(time.Duration(override), time.Second))
	case !wantErr && err != nil:
		return fmt.Errorf("override %d s is within the ceiling but was refused: %v", override, err)
	case wantErr:
		return nil
	}
	if got <= 0 {
		return fmt.Errorf("override %d default %d max %d install %d: non-positive TTL %d", override, defaultSec, maxSec, installMax, int64(got))
	}
	if arithcheck.Big(got).Cmp(want) != 0 {
		return fmt.Errorf("override %d default %d max %d install %d: TTL %d ns, reference %s ns", override, defaultSec, maxSec, installMax, int64(got), want)
	}
	return nil
}

// ttlSeedSeconds are the second counts where the Duration product first goes
// wrong, next to the generic boundary table.
func ttlSeedSeconds() []int {
	seeds := arithcheck.Values[int]()
	for _, s := range []int{9223372035, 9223372036, 9223372037, maxDynamicTTLSecondsAsInt - 1, maxDynamicTTLSecondsAsInt, maxDynamicTTLSecondsAsInt + 1} {
		seeds = append(seeds, s)
	}
	return seeds
}

// FuzzDynamicTTLArithmetic compares dynamicTTL with the math/big reference.
func FuzzDynamicTTLArithmetic(f *testing.F) {
	for _, s := range ttlSeedSeconds() {
		f.Add(s, 0, 0, int64(0))
		f.Add(s, 3600, 7200, int64(time.Hour))
		f.Add(0, s, 0, int64(0))
		f.Add(0, 0, s, int64(math.MaxInt64))
		f.Add(1, s, s, int64(1))
	}
	f.Fuzz(func(t *testing.T, override, defaultSec, maxSec int, installMax int64) {
		if defaultSec > maxDynamicTTLSecondsAsInt || maxSec > maxDynamicTTLSecondsAsInt {
			t.Skip("outside the config domain: CreateDynamicSecretConfig refuses these values")
		}
		if err := dynamicTTLViolation((*KeyorixCore).dynamicTTL, override, defaultSec, maxSec, time.Duration(installMax)); err != nil {
			t.Fatal(err)
		}
	})
}

// TestDynamicTTLCeilingFitsDuration is the premise the harness relies on: the
// override ceiling itself, in nanoseconds, is a representable Duration.
func TestDynamicTTLCeilingFitsDuration(t *testing.T) {
	if !arithcheck.MulFits(time.Duration(maxDynamicTTLSecondsAsInt), time.Second) {
		t.Fatalf("maxDynamicTTLSecondsAsInt (%d) seconds does not fit a time.Duration", maxDynamicTTLSecondsAsInt)
	}
	if arithcheck.MulFits(time.Duration(9223372037), time.Second) {
		t.Fatal("reference check: 9223372037 s must not fit a Duration")
	}
}

// plantedDynamicTTL is dynamicTTL without the override ceiling: the
// multiplication wraps for a large override.
func plantedDynamicTTL(c *KeyorixCore, cfg *models.DynamicSecretConfig, override int) (time.Duration, error) {
	ttl := defaultDynamicTTL
	switch {
	case override > 0:
		ttl = time.Duration(override) * time.Second
	case cfg.DefaultTTLSeconds > 0:
		ttl = time.Duration(cfg.DefaultTTLSeconds) * time.Second
	}
	if cfg.MaxTTLSeconds > 0 {
		if m := time.Duration(cfg.MaxTTLSeconds) * time.Second; ttl > m {
			ttl = m
		}
	}
	installMax := c.dynamicMaxLeaseTTL
	if installMax <= 0 {
		installMax = defaultMaxLeaseTTL
	}
	if ttl > installMax {
		ttl = installMax
	}
	return ttl, nil
}

// TestDynamicTTLOracleKillsPlantedMissingCeiling: the planted variant is
// accepted by every override the existing tests pick (up to the ceiling), and
// the boundary seeds above it are reported.
func TestDynamicTTLOracleKillsPlantedMissingCeiling(t *testing.T) {
	for _, override := range []int{1, 60, 3600, 86400, 30 * 86400, maxDynamicTTLSecondsAsInt} {
		if err := dynamicTTLViolation(plantedDynamicTTL, override, 0, 0, 0); err != nil {
			t.Errorf("override %d within the ceiling: planted variant reported: %v", override, err)
		}
	}
	var kills int
	for _, s := range ttlSeedSeconds() {
		if s > maxDynamicTTLSecondsAsInt && dynamicTTLViolation(plantedDynamicTTL, s, 0, 0, 0) != nil {
			kills++
		}
	}
	if kills == 0 {
		t.Fatal("no boundary seed above the ceiling exposed the planted missing ceiling")
	}
}
