package accessplan

import "testing"

// This file exists ONLY to give scripts/check-closures.sh --self-test a real,
// stable test in the migrate module (its own go.mod) to point a calibration row at,
// so it can prove a ./migrate/... row is run inside migrate/ and accepted when the
// test passes. It is not, and should never become, a real closure's proving test: it
// asserts nothing about product behaviour. Never delete or rename it without
// updating the matching case in check-closures.sh's --self-test block.

// TestCheckClosuresSelfTestFixture_MigrateModulePasses always passes.
func TestCheckClosuresSelfTestFixture_MigrateModulePasses(t *testing.T) {
	t.Parallel()
}

// TestCheckClosuresSelfTestFixture_AllSubtestsSkip is a parent test that prints
// `--- PASS` while every one of its subtests skips. Used to prove the checker
// judges leaf subtests and not only the parent verdict: a default-ci row naming
// it is rejected, a pg-gated row is a gated skip while no DSN is available.
func TestCheckClosuresSelfTestFixture_AllSubtestsSkip(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"a", "b"} {
		t.Run(name, func(t *testing.T) {
			t.Skip("check-closures.sh self-test fixture -- every subtest is SUPPOSED to skip")
		})
	}
}

// TestCheckClosuresSelfTestFixture_MixedSubtests has one passing and one
// skipping subtest: something really ran, so a default-ci row is accepted.
func TestCheckClosuresSelfTestFixture_MixedSubtests(t *testing.T) {
	t.Parallel()
	t.Run("passes", func(t *testing.T) {})
	t.Run("skips", func(t *testing.T) {
		t.Skip("check-closures.sh self-test fixture -- this subtest is SUPPOSED to skip")
	})
}
