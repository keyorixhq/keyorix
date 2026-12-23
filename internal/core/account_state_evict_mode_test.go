package core

import "testing"

// TestAccountStateEvictMode pins the auth-cache primitive per target state
// (#5780): a login-blocked or unrecognised state tombstones, a restricted one
// clears (the credential still authenticates as a restricted session on every
// path), active clears as a widening.
func TestAccountStateEvictMode(t *testing.T) {
	for state, want := range map[string]sessionEvictMode{
		AccountSuspended:             evictTombstone,
		AccountDeprovisioned:         evictTombstone,
		"":                           evictTombstone,
		"no-such-state":              evictTombstone,
		AccountPasswordResetRequired: evictClearNarrowing,
		AccountPendingFirstLogin:     evictClearNarrowing,
		AccountActive:                evictClearWidening,
	} {
		if got := accountStateEvictMode(7, state); got != want {
			t.Errorf("accountStateEvictMode(%q) = %d, want %d", state, got, want)
		}
	}
}
