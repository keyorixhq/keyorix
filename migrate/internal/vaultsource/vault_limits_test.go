package vaultsource

import (
	"context"
	"testing"
)

// TestWalkLimitsDefaultToTheConstants pins what the lowered-limit tests in this package rely on:
// a Client built the way production builds one (New, no test override) walks under the package
// constants, whose values healthscan mirrors (TestWalkBoundsMirrorVaultsource).
func TestWalkLimitsDefaultToTheConstants(t *testing.T) {
	c, err := New(context.Background(), Config{Addr: "http://127.0.0.1:1", Mount: "secret", Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := c.newWalkState().limits; got != (walkLimits{lists: maxWalkLists, requests: maxWalkRequests}) {
		t.Fatalf("a real Client walks under %+v, want {lists: %d, requests: %d}", got, maxWalkLists, maxWalkRequests)
	}
	if got := (walkLimits{lists: 7, requests: 9}).withDefaults(); got != (walkLimits{lists: 7, requests: 9}) {
		t.Fatalf("withDefaults overwrote a set limit: %+v", got)
	}
}
