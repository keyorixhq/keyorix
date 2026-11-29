package main

import "testing"

// TestRun drives the example end to end against its in-memory SQLite database,
// so a schema the store needs but the example does not create (every secret
// mutation writes audit rows) fails here and not on a reader's machine.
func TestRun(t *testing.T) {
	if err := run(); err != nil {
		t.Fatalf("run: %v", err)
	}
}
