package reachcheck

import (
	"os"
	"testing"
)

// TestMain runs the package's tests through Run, as a harness package does.
func TestMain(m *testing.M) {
	os.Exit(Run(m.Run))
}
