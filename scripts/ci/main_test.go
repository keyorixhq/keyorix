package ci_test

import (
	"os"
	"testing"
)

// TestMain points every select-affected.py run of this binary at one cache
// directory. The tests here run that script (directly, and through mg-narrow and
// mq-slim) a hundred times against one unchanged checkout, and each run used to
// repeat `go list ./...` and the leg table (several seconds apiece, the bulk of
// this package's 20 minutes in the root-4 leg). The tests never edit the tree
// they read; the cache key includes cwd and $PWD, so the symlinked-checkout case
// keeps its own entries. Nothing outside this test binary sets the variable.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "select-affected-cache-")
	if err != nil {
		os.Exit(m.Run())
	}
	if err := os.Setenv("SELECT_AFFECTED_CACHE_DIR", dir); err != nil {
		os.Exit(m.Run())
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
