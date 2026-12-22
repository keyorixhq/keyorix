package faultops

import (
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/reachcheck"
)

// TestMain lowers the bcrypt work factor for this package's tests — see
// server/http/main_test.go's identical rationale. It matters MORE here: the
// STEP 1 profiling pass (profile_iteration_test.go) found bootstrap+login
// alone costs ~394ms of every ~400ms newFaultWorld spends, almost entirely
// bcrypt.GenerateFromPassword/CompareHashAndPassword at the production cost
// (12) — and FuzzStorageFaultOperations builds at least TWO fresh worlds
// (reference + faulted) per single fuzz iteration.
func TestMain(m *testing.M) {
	core.SetBcryptCostForTesting(bcrypt.MinCost)
	finalizeRegisteredOps() // registry_test.go: registered ops join opCatalog after every init()
	code := reachcheck.Run(m.Run)
	cpRemoveTemplates() // crashpoint_harness_test.go: the cached bootstrapped databases
	os.Exit(code)
}
