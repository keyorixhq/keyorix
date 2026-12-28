package sdkdiff

import (
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/testutil/leakcheck"
)

// TestMain lowers the bcrypt work factor for this package's tests, the way
// server/faultops and server/http do (core.SetBcryptCostForTesting is a test seam:
// the production cost is a package variable nothing outside a test sets, see
// TestBcryptCostIsTestOnly). FuzzSequence builds a fresh world for every leg of
// every input, and each world bootstraps an admin, logs in and creates a member:
// three hashes at cost 12 were 68% of the CPU of a run. Nothing here tests the
// hashing itself; both legs of every comparison use the same cost.
//
// With KX_LEAKCHECK=1 it then fails the run on a leaked goroutine (see
// internal/testutil/leakcheck). Unset, it is m.Run().
func TestMain(m *testing.M) {
	core.SetBcryptCostForTesting(bcrypt.MinCost)
	leakcheck.Main(m)
}
