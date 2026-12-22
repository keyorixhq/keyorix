package evidencesink

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/leakcheck"
)

// TestMain runs the package's tests; with KX_LEAKCHECK=1 it then fails the run on a
// leaked goroutine (see internal/testutil/leakcheck). Unset, it is m.Run().
func TestMain(m *testing.M) { leakcheck.Main(m) }
