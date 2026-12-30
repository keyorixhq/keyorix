package license

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/clockcheck"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// TestMinTimeFloorIsClockcheckMinPlausible: pkg/licenseverify cannot import internal/, so the
// floor of a binary without a build date is a copy of clockcheck.MinPlausible; this keeps the
// two equal.
func TestMinTimeFloorIsClockcheckMinPlausible(t *testing.T) {
	if !licenseverify.MinTimeFloor.Equal(clockcheck.MinPlausible) {
		t.Fatalf("licenseverify.MinTimeFloor %s != clockcheck.MinPlausible %s", licenseverify.MinTimeFloor, clockcheck.MinPlausible)
	}
}
