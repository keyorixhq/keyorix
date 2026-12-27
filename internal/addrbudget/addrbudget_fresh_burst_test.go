package addrbudget

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// F2, REVIEW-6150-DEEP-1 M1: an address that has not spent its budget is
// bounded too. Before, Admit reserved nothing until the address was spent, so
// a simultaneous burst from a fresh (or refilled) address all reached the
// store; now at most burst of 100 Admits on a fresh key, none of which has
// reached Fail or Refund yet, are admitted.
func TestFailureLimiter_FreshAddressConcurrentBurstBounded(t *testing.T) {
	l := NewFailureLimiter(10, 1, 100)
	frozen := time.Unix(1_700_000_000, 0)
	l.SetClockForTest(func() time.Time { return frozen })
	const addr = "203.0.113.8:5555"

	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if _, ok := l.Admit(addr); ok {
				admitted.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(10), admitted.Load(), "a fresh address admits at most its burst of lookups in flight")
}
