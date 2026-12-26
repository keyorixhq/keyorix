package addrbudget

import (
	"fmt"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":                              "192.0.2.1",
		"192.0.2.1:443":                          "192.0.2.1",
		"::ffff:192.0.2.1":                       "192.0.2.1",
		"[::ffff:192.0.2.1]:80":                  "192.0.2.1",
		"2001:db8:1:2::1":                        "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff:ffff:ffff:ffff]:443": "2001:db8:1:2::/64",
		"2001:DB8:1:2:0:0:0:9":                   "2001:db8:1:2::/64",
		"2001:db8:1:3::1":                        "2001:db8:1:3::/64",
		"::1":                                    "::/64",
		"not-an-ip":                              "not-an-ip",
		"":                                       "",
	} {
		assert.Equal(t, want, Key(in), "Key(%q)", in)
	}
}

// F3: a client owning one /64 cannot mint a fresh budget per address. The
// report's probe sent failures from 1,000,000 addresses of one /64 and got none
// refused; here every address past the burst is refused, and the limiter holds
// one key.
func TestFailureLimiter_OneSlash64IsOneBudget(t *testing.T) {
	l := NewFailureLimiter(10, 1, 1000)
	base := big.NewInt(0).SetBytes(net.ParseIP("2001:db8:aa:bb::").To16())
	frozen := time.Unix(1_700_000_000, 0)
	l.SetClockForTest(func() time.Time { return frozen })
	refused := 0
	const n = 1_000_000
	for i := range n {
		ip := net.IP(big.NewInt(0).Add(base, big.NewInt(int64(i)*7919+1)).Bytes())
		if !l.Record(ip.String()) {
			refused++
		}
	}
	assert.Equal(t, n-10, refused, "one /64 is one budget of 10")
	assert.Equal(t, 1, l.Len())
	// A different /64 has its own budget; the v4-mapped form is the v4 address.
	assert.True(t, l.Record("2001:db8:aa:bc::1"))
	for range 10 {
		require.True(t, l.Record("::ffff:198.51.100.9"))
	}
	assert.False(t, l.Record("198.51.100.9"), "the IPv4-mapped form and the IPv4 form share one budget")
}

// F3: the map is capped. Spraying distinct addresses never grows it past
// maxKeys, and the oldest key is the one evicted.
func TestFailureLimiter_HardCapEvictsLeastRecentlyUsed(t *testing.T) {
	l := NewFailureLimiter(10, 1, 100)
	frozen := time.Unix(1_700_000_000, 0)
	l.SetClockForTest(func() time.Time { return frozen })
	for range 10 {
		l.Record("198.51.100.1") // spend the first key
	}
	require.False(t, l.Record("198.51.100.1"))
	for i := range 10_000 {
		l.Record(fmt.Sprintf("10.%d.%d.1", i/256, i%256))
		require.LessOrEqual(t, l.Len(), 100)
	}
	assert.Equal(t, 100, l.Len())
	assert.True(t, l.Record("198.51.100.1"), "the least recently used key was evicted, which only returns its budget")
}

// Refilled entries are dropped from the back as new keys arrive, so idle
// addresses do not hold the map at its cap.
func TestFailureLimiter_RefilledEntriesAreDropped(t *testing.T) {
	l := NewFailureLimiter(10, 1, 100)
	now := time.Unix(1_700_000_000, 0)
	l.SetClockForTest(func() time.Time { return now })
	for i := range 50 {
		l.Record(fmt.Sprintf("10.0.0.%d", i))
	}
	require.Equal(t, 50, l.Len())
	now = now.Add(2 * time.Second) // one token each: full again
	l.Record("10.0.1.1")
	assert.Equal(t, 1, l.Len())
}

// F2: every Admit reserves a token, so once an address has spent its budget
// Admit lets through at most one lookup per refilled token however many
// arrive at once, and a lookup that did not fail (valid token, transient
// error) hands its token back.
func TestFailureLimiter_SpentAddressAdmitsOnlyPaidLookups(t *testing.T) {
	l := NewFailureLimiter(10, 1, 100)
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	l.SetClockForTest(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	const addr = "203.0.113.7:5555"

	// A lookup that hands its token back costs nothing, however many run
	// one after another.
	for range 50 {
		tk, ok := l.Admit(addr)
		require.True(t, ok)
		assert.True(t, tk.reserved)
		l.Refund(tk)
	}
	for range 10 {
		tk, _ := l.Admit(addr)
		require.True(t, l.Fail(tk))
	}
	tk, ok := l.Admit(addr)
	require.False(t, ok, "spent: refused before the lookup")
	assert.Equal(t, Ticket{}, tk)

	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			if tk, ok := l.Admit(addr); ok {
				admitted.Add(1)
				l.Fail(tk)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), admitted.Load(), "one refilled token admits one lookup, not 64")

	// A valid token in the next slot passes and costs nothing.
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	tk, ok = l.Admit(addr)
	require.True(t, ok)
	l.Refund(tk)
	tk, ok = l.Admit(addr)
	require.True(t, ok, "the refunded token is available again")
	l.Refund(tk)

	// Fully refilled: the whole budget of lookups is available again.
	mu.Lock()
	now = now.Add(20 * time.Second)
	mu.Unlock()
	for i := range 10 {
		_, ok = l.Admit(addr)
		require.True(t, ok, "lookup %d", i)
	}
	_, ok = l.Admit(addr)
	assert.False(t, ok)
}
