// Package addrbudget is the per-address side of the authentication budgets:
// the key every per-address budget counts a client address under (Key), and
// the bounded failed-credential limiter the HTTP middleware and the gRPC
// interceptors each keep one of (FailureLimiter). Neither of those packages
// imports the other, so the shared shape lives here (AUTH-BUDGET-EXACT-1).
package addrbudget

import (
	"container/list"
	"net"
	"sync"
	"time"
)

// ipv6BudgetPrefix is the IPv6 prefix length a per-address budget counts
// under. A /64 is the normal allocation for one host or one customer line: a
// client that owns one can pick any of its 2^64 addresses, so keying by the
// full address gave it no budget at all (F3).
const ipv6BudgetPrefix = 64

// Key returns the key a per-address budget counts addr under. addr may carry
// a port ("[2001:db8::1]:443", "192.0.2.1:80").
//
//   - an IPv4 address counts as itself ("192.0.2.1");
//   - an IPv4-mapped IPv6 address counts as its IPv4 address
//     ("::ffff:192.0.2.1" -> "192.0.2.1"), so one client cannot hold two budgets;
//   - any other IPv6 address counts as its /64 network ("2001:db8:1:2::/64").
//
// A value that is not an IP address is returned as is, without its port. Clients
// that share a /64 share a budget, the way clients behind one IPv4 NAT address
// always have. Only budget keys use this: audit events and logs keep the full
// address.
func Key(addr string) string {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(ipv6BudgetPrefix, 8*net.IPv6len)).String() + "/64"
}

// FailureLimiter is a per-address budget of failed credential checks: a token
// bucket per Key (burst tokens, refilling at perSecond), at most maxKeys keys.
// Safe for concurrent use.
//
// It is asked twice per credential check:
//
//   - Admit, BEFORE the store is asked. An address that has not spent its
//     budget is admitted without a reservation, as before, so a burst of
//     legitimate cache misses behind one address is never refused for being
//     concurrent. Once the address has spent its budget, Admit reserves one
//     token per lookup and refuses when there is none: a spent address costs
//     no store work (F2), however many requests it sends at once.
//   - Fail, when the store judged the credential invalid; Refund otherwise (a
//     valid credential or a transient store error hands a reserved token back,
//     so it costs nothing).
//
// Bounded (F3): an entry whose bucket has refilled is the same as no entry and
// is dropped from the least recently used end as new keys arrive, and beyond
// maxKeys the least recently used key is evicted. Eviction only ever returns a
// budget to an address; it never refuses anyone.
type FailureLimiter struct {
	mu        sync.Mutex
	burst     float64
	perSecond float64
	maxKeys   int
	now       func() time.Time
	lru       *list.List               // front = most recently used; values *failureEntry
	byKey     map[string]*list.Element // key -> element in lru
}

type failureEntry struct {
	key    string
	tokens float64
	at     time.Time // when tokens was last brought up to date
	// spent is set when the bucket runs out and cleared when it is full
	// again: while it is set, every lookup must reserve a token first.
	spent bool
}

// Ticket is one admitted credential check, handed back to Fail or Refund.
type Ticket struct {
	key      string
	reserved bool
}

// NewFailureLimiter returns a limiter allowing burst failures per address,
// refilling at perSecond, holding at most maxKeys addresses.
func NewFailureLimiter(burst int, perSecond float64, maxKeys int) *FailureLimiter {
	return &FailureLimiter{
		burst:     float64(burst),
		perSecond: perSecond,
		maxKeys:   max(maxKeys, 1),
		now:       time.Now,
		lru:       list.New(),
		byKey:     map[string]*list.Element{},
	}
}

// Admit reports whether a credential presented from addr may be looked up in
// the store. A refused request must be answered 429 without any lookup.
func (l *FailureLimiter) Admit(addr string) (Ticket, bool) {
	key := Key(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	el, ok := l.byKey[key]
	if !ok {
		return Ticket{key: key}, true
	}
	e := el.Value.(*failureEntry)
	l.refill(e)
	if !e.spent {
		return Ticket{key: key}, true
	}
	l.lru.MoveToFront(el)
	if e.tokens < 1 {
		return Ticket{}, false
	}
	e.tokens--
	return Ticket{key: key, reserved: true}, true
}

// Fail counts a credential the store judged invalid and reports whether the
// answer may still be the ordinary 401 (true) or must be 429 (false). A ticket
// Admit reserved a token for has paid already.
func (l *FailureLimiter) Fail(t Ticket) bool {
	if t.reserved {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.touch(t.key)
	l.refill(e)
	if e.tokens < 1 {
		e.spent = true
		return false
	}
	e.tokens--
	if e.tokens < 1 {
		e.spent = true
	}
	return true
}

// Record is Fail for a check that needed no store lookup, so had no Admit.
func (l *FailureLimiter) Record(addr string) bool {
	return l.Fail(Ticket{key: Key(addr)})
}

// Refund hands back the token Admit reserved, for a lookup that did not judge
// the credential invalid. A ticket without a reservation is a no-op.
func (l *FailureLimiter) Refund(t Ticket) {
	if !t.reserved {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	el, ok := l.byKey[t.key]
	if !ok {
		return
	}
	e := el.Value.(*failureEntry)
	l.refill(e)
	e.tokens = min(l.burst, e.tokens+1)
}

// Len is the number of addresses currently tracked.
func (l *FailureLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lru.Len()
}

// Reset forgets every address. Test servers in one process share a limiter
// and all dial from one address; production code never calls it.
func (l *FailureLimiter) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lru.Init()
	l.byKey = map[string]*list.Element{}
}

// SetClockForTest replaces the limiter's clock.
func (l *FailureLimiter) SetClockForTest(now func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = now
}

// refill brings e's tokens up to now. Caller holds l.mu.
func (l *FailureLimiter) refill(e *failureEntry) {
	now := l.now()
	if d := now.Sub(e.at); d > 0 {
		e.tokens = min(l.burst, e.tokens+d.Seconds()*l.perSecond)
	}
	e.at = now
	if e.tokens >= l.burst {
		e.spent = false
	}
}

// full reports whether e's bucket has refilled, so dropping it changes
// nothing. Caller holds l.mu.
func (l *FailureLimiter) full(e *failureEntry, now time.Time) bool {
	return e.tokens+now.Sub(e.at).Seconds()*l.perSecond >= l.burst
}

// touch returns key's entry, moved to the front, creating it with a full
// bucket when absent. Before creating one it drops refilled entries from the
// least recently used end and then evicts beyond maxKeys, so the map never
// holds more than maxKeys keys and never scans the whole map. Caller holds l.mu.
func (l *FailureLimiter) touch(key string) *failureEntry {
	if el, ok := l.byKey[key]; ok {
		l.lru.MoveToFront(el)
		return el.Value.(*failureEntry)
	}
	now := l.now()
	for back := l.lru.Back(); back != nil && l.full(back.Value.(*failureEntry), now); back = l.lru.Back() {
		l.remove(back)
	}
	for l.lru.Len() >= l.maxKeys {
		l.remove(l.lru.Back())
	}
	e := &failureEntry{key: key, tokens: l.burst, at: now}
	l.byKey[key] = l.lru.PushFront(e)
	return e
}

// remove drops el. Caller holds l.mu.
func (l *FailureLimiter) remove(el *list.Element) {
	delete(l.byKey, el.Value.(*failureEntry).key)
	l.lru.Remove(el)
}
