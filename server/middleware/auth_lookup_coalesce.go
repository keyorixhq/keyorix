package middleware

import (
	"context"
	"sync"
)

// AUTH-LOOKUP-COALESCE-1: concurrent token-cache misses for the SAME token
// share one store lookup.
//
// Every uncached lookup reserves a unit of the per-address failed-token budget
// before the store is asked (INV-MW-failed-token-budget-before-lookup, burst 10).
// A positive cache entry lives validTokenTTL, so a busy client with one valid
// token (200 parallel requests through one machine token) misses the cache for
// that token on every request that arrives while the expired entry is being
// re-validated: the first 10 reserved the budget and the rest were answered 429
// "too many invalid token attempts", Retry-After 60, for a token that was never
// invalid (pre-pilot benchmark, 0.5-13.6 % of write requests at 200 clients).
//
// Here the first miss for a key looks the token up; a miss for the same key that
// arrives while it is in flight waits for it and then reads the cache again. A
// cached result is served by the ordinary cache-hit path (which re-checks
// revocation and liveness for every request, as for any hit). When the
// leader's lookup failed because the store was unavailable or timed out (its
// own client still there), its waiters are answered the same 503 at once
// (AUTH-COALESCE-TAILS-1): a fresh lookup would ask the same failing store, and
// re-coalescing made each waiter sit through up to maxTokenLookupWaits more
// store timeouts before its own. A 503 serves nothing, so no budget or
// revocation check is skipped. With no cached result for any other reason (the
// leader's client went away, a budget refusal, an eviction) the waiters
// coalesce again: one of them leads a fresh lookup that starts after the wake,
// the rest wait for it. After maxTokenLookupWaits such rounds, or once its own
// context is done, a waiter goes through the ordinary lookup, budget
// reservation included.
// An eviction of one token (revoke, clear) abandons the lookup of that token
// only (AUTH-COALESCE-TAILS-1: a client logging in and out in a loop no longer
// cuts coalescing for every other token); a user eviction or a machine flush,
// whose keys are not known here, abandons every lookup in flight. An abandoned
// lookup's result will not be cached, so its waiters look the token up
// themselves at once instead of waiting for a read that predates the change,
// and a later miss starts a new lookup.
//
// The budget is unchanged for distinct tokens, so guessing costs what it did:
// only a repeat of a token already being looked up skips the reservation, and a
// repeat carries no new guess.
type tokenLookup struct {
	key    string
	leader bool
	of     *tokenLookup // a waiter's lookup in flight; nil for the leader
	done   chan struct{}
	once   sync.Once
	// storeUnavailable is set (under tokenLookupsMu) by finishStoreUnavailable
	// while the lookup is still current; an abandoned lookup never sets it.
	storeUnavailable bool
}

// maxTokenLookupWaits bounds how many lookups of the same token one request
// waits for before it does its own (a leader that keeps failing, or evictions
// that keep abandoning lookups, cannot hold a waiter indefinitely).
const maxTokenLookupWaits = 3

var (
	tokenLookupsMu sync.Mutex
	tokenLookups   = map[string]*tokenLookup{}
)

// beginTokenLookup returns the caller's part in the lookup of key: the leader
// (no lookup of key in flight; it must call finish) or a waiter on the one in
// flight.
func beginTokenLookup(key string) *tokenLookup {
	tokenLookupsMu.Lock()
	defer tokenLookupsMu.Unlock()
	if l, ok := tokenLookups[key]; ok {
		return &tokenLookup{key: key, of: l, done: l.done}
	}
	l := &tokenLookup{key: key, leader: true, done: make(chan struct{})}
	tokenLookups[key] = l
	return l
}

// wait blocks until the lookup being waited on has finished or ctx is done.
func (l *tokenLookup) wait(ctx context.Context) {
	select {
	case <-l.done:
	case <-ctx.Done():
	}
}

// finish ends the leader's lookup and wakes its waiters; a no-op for a waiter
// and on a second call. The leader calls it once the result is cached (or
// known not to be), before serving the request.
func (l *tokenLookup) finish() { l.end(false) }

// finishStoreUnavailable is finish for a lookup that failed because the store
// was unavailable or timed out while the leader's own client was still there:
// its waiters answer 503 instead of looking the token up again.
func (l *tokenLookup) finishStoreUnavailable() { l.end(true) }

func (l *tokenLookup) end(storeUnavailable bool) {
	if !l.leader {
		return
	}
	tokenLookupsMu.Lock()
	if tokenLookups[l.key] == l { // not abandoned and replaced by a newer lookup
		delete(tokenLookups, l.key)
		l.storeUnavailable = storeUnavailable
	}
	tokenLookupsMu.Unlock()
	l.once.Do(func() { close(l.done) })
}

// waitedOnStoreUnavailable reports whether the lookup this waiter waited on
// failed with the store unavailable (finishStoreUnavailable, not abandoned).
func (l *tokenLookup) waitedOnStoreUnavailable() bool {
	if l.of == nil {
		return false
	}
	tokenLookupsMu.Lock()
	defer tokenLookupsMu.Unlock()
	return l.of.storeUnavailable
}

// abandonTokenLookup wakes the waiters of the lookup of key in flight, if any,
// and forgets it. Called by a single-token eviction, after it is recorded.
func abandonTokenLookup(key string) {
	tokenLookupsMu.Lock()
	l, ok := tokenLookups[key]
	if ok {
		delete(tokenLookups, key)
	}
	tokenLookupsMu.Unlock()
	if ok {
		l.once.Do(func() { close(l.done) })
	}
}

// abandonTokenLookups wakes the waiters of every lookup in flight and forgets
// those lookups. Called by the evictions whose keys are not known here (user
// eviction, machine flush), after the eviction is recorded.
func abandonTokenLookups() {
	tokenLookupsMu.Lock()
	if len(tokenLookups) == 0 {
		tokenLookupsMu.Unlock()
		return
	}
	abandoned := tokenLookups
	tokenLookups = map[string]*tokenLookup{}
	tokenLookupsMu.Unlock()
	for _, l := range abandoned {
		l.once.Do(func() { close(l.done) })
	}
}
