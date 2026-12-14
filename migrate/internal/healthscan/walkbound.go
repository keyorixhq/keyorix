package healthscan

import (
	"errors"
	"fmt"
)

// The walk bounds below are vaultsource's own (maxWalkDepth, maxWalkLists, maxWalkRequests in
// internal/vaultsource/vault.go; INV-VAULTSOURCE-walk-depth-bounded, -walk-lists-bounded,
// -walk-requests-bounded), mirrored here with the same names and numbers because vaultsource
// keeps them unexported. TestWalkBoundsMirrorVaultsource parses vault.go and fails if either
// copy drifts. Do not invent other numbers: a scan and an import against the same Vault must
// give up on the same tree. See INV-HEALTHSCAN-walk-bounded.
const (
	// maxWalkDepth bounds how deep a KV tree walk recurses.
	maxWalkDepth = 64
	// maxWalkLists bounds how many folder LISTs one walk issues.
	maxWalkLists = 100_000
	// maxWalkRequests bounds every request (LISTs plus reads) one walk or per-key loop issues.
	maxWalkRequests = 2 * maxWalkLists
)

// walkLimits are the bounds one walkBound enforces; a zero field means the package constant.
// Only tests set them (on Client), so a hostile-server test can reach a bound in a few
// requests instead of 200,000.
type walkLimits struct {
	depth, lists, requests int
}

func (l walkLimits) withDefaults() walkLimits {
	if l.depth == 0 {
		l.depth = maxWalkDepth
	}
	if l.lists == 0 {
		l.lists = maxWalkLists
	}
	if l.requests == 0 {
		l.requests = maxWalkRequests
	}
	return l
}

// WalkBoundError is returned when a walk or a per-key loop over server-supplied structure hits
// a bound. It is distinct from a transport or decode error: the Vault answered, and what it
// described is too deep or too large to follow. Checks turn it into a NotChecked entry; the
// plan-access readers return it to their caller. Bound is the constant's name.
type WalkBoundError struct {
	Bound string
	Limit int
	What  string
}

func (e *WalkBoundError) Error() string {
	return fmt.Sprintf("%s (bound %s = %d); the walk stopped and no partial result is reported", e.What, e.Bound, e.Limit)
}

// walkBound carries the counters of ONE walk or loop. It is never shared between checks, so one
// check hitting its bound cannot starve another.
type walkBound struct {
	limits          walkLimits
	lists, requests int
}

func newWalkBound(c *Client) *walkBound {
	return &walkBound{limits: c.limits.withDefaults()}
}

// request counts one HTTP request (a LIST or a read) against the per-walk ceiling. Call it
// immediately before every request issued inside a loop over server-supplied names.
func (b *walkBound) request() error {
	if b.requests++; b.requests > b.limits.requests {
		return &WalkBoundError{Bound: "maxWalkRequests", Limit: b.limits.requests,
			What: fmt.Sprintf("the Vault named more than %d keys, folders, mounts or roles to read (folder LISTs plus reads)", b.limits.requests)}
	}
	return nil
}

// list counts one folder LIST at the given depth (0 for the mount root) and the request that
// carries it.
func (b *walkBound) list(depth int) error {
	if depth > b.limits.depth {
		return &WalkBoundError{Bound: "maxWalkDepth", Limit: b.limits.depth,
			What: fmt.Sprintf("the KV tree is deeper than %d levels", b.limits.depth)}
	}
	if b.lists++; b.lists > b.limits.lists {
		return &WalkBoundError{Bound: "maxWalkLists", Limit: b.limits.lists,
			What: fmt.Sprintf("the KV tree has more than %d folders", b.limits.lists)}
	}
	return b.request()
}

// boundResult converts a WalkBoundError into the NotChecked entry for check id, so a bound hit
// is reported by name instead of folded into a generic "check failed unexpectedly" or into a
// "no findings" result. ok is false for any other error.
func boundResult(id string, err error) (Result, bool) {
	var wb *WalkBoundError
	if !errors.As(err, &wb) {
		return Result{}, false
	}
	return Result{NotChecked: &NotChecked{
		ID:     id,
		Reason: "tree too deep/large: " + wb.Error(),
	}}, true
}

// errResult is Result{Err: err} unless err is a walk bound, which becomes NotChecked.
func errResult(id string, err error) Result {
	if r, ok := boundResult(id, err); ok {
		return r
	}
	return Result{Err: err}
}
