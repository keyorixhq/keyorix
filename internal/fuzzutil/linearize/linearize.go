// Package linearize records concurrent operation histories and checks each one
// against a sequential model: a history is accepted only if SOME sequential order
// of its operations, consistent with their real-time order (an operation that
// returned before another was invoked stays before it), explains every result.
//
// The search itself is porcupine's (github.com/anishathalye/porcupine, already a
// test dependency of this module and used by FuzzConcurrentOpsLinearizable and the
// pool fuzzers); this package adds what those harnesses each re-wrote by hand: a
// goroutine-safe recorder with one history per register, final-state probes that
// are ordered after every recorded operation, a readable failure report, and three
// models for the check-then-act shapes in docs/fuzzing/race-oracle.md:
//
//   - Set: one key that is present or absent (create vs create with a unique key,
//     delete vs read, delete vs list).
//   - Decision: a request that leaves "pending" exactly once (approve vs reject),
//     with a probe of the grant the approval carries.
//   - Revocable: a credential that is live until revoked (revoke vs use).
//
// Every model treats an output it does not name (an untyped error, an unexpected
// status) as illegal: a sequential run answers with one of the named outcomes, so
// such a result is not explained by any order. Callers encode it with Unexpected.
//
// Test-only: nothing outside *_test.go files may import this package
// (TestLinearizeImportedOnlyFromTests).
package linearize

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/anishathalye/porcupine"
)

// Recorder collects one history per register key. Safe for concurrent use; the
// call and return timestamps are taken outside its lock, right around the operation.
type Recorder struct {
	start time.Time
	mu    sync.Mutex
	hist  map[string][]porcupine.Operation
}

// NewRecorder returns an empty recorder whose clock starts now.
func NewRecorder() *Recorder {
	return &Recorder{start: time.Now(), hist: map[string][]porcupine.Operation{}}
}

func (r *Recorder) now() int64 { return time.Since(r.start).Nanoseconds() }

// Do runs fn as client's operation on register key and records it with fn's
// output. When fn returns record=false the operation is left out of the history:
// use it only for an operation that cannot have changed the register (a refusal
// the caller has already classified as "did nothing"), never to hide an outcome.
func (r *Recorder) Do(key string, client int, input any, fn func() (output any, record bool)) {
	call := r.now()
	out, record := fn()
	ret := r.now()
	if !record {
		return
	}
	r.mu.Lock()
	r.hist[key] = append(r.hist[key], porcupine.Operation{ClientId: client, Input: input, Call: call, Output: out, Return: ret})
	r.mu.Unlock()
}

// Keys returns the recorded register keys in sorted order.
func (r *Recorder) Keys() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	keys := make([]string, 0, len(r.hist))
	for k := range r.hist {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// History returns a copy of key's history.
func (r *Recorder) History(key string) []porcupine.Operation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.hist[key])
}

// Verdict is the outcome of Check.
type Verdict int

const (
	// Linearizable: some sequential order explains the history.
	Linearizable Verdict = iota
	// Violation: no sequential order explains it.
	Violation
	// Inconclusive: the search timed out. Not evidence of a bug; callers log it.
	Inconclusive
)

// Check decides whether history is linearizable under model. On Violation the
// report lists every operation with its interval, for the failure message.
func Check(model porcupine.Model, history []porcupine.Operation, timeout time.Duration) (Verdict, string) {
	if len(history) == 0 {
		return Linearizable, ""
	}
	switch porcupine.CheckOperationsTimeout(model, history, timeout) {
	case porcupine.Ok:
		return Linearizable, ""
	case porcupine.Unknown:
		return Inconclusive, fmt.Sprintf("search timed out after %s over %d operations", timeout, len(history))
	}
	ops := slices.Clone(history)
	slices.SortStableFunc(ops, func(a, b porcupine.Operation) int { return int(a.Call - b.Call) })
	var sb strings.Builder
	sb.WriteString("no sequential order explains this history:\n")
	for _, op := range ops {
		fmt.Fprintf(&sb, "  client %d [%d,%d] %s\n", op.ClientId, op.Call, op.Return, model.DescribeOperation(op.Input, op.Output))
	}
	return Violation, sb.String()
}

// Unexpected encodes an outcome a model does not name; every model rejects it.
func Unexpected(err error) string { return "unexpected: " + err.Error() }

// --- Set -------------------------------------------------------------------

// SetOp is an operation on one key of a set.
type SetOp string

// Set operations and their legal outputs (strings).
const (
	SetCreate SetOp = "create" // -> "created" when absent, "exists" when present
	SetDelete SetOp = "delete" // -> "deleted" when present, "absent" when absent
	SetProbe  SetOp = "probe"  // -> "present" or "absent", matching the state
)

// SetModel is a single key that starts present or absent.
func SetModel(initiallyPresent bool) porcupine.Model {
	return porcupine.Model{
		Init: func() any { return initiallyPresent },
		Step: func(state, input, output any) (bool, any) {
			present, out := state.(bool), output.(string)
			switch input.(SetOp) {
			case SetCreate:
				return out == pick(present, "exists", "created"), true
			case SetDelete:
				return out == pick(present, "deleted", "absent"), false
			default:
				return out == pick(present, "present", "absent"), present
			}
		},
		DescribeOperation: describe,
	}
}

// --- Decision --------------------------------------------------------------

// DecisionOp is an operation on one request that is decided at most once.
type DecisionOp string

// Decision operations and their legal outputs (strings).
const (
	DecideApprove DecisionOp = "approve" // -> "ok" when pending (now approved), "refused" otherwise
	DecideReject  DecisionOp = "reject"  // -> "ok" when pending (now rejected), "refused" otherwise
	DecideGrant   DecisionOp = "grant?"  // -> "granted" iff approved, else "denied"
	DecideState   DecisionOp = "state?"  // -> "pending", "approved" or "rejected"
)

// DecisionModel is a request that starts pending and is approved or rejected once;
// the grant an approval carries is visible exactly while the state is approved.
func DecisionModel() porcupine.Model {
	return porcupine.Model{
		Init: func() any { return "pending" },
		Step: func(state, input, output any) (bool, any) {
			st, out := state.(string), output.(string)
			switch op := input.(DecisionOp); op {
			case DecideApprove, DecideReject:
				if st != "pending" {
					return out == "refused", st
				}
				return out == "ok", pick(op == DecideApprove, "approved", "rejected")
			case DecideGrant:
				return out == pick(st == "approved", "granted", "denied"), st
			default:
				return out == st, st
			}
		},
		DescribeOperation: describe,
	}
}

// --- Revocable -------------------------------------------------------------

// RevokeOp is an operation on one revocable credential.
type RevokeOp string

// Revocable operations and their legal outputs (strings).
const (
	Revoke RevokeOp = "revoke" // -> "revoked" when live; "revoked" or "absent" once revoked
	Use    RevokeOp = "use"    // -> "allowed" iff live, else "denied"
)

// RevocableModel is a credential that is live until the first revoke. A repeated
// revoke may answer either way (idempotent success or not-found); a use after the
// first revoke took effect must be denied.
func RevocableModel() porcupine.Model {
	return porcupine.Model{
		Init: func() any { return true },
		Step: func(state, input, output any) (bool, any) {
			live, out := state.(bool), output.(string)
			if input.(RevokeOp) == Revoke {
				return out == "revoked" || (!live && out == "absent"), false
			}
			return out == pick(live, "allowed", "denied"), live
		},
		DescribeOperation: describe,
	}
}

func pick(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

func describe(input, output any) string { return fmt.Sprintf("%v -> %v", input, output) }
