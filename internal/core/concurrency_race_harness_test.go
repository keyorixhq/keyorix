// concurrency_race_harness_test.go — GUARD-2's reusable barrier helper for
// cross-replica check-then-act race tests.
//
// By the time GUARD-2 started, more than a dozen concurrency_*_postgres_test.go
// files in this package had each hand-rolled the identical shape: a
// sync.WaitGroup, a close(chan struct{}) barrier so neither goroutine can
// start before the other, then wg.Wait() — see
// concurrency_sod_grant_postgres_test.go,
// concurrency_break_glass_project_postgres_test.go, and
// concurrency_dual_control_approval_postgres_test.go for three independent
// copies of the same ~15 lines. raceReplicas below factors that mechanical
// part into one place so a new gap-closing test doesn't hand-roll a 13th
// copy, and a bug in the barrier logic itself (e.g. a goroutine leak, or a
// race in the harness that masks a real one) gets fixed once for every
// caller.
//
// "Many rounds" (GUARD-2's brief): a race's actual interleaving depends on OS
// goroutine scheduling, not a fixed inherent window — a race that only
// manifests 1 time in 20 needs repetition to surface reliably. Rather than a
// rounds parameter baked into this helper (which would force every caller to
// also thread a per-round fixture-reset callback through it, when most
// fixtures here are cheap to just rebuild from scratch), repetition is done
// the same way this package's own red/green proofs already run it: `go test
// -run <name> -count=20`, re-running the whole test (fixture setup included)
// N times. See GUARD-2's PR body for a live 10/10 reproduction this way.
//
// This deliberately does NOT replace each test's own oracle/invariant check —
// "what the invariant is" differs per decision (exactly one of a toxic SoD
// pair, never zero admins, a revoked credential never authenticates again,
// at most one winner of a unique name...). Callers build their own
// independent-connection replicas with postgres_contention_helpers_test.go's
// pgOpen/pgIsolatedSchemaDSN (own *gorm.DB, own LocalStorage, own
// *KeyorixCore per simulated replica — sharing a *KeyorixCore across
// "replicas" would make the race prove nothing, see that file's own header)
// and pass closures bound to each replica's core; this file only releases
// them at the same instant and assembles the results.
//
// Missing-relation guard (VACUOUS-PG-TESTS-1): a racer that fails with "relation
// ... does not exist" (SQLSTATE 42P01, or 42703 for a column) never ran the code
// under test: the hand-picked AutoMigrate list of its fixture lacks a table the
// operation writes. Both racers then fail the same way, no state changes, and an
// invariant that only says "at least one survives" holds by accident (that is how
// TestConcurrency_UpdateSCIMUser_CrossReplicaPostgres_LastAdminGuard passed
// without ever racing). raceReplicas, and any hand-rolled racer through
// failOnMissingRelation, stops the test on such an error before the caller's
// oracle can read it as a refusal.
package core

import (
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5/pgconn"
)

// raceResult is the pair of outcomes raceReplicas hands back for the caller's
// own invariant check.
type raceResult struct {
	ErrA, ErrB error
}

// raceBarrierT is the subset of *testing.T this file needs, so callers in
// both *testing.T and *testing.F contexts (e.g. a future fuzz target) can use
// it without this file depending on the concrete type.
type raceBarrierT interface {
	Helper()
	Fatalf(format string, args ...any)
}

// missingRelationText matches the server text of an undefined table or column
// for errors that lost their *pgconn.PgError in wrapping (a string-flattened
// storage error): `relation "x" does not exist`, `column "c" of relation "x"
// does not exist`, or either SQLSTATE spelled out.
var missingRelationText = regexp.MustCompile(
	`SQLSTATE 42(P01|703)|\b(relation|table|column) "[^"]*"( of relation "[^"]*")? does not exist`)

// isMissingRelationErr reports whether err says a table or column the statement
// names is not in the schema: SQLSTATE 42P01 (undefined_table) or 42703
// (undefined_column), by code when the driver error is still in the chain and by
// text otherwise. A "does not exist" about a role, a row or a user is not one.
func isMissingRelationErr(err error) bool {
	if err == nil {
		return false
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && (pgErr.Code == "42P01" || pgErr.Code == "42703") {
		return true
	}
	return missingRelationText.MatchString(err.Error())
}

// failOnMissingRelation stops the test when any of errs is a missing-relation
// error. label names the operation in the message. Call it on every racer error
// before the test's own oracle reads the errors: a nil check on a "refused"
// error cannot tell a refusal from a schema that lacks the table.
func failOnMissingRelation(t raceBarrierT, label string, errs ...error) {
	t.Helper()
	for i, err := range errs {
		if isMissingRelationErr(err) {
			t.Fatalf("%s: racer %d failed on a missing table or column, so the code under test never ran "+
				"(the fixture's schema lacks it; migrate with kxstorage.AllModels() or pgMigratedDatabaseDSN): %v",
				label, i+1, err)
		}
	}
}

// raceReplicas runs opA and opB concurrently, released from the same closed
// channel so neither can start before the other, and blocks until both have
// returned. It fails the test when either returns a missing-relation error
// (failOnMissingRelation).
func raceReplicas(t raceBarrierT, opA, opB func() error) raceResult {
	t.Helper()
	var res raceResult
	done := make(chan struct{})
	start := make(chan struct{})
	go func() {
		<-start
		res.ErrA = opA()
		done <- struct{}{}
	}()
	go func() {
		<-start
		res.ErrB = opB()
		done <- struct{}{}
	}()
	close(start)
	<-done
	<-done
	failOnMissingRelation(t, "raceReplicas", res.ErrA, res.ErrB)
	return res
}
