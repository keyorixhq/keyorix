package core

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
)

// fakeRaceT records Fatalf and then stops the caller the way testing.T.Fatalf
// does (it never returns), by panicking with fakeRaceStop, which runRace
// recovers. That lets the guard's own verdict be asserted from a passing test.
type fakeRaceT struct {
	fatal []string
}

type fakeRaceStop struct{}

func (f *fakeRaceT) Helper() {}

func (f *fakeRaceT) Fatalf(format string, args ...any) {
	f.fatal = append(f.fatal, fmt.Sprintf(format, args...))
	panic(fakeRaceStop{})
}

// runRace calls raceReplicas on ft and reports whether the guard stopped it.
func runRace(ft *fakeRaceT, opA, opB func() error) (res raceResult, stopped bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(fakeRaceStop); !ok {
				panic(r)
			}
			stopped = true
		}
	}()
	return raceReplicas(ft, opA, opB), false
}

// TestMissingRelationGuard_Matcher pins what the harness guard calls a missing
// table or column and what it leaves alone. The refusals a race test expects
// (ErrLastAdminDeactivation, "role does not exist" style application errors) must
// not trip it; the storage error that made
// TestConcurrency_UpdateSCIMUser_CrossReplicaPostgres_LastAdminGuard vacuous must.
func TestMissingRelationGuard_Matcher(t *testing.T) {
	t.Parallel()
	pgErr := &pgconn.PgError{Code: "42P01", Message: `relation "personal_access_tokens" does not exist`}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"driver error by code", pgErr, true},
		{"driver error wrapped", fmt.Errorf("revoke PATs: %w", fmt.Errorf("tx: %w", pgErr)), true},
		{"undefined column by code", &pgconn.PgError{Code: "42703", Message: `column "x" does not exist`}, true},
		{"flattened table text", errors.New(`ERROR: relation "sessions" does not exist (SQLSTATE 42P01)`), true},
		{"flattened table text, no code", errors.New(`pq: relation "sessions" does not exist`), true},
		{"flattened column text", errors.New(`ERROR: column "name_folded" of relation "projects" does not exist (SQLSTATE 42703)`), true},
		{"last admin refusal", ErrLastAdminDeactivation, false},
		{"application not-found", errors.New("role does not exist"), false},
		{"user not found", errors.New(`user "alice" does not exist`), false},
		{"other SQLSTATE", &pgconn.PgError{Code: "23505", Message: "duplicate key value violates unique constraint"}, false},
		{"deadlock", &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, isMissingRelationErr(tc.err))
		})
	}
}

// TestMissingRelationGuard_RaceReplicasFailsTheTest is the red/green proof for the
// raceReplicas hook: a racer whose operation hits a missing table stops the test
// (the pre-fix UpdateSCIMUser test, whose fixture lacked personal_access_tokens,
// reached its oracle with two such errors), while an ordinary refusal passes
// through to the caller untouched.
func TestMissingRelationGuard_RaceReplicasFailsTheTest(t *testing.T) {
	t.Parallel()
	missing := &pgconn.PgError{Code: "42P01", Message: `relation "personal_access_tokens" does not exist`}

	t.Run("both racers hit a missing table", func(t *testing.T) {
		t.Parallel()
		ft := &fakeRaceT{}
		_, stopped := runRace(ft,
			func() error { return fmt.Errorf("deactivate: %w", missing) },
			func() error { return fmt.Errorf("deactivate: %w", missing) },
		)
		assert.True(t, stopped, "the guard must stop the test")
		if assert.Len(t, ft.fatal, 1, "the guard must stop the test once, on the first bad racer") {
			assert.Contains(t, ft.fatal[0], "racer 1")
			assert.Contains(t, ft.fatal[0], "personal_access_tokens")
		}
	})

	t.Run("only the second racer hits a missing table", func(t *testing.T) {
		t.Parallel()
		ft := &fakeRaceT{}
		_, stopped := runRace(ft, func() error { return nil }, func() error { return missing })
		assert.True(t, stopped)
		if assert.Len(t, ft.fatal, 1) {
			assert.True(t, strings.Contains(ft.fatal[0], "racer 2"), ft.fatal[0])
		}
	})

	t.Run("a refusal and a success are not flagged", func(t *testing.T) {
		t.Parallel()
		ft := &fakeRaceT{}
		res, stopped := runRace(ft, func() error { return nil }, func() error { return ErrLastAdminDeactivation })
		assert.False(t, stopped)
		assert.Empty(t, ft.fatal)
		assert.ErrorIs(t, res.ErrB, ErrLastAdminDeactivation)
	})
}
