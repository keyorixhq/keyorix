package http

// fuzz_reset_check_test.go -- checks for the state a model-based fuzz target
// assumes between inputs.
//
// A target that compares responses with an in-memory model (what each principal
// may read) starts every input with an empty model after deleting the principals'
// grants. If that delete fails, or removes nothing, the previous input's grants
// are still in the database and a correct 200 is reported as an authorization
// bypass. An error from a grant or a revoke has the same effect: the statement
// may have committed before the error came back, so "not applied" cannot be
// assumed. Both end the run as INVALID RUN (the wording request_echo_pg_canary
// uses), which is a failure of the harness, not a finding about the product.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// fuzzFataler is the part of testing.TB the checks use, so a test can record the
// fatal instead of failing itself.
type fuzzFataler interface {
	Helper()
	Fatalf(format string, args ...any)
}

// resetFuzzGrants deletes every grant of the given users and proves it: the
// delete must not fail, and a read-back must find no row left.
func resetFuzzGrants(t fuzzFataler, db *gorm.DB, userIDs ...uint) {
	t.Helper()
	if err := db.Exec("DELETE FROM user_roles WHERE user_id IN ?", userIDs).Error; err != nil {
		t.Fatalf("INVALID RUN: reset: deleting the grants of users %v: %v", userIDs, err)
	}
	var left int64
	if err := db.Table("user_roles").Where("user_id IN ?", userIDs).Count(&left).Error; err != nil {
		t.Fatalf("INVALID RUN: reset: reading the grants of users %v back: %v", userIDs, err)
	}
	if left != 0 {
		t.Fatalf("INVALID RUN: reset: %d grant row(s) of users %v remain after the delete, so the model (empty) and the database disagree before the first step", left, userIDs)
	}
}

// fuzzGrantPresent reports whether the whole-project grant (env 0) of roleID on
// projectID is in the database for userID.
func fuzzGrantPresent(t fuzzFataler, db *gorm.DB, what string, userID, roleID, projectID uint) bool {
	t.Helper()
	var n int64
	err := db.Table("user_roles").
		Where("user_id = ? AND role_id = ? AND project_id = ? AND environment_id = 0", userID, roleID, projectID).
		Count(&n).Error
	if err != nil {
		t.Fatalf("INVALID RUN: %s: reading the grant back: %v", what, err)
	}
	return n > 0
}

// requireGrantUnchangedAfterError is called when AssignUserRole or RemoveUserRole
// returned an error. A product refusal leaves the grant as it was, and that is the
// only meaning the model gives an error. An error that came back after the
// statement committed leaves it changed; the model would then be wrong for the
// rest of the input, so the run ends as INVALID RUN instead of guessing.
func requireGrantUnchangedAfterError(t fuzzFataler, db *gorm.DB, op string, opErr error, userID, roleID, projectID uint, before bool) {
	t.Helper()
	if now := fuzzGrantPresent(t, db, op, userID, roleID, projectID); now != before {
		t.Fatalf("INVALID RUN: %s returned %q but the grant changed (present before: %v, now: %v); the real state is not the one the model tracks", op, opErr, before, now)
	}
}

// fatalRecorder stands in for *testing.T: Fatalf records the message and stops
// the calling goroutine's work the way the real one does, by panicking with a
// sentinel that run recovers.
type fatalRecorder struct{ msg string }

type fatalStop struct{}

func (f *fatalRecorder) Helper() {}

func (f *fatalRecorder) Fatalf(format string, args ...any) {
	f.msg = fmt.Sprintf(format, args...)
	panic(fatalStop{})
}

// run reports whether fn called Fatalf.
func (f *fatalRecorder) run(fn func()) (fataled bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(fatalStop); !ok {
				panic(r)
			}
			fataled = true
		}
	}()
	fn()
	return false
}

func TestResetFuzzGrants(t *testing.T) {
	ctx := context.Background()
	w := buildAPIFuzzWorldSQLite(t)
	mode := installUserRolesResetFault(t, w.db)
	ids := []uint{w.principals[0].id, w.principals[1].id, w.principals[2].id}
	grantA := func() {
		t.Helper()
		if err := w.c.AssignUserRole(ctx, 0, ids[0], w.readerRole, core.Scope{ProjectID: w.projAID}, false); err != nil {
			t.Fatalf("seeding a grant: %v", err)
		}
	}

	t.Run("removes grants", func(t *testing.T) {
		grantA()
		rec := &fatalRecorder{}
		if rec.run(func() { resetFuzzGrants(rec, w.db, ids...) }) {
			t.Fatalf("a working reset must not fail the run: %s", rec.msg)
		}
		if fuzzGrantPresent(t, w.db, "check", ids[0], w.readerRole, w.projAID) {
			t.Fatalf("the grant survived the reset")
		}
	})

	t.Run("failed delete is an invalid run", func(t *testing.T) {
		grantA()
		mode.Store(resetFaultError)
		defer mode.Store(resetFaultOff)
		rec := &fatalRecorder{}
		if !rec.run(func() { resetFuzzGrants(rec, w.db, ids...) }) {
			t.Fatalf("a reset whose DELETE failed was accepted")
		}
		if !strings.HasPrefix(rec.msg, "INVALID RUN: reset: deleting") {
			t.Fatalf("unexpected message: %s", rec.msg)
		}
	})

	t.Run("delete that removes nothing is an invalid run", func(t *testing.T) {
		mode.Store(resetFaultNoop)
		defer mode.Store(resetFaultOff)
		rec := &fatalRecorder{}
		if !rec.run(func() { resetFuzzGrants(rec, w.db, ids...) }) {
			t.Fatalf("a reset that left a grant behind was accepted")
		}
		if !strings.HasPrefix(rec.msg, "INVALID RUN: reset: 1 grant row(s)") {
			t.Fatalf("unexpected message: %s", rec.msg)
		}
	})

	t.Run("unreadable state is an invalid run", func(t *testing.T) {
		db := fuzzworld.OpenSQLite(t, sqlitetest.DSN("kxtest_"), 1)
		sqlDB, err := db.DB()
		if err != nil {
			t.Fatalf("db handle: %v", err)
		}
		_ = sqlDB.Close()
		rec := &fatalRecorder{}
		if !rec.run(func() { resetFuzzGrants(rec, db, 1, 2, 3) }) {
			t.Fatalf("a reset against a dead database was accepted")
		}
		rec = &fatalRecorder{}
		if !rec.run(func() { fuzzGrantPresent(rec, db, "grant", 1, 2, 3) }) {
			t.Fatalf("a read-back against a dead database was accepted")
		}
	})
}

func TestRequireGrantUnchangedAfterError(t *testing.T) {
	ctx := context.Background()
	w := buildAPIFuzzWorldSQLite(t)
	uid := w.principals[0].id
	refusal := errors.New("refused")
	check := func(before bool) (fataled bool, msg string) {
		rec := &fatalRecorder{}
		f := rec.run(func() {
			requireGrantUnchangedAfterError(rec, w.db, "grant", refusal, uid, w.readerRole, w.projAID, before)
		})
		return f, rec.msg
	}
	resetFuzzGrants(t, w.db, uid)

	// refusal that changed nothing: the model keeps its value
	if f, msg := check(false); f {
		t.Fatalf("a refused grant that left no row was rejected: %s", msg)
	}
	// error after the grant committed: the row is there, the model says no
	if err := w.c.AssignUserRole(ctx, 0, uid, w.readerRole, core.Scope{ProjectID: w.projAID}, false); err != nil {
		t.Fatalf("seeding a grant: %v", err)
	}
	if f, _ := check(false); !f {
		t.Fatalf("a grant that committed although it returned an error was accepted")
	}
	// refusal that changed nothing, with the grant in place
	if f, msg := check(true); f {
		t.Fatalf("a refused revoke that left the row was rejected: %s", msg)
	}
	// error after the revoke committed: the row is gone, the model says yes
	if err := w.c.RemoveUserRole(ctx, 0, uid, w.readerRole, core.Scope{ProjectID: w.projAID}); err != nil {
		t.Fatalf("removing the grant: %v", err)
	}
	if f, _ := check(true); !f {
		t.Fatalf("a revoke that committed although it returned an error was accepted")
	}
}

// failStatements makes every raw statement containing substr fail while the
// returned switch is on.
func failStatements(t testing.TB, db *gorm.DB, name, substr string) *atomic.Bool {
	t.Helper()
	on := new(atomic.Bool)
	err := db.Callback().Raw().Before("gorm:raw").Register(name, func(tx *gorm.DB) {
		if on.Load() && strings.Contains(tx.Statement.SQL.String(), substr) {
			_ = tx.AddError(errors.New("injected: connection to the database was lost"))
		}
	})
	if err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
	t.Cleanup(func() { _ = db.Callback().Raw().Remove(name) })
	return on
}

func TestLawSystemResetFailureIsInvalidRun(t *testing.T) {
	w := buildAPIFuzzWorldSQLite(t)
	userRoles := installUserRolesResetFault(t, w.db)
	versions := failStatements(t, w.db, "fuzz_reset_check:laws_versions", "DELETE FROM secret_versions")
	newSys := func(rec fuzzFataler) *lawSystem {
		sys := newLawSystem(rec, w, lawBugNone)
		sys.slots[0].objects = []lawObject{{sid: 424242}} // no such secret: the deletes match nothing
		return sys
	}

	rec := &fatalRecorder{}
	if rec.run(newSys(rec).reset) {
		t.Fatalf("a working reset must not fail the run: %s", rec.msg)
	}

	userRoles.Store(resetFaultError)
	rec = &fatalRecorder{}
	if !rec.run(newSys(rec).reset) || !strings.HasPrefix(rec.msg, "INVALID RUN: reset: deleting the grants") {
		t.Fatalf("a failed grant reset was not an invalid run (message %q)", rec.msg)
	}
	userRoles.Store(resetFaultOff)

	versions.Store(true)
	rec = &fatalRecorder{}
	if !rec.run(newSys(rec).reset) || !strings.HasPrefix(rec.msg, "INVALID RUN: reset: deleting the versions") {
		t.Fatalf("a failed secret reset was not an invalid run (message %q)", rec.msg)
	}
}

func TestSoakFuzzTrimFailureIsInvalidRun(t *testing.T) {
	w := buildSoakWorldSQLite(t)
	nodes := failStatements(t, w.db, "fuzz_reset_check:soak_nodes", "DELETE FROM secret_nodes")

	rec := &fatalRecorder{}
	if rec.run(func() { w.fuzzTrim(rec) }) {
		t.Fatalf("a working trim must not fail the run: %s", rec.msg)
	}

	nodes.Store(true)
	rec = &fatalRecorder{}
	if !rec.run(func() { w.fuzzTrim(rec) }) || !strings.HasPrefix(rec.msg, "INVALID RUN: reset: trimming secret_nodes") {
		t.Fatalf("a failed trim was not an invalid run (message %q)", rec.msg)
	}
}
