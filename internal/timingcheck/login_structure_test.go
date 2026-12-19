package timingcheck

// LOGINTIME1: structural (not timing) pin of what a FAILED password login costs in
// storage operations, per class, for the two classes the timing measurement compares
// (docs/fuzzing/login-timing-analysis.md):
//
//	A  an existing user, wrong password
//	B  a missing user
//
// The recorder sits UNDER gorm, on the connection pool, so it sees every statement the
// real storage layer sends and every BEGIN / COMMIT / ROLLBACK, whatever store method
// issued them. (A wrapper over the storage.Storage interface would see only method
// calls, not the transactions and savepoints the methods open, and a repo guard forbids
// a test double embedding the whole interface.)
//
// What this proves: the number and kind of SQL operations the production login code
// issues for each class on the production SQLite dialect, deterministically.
// What it does NOT prove: anything about elapsed time (a statement can cost
// microseconds or milliseconds; the timing harness measures that), PostgreSQL's
// statement shape beyond the documented FOR UPDATE difference, the HTTP layer, the
// async audit goroutine the handler starts after answering (core.LogAuthFailure is
// pinned separately below), or bcrypt cost. It is not a security claim.

import (
	"context"
	"database/sql"
	"io"
	"log"
	"math"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// opRecorder is a gorm.ConnPool that forwards to the real pool and records one
// entry per operation.
type opRecorder struct {
	inner gorm.ConnPool
	mu    *sync.Mutex
	ops   *[]string
}

func (r *opRecorder) rec(s string) {
	r.mu.Lock()
	*r.ops = append(*r.ops, s)
	r.mu.Unlock()
}

var sqlTable = regexp.MustCompile("(?i)(?:from|into|update)\\s+[`\"]?([a-z_0-9]+)")

// classify turns a statement into "read users", "write users", "savepoint", ...
func classify(query string) string {
	q := strings.TrimSpace(query)
	verb := strings.ToUpper(strings.Fields(q)[0])
	table := ""
	if m := sqlTable.FindStringSubmatch(q); m != nil {
		table = m[1]
	}
	switch verb {
	case "SELECT":
		return "read " + table
	case "INSERT", "UPDATE", "DELETE":
		return "write " + table
	default:
		return strings.ToLower(verb)
	}
}

func (r *opRecorder) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return r.inner.PrepareContext(ctx, q)
}
func (r *opRecorder) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	r.rec(classify(q))
	return r.inner.ExecContext(ctx, q, a...)
}
func (r *opRecorder) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	r.rec(classify(q))
	return r.inner.QueryContext(ctx, q, a...)
}
func (r *opRecorder) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	r.rec(classify(q))
	return r.inner.QueryRowContext(ctx, q, a...)
}

// BeginTx makes gorm treat the recorder as a transaction beginner; the returned
// transaction records too, and its Commit / Rollback are recorded.
func (r *opRecorder) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	b, ok := r.inner.(gorm.TxBeginner)
	if !ok {
		panic("recorder: inner pool cannot begin a transaction")
	}
	tx, err := b.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	r.rec("begin")
	return &txRecorder{rp: &opRecorder{inner: tx, mu: r.mu, ops: r.ops}, tx: tx}, nil
}

// txRecorder must NOT expose BeginTx: gorm treats a pool that can begin as "not yet in a
// transaction" and would open a nested one where production (a *sql.Tx) does not.
type txRecorder struct {
	rp *opRecorder
	tx gorm.TxCommitter
}

func (t *txRecorder) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return t.rp.PrepareContext(ctx, q)
}
func (t *txRecorder) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return t.rp.ExecContext(ctx, q, a...)
}
func (t *txRecorder) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	return t.rp.QueryContext(ctx, q, a...)
}
func (t *txRecorder) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	return t.rp.QueryRowContext(ctx, q, a...)
}
func (t *txRecorder) Commit() error   { t.rp.rec("commit"); return t.tx.Commit() }
func (t *txRecorder) Rollback() error { t.rp.rec("rollback"); return t.tx.Rollback() }

// recordingCore is a core over the production SQLite dialect with the recorder
// installed after setup, so setup traffic is never counted.
type recordingCore struct {
	c   *core.KeyorixCore
	ops *[]string
	mu  *sync.Mutex
	rp  *opRecorder
	db  *gorm.DB
}

func newRecordingCore(t *testing.T, lockout bool) *recordingCore {
	t.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	log.SetOutput(io.Discard)
	core.SetBcryptCostForTesting(bcrypt.MinCost)
	db := sqlitetest.OpenWithDialector(t, "kxlogstruct_", sqlitedialect.Open,
		&gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err := db.AutoMigrate(models.AllTestModels()...); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	if lockout {
		// Same shape as the timing target (targets_inproc_test.go newCore): enabled, and
		// a MaxAttempts no test can reach, so a failed attempt is counted but never locks.
		c.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
			Enabled: true, MaxAttempts: math.MaxInt32, Window: 24 * time.Hour,
			BaseCooldown: time.Minute, MaxCooldown: time.Hour,
		})
	}
	c.SetBootstrapToken("tok")
	if _, err := c.BootstrapSystem(context.Background(), &core.BootstrapRequest{
		Username: "timingadmin", Email: "timingadmin@example.com",
		Password: "TimingPassword123!", Token: "tok",
	}); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	rc := &recordingCore{c: c, ops: new([]string), mu: &sync.Mutex{}, db: db}
	rc.rp = &opRecorder{inner: db.ConnPool, mu: rc.mu, ops: rc.ops}
	db.ConnPool = rc.rp
	db.Statement.ConnPool = rc.rp
	return rc
}

// run clears the log, runs fn, and returns the operations it issued.
func (rc *recordingCore) run(fn func()) []string {
	rc.mu.Lock()
	*rc.ops = nil
	rc.mu.Unlock()
	fn()
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]string(nil), *rc.ops...)
}

func (rc *recordingCore) failedLogin(user string) []string {
	return rc.run(func() {
		if _, err := rc.c.VerifyPasswordCredentials(context.Background(), user, "definitely-wrong-password"); err == nil {
			panic("wrong password accepted")
		}
	})
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func count(ops []string, prefix string) int {
	n := 0
	for _, o := range ops {
		if o == prefix {
			n++
		}
	}
	return n
}

// TestLoginStructure_FailedLoginOperationsPerClass pins the storage operations of a
// failed password login for class A (existing user, lockout enabled as in production),
// class B (missing user) and the control A' (existing user, lockout disabled).
//
// The differences it pins, and why each exists:
//
//   - A vs B: A runs the failed-attempt counting transaction (recordFailedLogin,
//     internal/core/login_lockout.go): BEGIN, SELECT users (LockUserForUpdate),
//     UPDATE users (UpdateLoginLockoutState), COMMIT. B runs none of it: there is no row
//     to count against. INTENTIONAL and documented: per-account lockout
//     (login_lockout.go header, ADR-040 amendment, docs/fuzzing/timing-measurement.md
//     "Limits": "the login-existence targets run with per-account lockout enabled").
//
//   - A' vs B: with lockout off the operation lists are identical, which is the proof that
//     the lockout accounting is the WHOLE storage difference between the classes.
//
// No difference here is undocumented. What no document states is that the lockout
// bookkeeping is an existence signal in TIME; see the analysis doc's open question.
func TestLoginStructure_FailedLoginOperationsPerClass(t *testing.T) {
	withLockout := newRecordingCore(t, true)
	// Warm nothing: the lists are shape, not time, and a second call must equal the first.
	a := withLockout.failedLogin("timingadmin")
	a2 := withLockout.failedLogin("timingadmin")
	b := withLockout.failedLogin("no-such-user-timing")
	b2 := withLockout.failedLogin("no-such-user-timing")

	if !eq(a, a2) || !eq(b, b2) {
		t.Fatalf("operation lists are not stable across repeats: A=%v A2=%v B=%v B2=%v", a, a2, b, b2)
	}

	wantA := []string{
		"read users",  // GetUserByUsername (core/auth.go:50, store/local_users.go:191)
		"begin",       // recordFailedLogin -> runOwedAuditMutation -> WithTransaction (login_lockout.go:159)
		"read users",  // LockUserForUpdate (login_lockout.go:162; FOR UPDATE only on PostgreSQL)
		"write users", // UpdateLoginLockoutState (login_lockout.go:187, store/local_users.go:381)
		"commit",
	}
	wantB := []string{
		"read users", // GetUserByUsername (core/auth.go:50): not found
	}
	if !eq(a, wantA) {
		t.Errorf("class A (existing user, wrong password, lockout on) operations changed:\n got %v\nwant %v", a, wantA)
	}
	if !eq(b, wantB) {
		t.Errorf("class B (missing user) operations changed:\n got %v\nwant %v", b, wantB)
	}

	// The bookkeeping is the whole difference: with the lockout off, the two classes
	// issue the same operations. This is the check that the difference is attributable.
	noLockout := newRecordingCore(t, false)
	aOff := noLockout.failedLogin("timingadmin")
	bOff := noLockout.failedLogin("no-such-user-timing")
	if !eq(aOff, bOff) || !eq(aOff, wantB) {
		t.Errorf("with the lockout off the classes must be identical (one users read):\n A=%v\n B=%v", aOff, bOff)
	}

	// Class summary the doc quotes.
	t.Logf("class A: %d reads, %d writes, %d transactions; class B: %d reads, %d writes, %d transactions",
		count(a, "read users"), count(a, "write users"), count(a, "begin"),
		count(b, "read users"), count(b, "write users"), count(b, "begin"))
}

// TestLoginStructure_LockedAccountWritesNothing pins the locked-account path: no
// transaction and no write (only the user read), so once the lock trips the existing-user
// class stops doing the bookkeeping and looks like B in storage terms. This is what limits
// how many class-A samples an attacker can draw per account (the lock is 5 failures per
// 15 minutes in production).
func TestLoginStructure_LockedAccountWritesNothing(t *testing.T) {
	rc := newRecordingCore(t, true)
	rc.c.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: 2, Window: time.Hour, BaseCooldown: time.Hour, MaxCooldown: time.Hour,
	})
	rc.failedLogin("timingadmin")
	tripping := rc.failedLogin("timingadmin") // second failure trips the lock
	// The tripping attempt is two transactions: the lock itself (users write plus the owed
	// pending_audit_events record, committed together) and, after that commit, the settle
	// that appends the account.locked audit row and claims the pending record.
	wantTrip := []string{
		"read users",
		"begin", "read users", "write users", "write pending_audit_events", "commit",
		"begin", "write pending_audit_events", "savepoint", "read audit_events", "write audit_events", "commit",
	}
	if !eq(tripping, wantTrip) {
		t.Errorf("tripping attempt operations changed:\n got %v\nwant %v", tripping, wantTrip)
	}
	locked := rc.failedLogin("timingadmin")
	want := []string{"read users"}
	if !eq(locked, want) {
		t.Errorf("locked account operations changed:\n got %v\nwant %v", locked, want)
	}
}

// TestLoginStructure_HandlerSideAuditIsClassIndependent pins the two things the HTTP login
// handler adds that depend on the username: the async auth.login_failed audit write
// (core.LogAuthFailure, run by goSafe AFTER the response, server/http/handlers/auth.go:293)
// and, synchronously, nothing else. The per-IP admission calls take only the IP. The test
// asserts the audit write has the same operation list for both classes, so the HTTP layer
// adds no storage difference between them. It does not measure what that goroutine costs the
// NEXT request.
func TestLoginStructure_HandlerSideAuditIsClassIndependent(t *testing.T) {
	rc := newRecordingCore(t, true)
	audit := func(user string) []string {
		return rc.run(func() { rc.c.LogAuthFailure(context.Background(), user, "10.9.9.9") })
	}
	a, b := audit("timingadmin"), audit("no-such-user-timing")
	if len(a) == 0 {
		t.Fatalf("LogAuthFailure issued no storage operation: the audit write is not what this test pins")
	}
	if !eq(a, b) {
		t.Errorf("auth.login_failed audit operations depend on the username:\n existing=%v\n missing =%v", a, b)
	}
	admit := func() []string {
		return rc.run(func() {
			rc.c.IsLoginRateLimited(context.Background(), "10.9.9.8")
			rc.c.ReserveLoginAttempt(context.Background(), "10.9.9.8")
		})
	}
	if x, y := admit(), admit(); len(x) == 0 || len(x) != len(y) {
		t.Errorf("per-IP admission operations unstable or empty: %v vs %v", x, y)
	}
}
