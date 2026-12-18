//go:build timingcheck

package timingcheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// sink keeps the planted work from being optimised away.
var sink uint64

//go:noinline
func spin() {
	for i := range 6 {
		sink += uint64(i) * 2654435761
	}
}

// plantedEqual is the deliberately leaky comparison of the POSITIVE control: it exits
// at the first differing byte and does a little work per matching byte, so the time
// grows with the length of the matching prefix. It exists only in this test package;
// no production code calls it.
//
//go:noinline
func plantedEqual(a, b []byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
		spin()
	}
	return true
}

// compareInstance drives plantedEqual. mode selects what each class prepares.
type compareInstance struct {
	secret, cand [32]byte
	prep         func(c Class, secret []byte, cand []byte)
}

func (ci *compareInstance) Prepare(c Class) { ci.prep(c, ci.secret[:], ci.cand[:]) }
func (ci *compareInstance) Do() int {
	if plantedEqual(ci.secret[:], ci.cand[:]) {
		return 1
	}
	return 0
}

func newCompare(prep func(c Class, secret, cand []byte)) func() (Instance, func(), error) {
	return func() (Instance, func(), error) {
		ci := &compareInstance{prep: prep}
		if _, err := rand.Read(ci.secret[:]); err != nil {
			return nil, nil, err
		}
		return ci, nil, nil
	}
}

// matchPrefix31 makes cand equal secret except in the last byte (the slowest mismatch).
func matchPrefix31(secret, cand []byte) {
	copy(cand, secret)
	cand[31] ^= 0xff
}

func inprocControls(n int) []Target {
	return []Target{
		{
			Name: "control/null/inproc", Surface: SurfaceInProc, Kind: KindControlNull,
			ClassA: "31-byte matching prefix", ClassB: "31-byte matching prefix (same class)",
			N: n, Batch: 1, CheckOutcome: true, WantA: 0, WantB: 0,
			New: newCompare(func(_ Class, secret, cand []byte) { matchPrefix31(secret, cand) }),
		},
		{
			Name: "control/positive/inproc", Surface: SurfaceInProc, Kind: KindControlPositive,
			ClassA: "31-byte matching prefix", ClassB: "mismatch at byte 0",
			PlantedEffectN: "early-exit compare with ~6 spin iterations per matching byte (tens to hundreds of ns)",
			N:              n, Batch: 1, CheckOutcome: true, WantA: 0, WantB: 0,
			New: newCompare(func(c Class, secret, cand []byte) {
				if c == ClassA {
					matchPrefix31(secret, cand)
					return
				}
				copy(cand, secret)
				cand[0] ^= 0xff
			}),
		},
	}
}

// ---- recoverykey.Verify (internal/recoverykey/recoverykey.go:136) ----

type recoveryInstance struct {
	key, stored string
	wrong       string // one fixed wrong key: fixed-vs-fixed, so input variety is not a confounder
	cur         string
}

func (r *recoveryInstance) Prepare(c Class) {
	if c == ClassA {
		r.cur = r.key
		return
	}
	r.cur = r.wrong
}

func (r *recoveryInstance) Do() int {
	if recoverykey.Verify(r.cur, r.stored) {
		return 1
	}
	return 0
}

func recoveryTarget(n int) Target {
	return Target{
		Name: "inproc/recoverykey.Verify", Surface: SurfaceInProc, Kind: KindTarget,
		Code:   []string{"internal/recoverykey/recoverykey.go:136", "internal/recoverykey/recoverykey.go:141"},
		ClassA: "correct recovery key", ClassB: "one fixed well-formed wrong key",
		N: n, Batch: 8, CheckOutcome: true, WantA: 1, WantB: 0,
		New: func() (Instance, func(), error) {
			ri := &recoveryInstance{}
			var err error
			if ri.key, err = recoverykey.Generate(); err != nil {
				return nil, nil, err
			}
			ri.stored = recoverykey.Hash(ri.key)
			if ri.wrong, err = recoverykey.Generate(); err != nil {
				return nil, nil, err
			}
			return ri, nil, nil
		},
	}
}

// ---- backupfmt.VerifyManifestSignature (internal/backupfmt/manifest_sign.go:61) ----

type manifestInstance struct {
	m             backupfmt.Manifest
	key           []byte
	sigFirstWrong string
	sigLastWrong  string
	cur           backupfmt.Manifest
}

func (mi *manifestInstance) Prepare(c Class) {
	mi.cur = mi.m
	if c == ClassA {
		mi.cur.Signature = mi.sigLastWrong
	} else {
		mi.cur.Signature = mi.sigFirstWrong
	}
}

func (mi *manifestInstance) Do() int {
	if backupfmt.VerifyManifestSignature(mi.cur, mi.key) {
		return 1
	}
	return 0
}

func flipHex(s string, i int) string {
	b := []byte(s)
	if b[i] == '0' {
		b[i] = '1'
	} else {
		b[i] = '0'
	}
	return string(b)
}

func manifestTarget(n int) Target {
	return Target{
		Name: "inproc/backupfmt.VerifyManifestSignature", Surface: SurfaceInProc, Kind: KindTarget,
		Code:   []string{"internal/backupfmt/manifest_sign.go:61", "internal/backupfmt/manifest_sign.go:73"},
		ClassA: "signature wrong only in its last hex char", ClassB: "signature wrong in its first hex char",
		N: n, Batch: 1, CheckOutcome: true, WantA: 0, WantB: 0,
		New: func() (Instance, func(), error) {
			mi := &manifestInstance{key: make([]byte, 32)}
			if _, err := rand.Read(mi.key); err != nil {
				return nil, nil, err
			}
			mi.m = backupfmt.Manifest{FormatVersion: 1, Backend: "sqlite", CreatedAt: time.Unix(1700000000, 0).UTC()}
			if err := backupfmt.SignManifest(&mi.m, mi.key); err != nil {
				return nil, nil, err
			}
			sig := mi.m.Signature
			if _, err := hex.DecodeString(sig); err != nil || len(sig) != 64 {
				return nil, nil, fmt.Errorf("unexpected signature %q", sig)
			}
			mi.m.Signature = ""
			mi.sigFirstWrong, mi.sigLastWrong = flipHex(sig, 0), flipHex(sig, 63)
			return mi, nil, nil
		},
	}
}

// ---- core.VerifyPasswordCredentials (internal/core/auth.go:49) ----

// newCore builds a KeyorixCore over a fresh SQLite database with the real storage
// layer, the way server/http/integration_test.go does.
func newCore(tb testing.TB) *core.KeyorixCore {
	tb.Helper()
	// Silent logger: gorm logs "record not found" for a missing user on stderr INSIDE
	// the timed region, which would be a class-dependent cost of the harness itself.
	db := sqlitetest.OpenWithConfig(tb, "kxtiming_", &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err := db.AutoMigrate(models.AllTestModels()...); err != nil {
		tb.Fatalf("migrate: %v", err)
	}
	if err := db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS uniq_users_email_active " +
		"ON users (LOWER(email)) WHERE deleted_at IS NULL AND email <> ''").Error; err != nil {
		tb.Fatalf("index: %v", err)
	}
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	// Production enables per-account lockout (server/wire_login_security.go), so a wrong
	// password for an existing user also runs the failed-attempt counting transaction
	// (recordFailedLogin). NewKeyorixCore leaves it off; turn it on with a MaxAttempts
	// no run can reach, so class A keeps taking that path and never trips the lock
	// (a locked account would short-circuit to the dummy hash and hide the write).
	c.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: math.MaxInt32, Window: 24 * time.Hour,
		BaseCooldown: time.Minute, MaxCooldown: time.Hour,
	})
	return c
}

// seedUser bootstraps the system (admin user) and returns the core.
func seedCore(tb testing.TB) *core.KeyorixCore {
	tb.Helper()
	c := newCore(tb)
	c.SetBootstrapToken("timing-bootstrap-token")
	if _, err := c.BootstrapSystem(context.Background(), &core.BootstrapRequest{
		Username: "timingadmin", Email: "timingadmin@example.com",
		Password: "TimingPassword123!", Token: "timing-bootstrap-token",
	}); err != nil {
		tb.Fatalf("bootstrap: %v", err)
	}
	return c
}

type passwordInstance struct {
	c    *core.KeyorixCore
	user string
	pw   string
}

func (p *passwordInstance) Prepare(c Class) {
	if c == ClassA {
		p.user = "timingadmin"
	} else {
		p.user = "no-such-user-timing"
	}
}

func (p *passwordInstance) Do() int {
	if _, err := p.c.VerifyPasswordCredentials(context.Background(), p.user, p.pw); err != nil {
		return 0
	}
	return 1
}

// TestPasswordTarget_RunsProductionLockoutCounting proves class A takes the production
// failed-login path (counting transaction) and never trips the lock, so the target
// measures the configuration a server runs. It needs no TIMING_CHECK.
func TestPasswordTarget_RunsProductionLockoutCounting(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	inst, cleanup, err := passwordTarget(t, 10).New()
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	const attempts = 50
	for range attempts {
		inst.Prepare(ClassA)
		if got := inst.Do(); got != 0 {
			t.Fatalf("wrong password was accepted (outcome %d)", got)
		}
	}
	pi, ok := inst.(*passwordInstance)
	if !ok {
		t.Fatalf("unexpected instance type %T", inst)
	}
	u, err := pi.c.Storage().GetUserByUsername(context.Background(), "timingadmin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if u.FailedLoginAttempts != attempts {
		t.Errorf("FailedLoginAttempts = %d, want %d: class A did not run the production lockout counting", u.FailedLoginAttempts, attempts)
	}
	if u.LoginLockedUntil != nil {
		t.Errorf("LoginLockedUntil = %v, want nil: the lock tripped and class A would measure the locked path", u.LoginLockedUntil)
	}
}

func passwordTarget(tb testing.TB, n int) Target {
	return Target{
		Name: "inproc/core.VerifyPasswordCredentials", Surface: SurfaceInProc, Kind: KindTarget,
		Code: []string{
			"internal/core/auth.go:49", "internal/core/auth.go:54", "internal/core/auth.go:86",
			"internal/storage/store/local_auth.go:77",
		},
		ClassA: "existing user, wrong password", ClassB: "missing user",
		N: n, Batch: 1, CheckOutcome: true, WantA: 0, WantB: 0,
		New: func() (Instance, func(), error) {
			// bcrypt at MinCost keeps the run feasible; the existence-balance property
			// (the dummy hash is compared at the same cost) does not depend on the cost.
			core.SetBcryptCostForTesting(bcrypt.MinCost)
			return &passwordInstance{c: seedCore(tb), pw: "definitely-wrong-password"}, nil, nil
		},
	}
}
