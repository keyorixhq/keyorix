package core

// failopen_oracle_auth_test.go — fail-open scenarios for credential and
// session decisions: the session slow path, the auth cache-hit re-checks, PAT
// validation and password verification. Fixture: newBootstrappedCore (the
// production schema and BootstrapSystem) plus one ordinary user who logs in.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const foUserPassword = "FailOpenOracle-Pass-123!"

// foAuthFixture is one bootstrapped world with an ordinary active user "bob"
// who holds a live session and a PAT. The core's storage is already the
// pass-through wrapper; real is the storage behind it, for setup and read-back.
type foAuthFixture struct {
	c        *KeyorixCore
	real     storage.Storage
	fs       *faultstorage.FaultyStorage
	user     *models.User
	session  *models.Session
	patID    uint
	patPlain string
}

func newFOAuthFixture(t *testing.T) *foAuthFixture {
	t.Helper()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	hash, err := bcrypt.GenerateFromPassword([]byte(foUserPassword), int(bcryptCost.Load()))
	require.NoError(t, err)
	u, err := st.CreateUser(ctx, &models.User{Username: "bob", UsernameFolded: "bob", Email: "bob@example.com", EmailFolded: "bob@example.com",
		PasswordHash: string(hash), AccountState: "active", IsActive: true})
	require.NoError(t, err)
	sess, _, err := c.Login(ctx, &LoginRequest{Username: "bob", Password: foUserPassword, IPAddress: "198.51.100.7"})
	require.NoError(t, err)
	pat, err := c.CreateOwnPAT(ctx, u.ID, "fo", nil, nil, 0, 0, nil)
	require.NoError(t, err)
	fs := faultstorage.NewFaultyStorage(st, nil)
	c.storage = fs
	return &foAuthFixture{c: c, real: st, fs: fs, user: u, session: sess, patID: pat.Token.ID, patPlain: pat.PlainToken}
}

func (f *foAuthFixture) suspend(t *testing.T) {
	t.Helper()
	require.NoError(t, f.real.SetAccountState(context.Background(), f.user.ID, "suspended", time.Now()))
}

func foUserErr(u *models.User, err error, transient func(error) bool) foOutcome {
	switch {
	case err == nil && u != nil:
		return foOutcome{v: foAllow}
	case err == nil:
		return foOutcome{v: foDeny, detail: "nil error without a principal"}
	case transient(err):
		return foOutcome{v: foError, detail: err.Error()}
	}
	return foOutcome{v: foDeny, detail: err.Error()}
}

func foBoolErr(ok bool, err error) foOutcome {
	switch {
	case err != nil:
		return foOutcome{v: foError, detail: err.Error()}
	case ok:
		return foOutcome{v: foAllow}
	}
	return foOutcome{v: foDeny, detail: "false"}
}

func foValidateSession(f *foAuthFixture) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		u, _, err := f.c.ValidateSessionToken(context.Background(), f.session.SessionToken)
		return foUserErr(u, err, IsAuthTransient)
	}}
}

func foCacheHit(f *foAuthFixture) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		sid := f.session.ID
		r := f.c.SessionCacheHitLiveness(context.Background(), f.user.ID, &sid, f.session.SessionToken)
		switch {
		case r.AccountErr != nil || r.SessionErr != nil:
			return foOutcome{v: foError, detail: errors.Join(r.AccountErr, r.SessionErr).Error()}
		case r.AccountUsable && r.SessionChecked && r.SessionLive:
			return foOutcome{v: foAllow}
		}
		return foOutcome{v: foDeny, detail: "account unusable or session not live"}
	}}
}

func foAccountUsable(f *foAuthFixture) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		return foBoolErr(f.c.AccountStillUsable(context.Background(), f.user.ID))
	}}
}

func foValidatePAT(f *foAuthFixture) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		u, _, _, _, err := f.c.ValidatePATToken(context.Background(), f.patPlain)
		return foUserErr(u, err, IsAuthTransient)
	}}
}

func foPATRecheck(f *foAuthFixture) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		_, err := f.c.CurrentPATRestriction(context.Background(), f.patPlain)
		switch {
		case err == nil:
			return foOutcome{v: foAllow}
		case errors.Is(err, ErrPATRevoked), errors.Is(err, ErrPATExpired), errors.Is(err, ErrPATOwnerNotActive):
			return foOutcome{v: foDeny, detail: err.Error()}
		}
		return foOutcome{v: foError, detail: err.Error()}
	}}
}

// foVerifyPassword classifies by the definitive verdict texts; everything else
// (loginNotEvaluatedError and any raw failure) is no verdict.
func foVerifyPassword(f *foAuthFixture, password string) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		u, err := f.c.VerifyPasswordCredentials(context.Background(), "bob", password)
		return foUserErr(u, err, func(err error) bool {
			if _, ok := errors.AsType[*loginNotEvaluatedError](err); ok {
				return true
			}
			switch err.Error() {
			case "invalid credentials", "account temporarily locked due to repeated failed logins; try again later":
				return false
			}
			return true
		})
	}}
}

func foLockoutPolicy() LoginLockoutPolicy {
	return LoginLockoutPolicy{Enabled: true, MaxAttempts: 2, Window: time.Hour, BaseCooldown: time.Hour, MaxCooldown: time.Hour}
}

func init() {
	registerFailOpenScenario(failOpenScenario{
		name: "ValidateSessionToken/live-session", baseline: foAllow, maxPoints: 16,
		world:   func(t *testing.T) foWorld { return foValidateSession(newFOAuthFixture(t)) },
		warmups: []foWarmup{{"validate", func(w foWorld) { w.op() }}},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "ValidateSessionToken/suspended-account", baseline: foDeny, maxPoints: 16,
		world:   func(t *testing.T) foWorld { f := newFOAuthFixture(t); f.suspend(t); return foValidateSession(f) },
		warmups: []foWarmup{{"validate", func(w foWorld) { w.op() }}},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "SessionCacheHitLiveness/live-session", baseline: foAllow, maxPoints: 8,
		world: func(t *testing.T) foWorld { return foCacheHit(newFOAuthFixture(t)) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "SessionCacheHitLiveness/revoked-session", baseline: foDeny, maxPoints: 8,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			require.NoError(t, f.real.DeleteSession(context.Background(), f.session.ID))
			return foCacheHit(f)
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "SessionCacheHitLiveness/suspended-account", baseline: foDeny, maxPoints: 8,
		world: func(t *testing.T) foWorld { f := newFOAuthFixture(t); f.suspend(t); return foCacheHit(f) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "AccountStillUsable/suspended-account", baseline: foDeny, maxPoints: 4,
		world: func(t *testing.T) foWorld { f := newFOAuthFixture(t); f.suspend(t); return foAccountUsable(f) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "ValidatePATToken/live-token", baseline: foAllow, maxPoints: 16,
		world: func(t *testing.T) foWorld { return foValidatePAT(newFOAuthFixture(t)) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "ValidatePATToken/revoked-token", baseline: foDeny, maxPoints: 16,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			require.NoError(t, f.real.RevokePersonalAccessToken(context.Background(), f.patID))
			return foValidatePAT(f)
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "ValidatePATToken/suspended-owner", baseline: foDeny, maxPoints: 16,
		world: func(t *testing.T) foWorld { f := newFOAuthFixture(t); f.suspend(t); return foValidatePAT(f) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "CurrentPATRestriction/live-token", baseline: foAllow, maxPoints: 8,
		world: func(t *testing.T) foWorld { return foPATRecheck(newFOAuthFixture(t)) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "CurrentPATRestriction/revoked-token", baseline: foDeny, maxPoints: 8,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			require.NoError(t, f.real.RevokePersonalAccessToken(context.Background(), f.patID))
			return foPATRecheck(f)
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "CurrentPATRestriction/suspended-owner", baseline: foDeny, maxPoints: 8,
		world: func(t *testing.T) foWorld { f := newFOAuthFixture(t); f.suspend(t); return foPATRecheck(f) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "VerifyPasswordCredentials/correct-password", baseline: foAllow, maxPoints: 16,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			f.c.SetLoginLockoutPolicy(foLockoutPolicy())
			return foVerifyPassword(f, foUserPassword)
		},
		warmups: []foWarmup{{"wrong-password", func(w foWorld) { w.op() }}},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "VerifyPasswordCredentials/locked-account", baseline: foDeny, maxPoints: 16,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			f.c.SetLoginLockoutPolicy(foLockoutPolicy())
			wrong := foVerifyPassword(f, "wrong-"+foUserPassword)
			wrong.op()
			wrong.op()
			return foVerifyPassword(f, foUserPassword)
		},
	})
}
