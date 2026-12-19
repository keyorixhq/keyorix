package core

// failopen_oracle_mfa_test.go — fail-open scenarios for the second factor: the
// MFA login step (VerifyMFACredentials), the step-up check (VerifyMFAStepUp) and
// the step-up grant lookup (HasActiveMFAStepUp). Fixture: newMFATestCore (user 1
// "alice", fixed clock, real encryptor), enrolled with TOTP.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// foMFADenyTexts are the definitive refusals of the second factor. Classified by
// text, not sentinel, so the scenarios stay meaningful on trees that predate the
// verification-failure sentinels.
var foMFADenyTexts = map[string]bool{
	"invalid code":                 true,
	"invalid or expired challenge": true,
	"account is not active":        true,
	"account temporarily locked due to repeated failed logins; try again later": true,
}

func foMFAClassify(err error) foOutcome {
	if err == nil {
		return foOutcome{v: foAllow}
	}
	if _, sso := errors.AsType[*localLoginSSOManagedError](err); foMFADenyTexts[err.Error()] || sso {
		return foOutcome{v: foDeny, detail: err.Error()}
	}
	return foOutcome{v: foError, detail: err.Error()}
}

type foMFAFixture struct {
	c         *KeyorixCore
	db        *gorm.DB
	fs        *faultstorage.FaultyStorage
	secret    string
	challenge string
	fixed     time.Time
}

// newFOMFAFixture enrolls alice (activation code from the previous TOTP step, so
// the current step is still unused) and opens one login challenge.
func newFOMFAFixture(t *testing.T) *foMFAFixture {
	t.Helper()
	c, db, fixed := newMFATestCore(t)
	ctx := context.Background()
	_, secret, err := c.BeginMFAEnrollment(ctx, 1)
	require.NoError(t, err)
	act, err := totp.GenerateCode(secret, fixed.Add(-30*time.Second))
	require.NoError(t, err)
	_, err = c.ActivateMFA(ctx, 1, act, mfaTestPassword, "")
	require.NoError(t, err)
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	fs := faultstorage.NewFaultyStorage(c.storage, nil)
	c.storage = fs
	return &foMFAFixture{c: c, db: db, fs: fs, secret: secret, challenge: ch, fixed: fixed}
}

func (f *foMFAFixture) code(t *testing.T) string {
	t.Helper()
	code, err := totp.GenerateCode(f.secret, f.fixed)
	require.NoError(t, err)
	return code
}

func foVerifyMFA(f *foMFAFixture, code string) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		u, _, _, _, err := f.c.VerifyMFACredentials(context.Background(), f.challenge, code)
		if err == nil && u == nil {
			return foOutcome{v: foDeny, detail: "nil error without a principal"}
		}
		return foMFAClassify(err)
	}}
}

func foStepUp(f *foMFAFixture, code string) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		err := f.c.VerifyMFAStepUp(context.Background(), 1, code)
		if _, ok := errors.AsType[*reauthRejectedError](err); ok {
			return foOutcome{v: foDeny, detail: err.Error()}
		}
		return foMFAClassify(err)
	}}
}

func foHasStepUp(f *foAuthFixture) foWorld {
	return foWorld{fs: f.fs, op: func() foOutcome {
		return foBoolErr(f.c.HasActiveMFAStepUp(context.Background(), f.user.ID, models.MFAStepUpPurposeReauth))
	}}
}

func init() {
	registerFailOpenScenario(failOpenScenario{
		name: "VerifyMFACredentials/correct-code", baseline: foAllow, maxPoints: 24,
		world: func(t *testing.T) foWorld { f := newFOMFAFixture(t); return foVerifyMFA(f, f.code(t)) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "VerifyMFACredentials/wrong-code", baseline: foDeny, maxPoints: 24,
		world: func(t *testing.T) foWorld { return foVerifyMFA(newFOMFAFixture(t), "000000") },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "VerifyMFACredentials/suspended-account", baseline: foDeny, maxPoints: 24,
		world: func(t *testing.T) foWorld {
			f := newFOMFAFixture(t)
			require.NoError(t, f.db.Model(&models.User{}).Where("id = ?", 1).Update("account_state", AccountSuspended).Error)
			return foVerifyMFA(f, f.code(t))
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "VerifyMFAStepUp/correct-code", baseline: foAllow, maxPoints: 24,
		denyByDesign: map[string]string{"MarkTOTPStepUsed": "#2888: a matched code whose anti-replay write fails is counted like a wrong one, so a right guess is never cheaper toward the lockout"},
		world:        func(t *testing.T) foWorld { f := newFOMFAFixture(t); return foStepUp(f, f.code(t)) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "VerifyMFAStepUp/wrong-code", baseline: foDeny, maxPoints: 24,
		world:   func(t *testing.T) foWorld { return foStepUp(newFOMFAFixture(t), "000000") },
		warmups: []foWarmup{{"wrong-code", func(w foWorld) { w.op() }}},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "HasActiveMFAStepUp/active-grant", baseline: foAllow, maxPoints: 4,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			require.NoError(t, f.real.CreateMFAStepUpGrant(context.Background(), &models.MFAStepUpGrant{
				UserID: f.user.ID, Purpose: models.MFAStepUpPurposeReauth, ExpiresAt: time.Now().Add(time.Hour)}))
			return foHasStepUp(f)
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "HasActiveMFAStepUp/no-grant", baseline: foDeny, maxPoints: 4,
		world: func(t *testing.T) foWorld { return foHasStepUp(newFOAuthFixture(t)) },
	})
}
