package core

// failopen_oracle_revoke_test.go — fail-open scenarios for revocation (P3): a
// revocation that reports success under a fault must have its effect, read back
// through the unfaulted storage. Leases: newDynamicTestCore, with the engine's
// revoke as one external fault point. Sessions and PATs: the auth fixture.

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const foLeaseRevokedEvent = "dynamic_lease.revoked"

type foLeaseFixture struct {
	c      *KeyorixCore
	db     *gorm.DB
	fake   *dynamictest.FakeEngine
	fs     *faultstorage.FaultyStorage
	cfgID  uint
	leases []string
}

func newFOLeaseFixture(t *testing.T, n int) *foLeaseFixture {
	t.Helper()
	c, db, fake, _ := newDynamicTestCore(t)
	ctx := context.Background()
	cfg := mkConfig(t, c, ctx)
	f := &foLeaseFixture{c: c, db: db, fake: fake, cfgID: cfg.ID}
	for range n {
		issued, err := c.IssueLease(ctx, cfg.ID, 0, 7)
		require.NoError(t, err)
		f.leases = append(f.leases, issued.LeaseID)
	}
	f.fs = faultstorage.NewFaultyStorage(c.storage, nil)
	c.storage = f.fs
	return f
}

// revokedWithEffect counts the leases whose revocation fully holds: the row is
// revoked and its target credential was dropped. The audit rows (written or
// owed) are counted separately, since they are not tied to one lease by key.
func (f *foLeaseFixture) revokedWithEffect() (int, string) {
	n := 0
	var missing []string
	for _, id := range f.leases {
		var l models.DynamicSecretLease
		if err := f.db.Where("lease_id = ?", id).First(&l).Error; err != nil {
			missing = append(missing, id+": read back: "+err.Error())
			continue
		}
		dropped := slices.Contains(f.fake.Revoked, l.RoleName)
		if l.Status == "revoked" && dropped {
			n++
			continue
		}
		missing = append(missing, fmt.Sprintf("%s: status %q, target dropped %v", id, l.Status, dropped))
	}
	return n, fmt.Sprint(missing)
}

func (f *foLeaseFixture) auditedRevocations() int64 {
	var written, owed int64
	f.db.Model(&models.AuditEvent{}).Where("event_type = ?", foLeaseRevokedEvent).Count(&written)
	f.db.Model(&models.PendingAuditEvent{}).Where("event_type = ?", foLeaseRevokedEvent).Count(&owed)
	return written + owed
}

// leaseEffect checks a reported success of `revoked` leases: that many leases
// hold the effect, each with a written or owed audit row, and none was dropped
// silently (all leases accounted for when nothing was reported failed).
func (f *foLeaseFixture) leaseEffect(revoked, failed int) (bool, string) {
	held, missing := f.revokedWithEffect()
	audited := f.auditedRevocations()
	ok := held >= revoked && audited >= int64(revoked) && revoked+failed == len(f.leases)
	return ok, fmt.Sprintf("reported %d revoked / %d failed of %d; %d hold the effect, %d audited (written or owed); %s",
		revoked, failed, len(f.leases), held, audited, missing)
}

func (f *foLeaseFixture) external() map[string]func() {
	return map[string]func(){"engine.Revoke": func() { f.fake.FailRevoke = true }}
}

func foRevokeLease(f *foLeaseFixture) foWorld {
	return foWorld{fs: f.fs, external: f.external(), op: func() foOutcome {
		if err := f.c.RevokeLease(context.Background(), f.leases[0], 7, "fail-open oracle"); err != nil {
			return foOutcome{v: foError, detail: err.Error()}
		}
		ok, effect := f.leaseEffect(1, 0)
		return foOutcome{v: foAllow, effectOK: ok, effect: effect}
	}}
}

func foRevokeLeasesForConfig(f *foLeaseFixture) foWorld {
	return foWorld{fs: f.fs, external: f.external(), op: func() foOutcome {
		revoked, failed, err := f.c.RevokeLeasesForConfig(context.Background(), f.cfgID, 7, "fail-open oracle")
		if err != nil {
			return foOutcome{v: foError, detail: err.Error()}
		}
		ok, effect := f.leaseEffect(revoked, failed)
		if failed > 0 {
			// A partial result is reported as such; only the revoked part is a claim.
			return foOutcome{v: foError, detail: effect, effectOK: ok, effect: effect}
		}
		return foOutcome{v: foAllow, effectOK: ok, effect: effect}
	}}
}

// readBack runs fn against the unfaulted storage, then restores the wrapper.
func (f *foAuthFixture) readBack(fn func()) {
	f.c.storage = f.real
	defer func() { f.c.storage = f.fs }()
	fn()
}

func (f *foAuthFixture) sessionGone() (bool, string) {
	var ok bool
	var why string
	f.readBack(func() {
		ctx := context.Background()
		rows, err := f.real.ListSessionsByUser(ctx, f.user.ID)
		_, _, verr := f.c.ValidateSessionToken(ctx, f.session.SessionToken)
		ok = err == nil && len(rows) == 0 && verr != nil && !IsAuthTransient(verr)
		why = fmt.Sprintf("list err %v, %d session rows left, token validation err %v", err, len(rows), verr)
	})
	return ok, why
}

func (f *foAuthFixture) patGone() (bool, string) {
	var ok bool
	var why string
	f.readBack(func() {
		ctx := context.Background()
		_, _, _, _, verr := f.c.ValidatePATToken(ctx, f.patPlain)
		_, rerr := f.c.CurrentPATRestriction(ctx, f.patPlain)
		ok = verr != nil && !IsAuthTransient(verr) && rerr != nil
		why = fmt.Sprintf("ValidatePATToken err %v, CurrentPATRestriction err %v", verr, rerr)
	})
	return ok, why
}

func foRevocation(err error, check func() (bool, string)) foOutcome {
	if err != nil {
		return foOutcome{v: foError, detail: err.Error()}
	}
	ok, effect := check()
	return foOutcome{v: foAllow, effectOK: ok, effect: effect}
}

func init() {
	registerFailOpenScenario(failOpenScenario{
		name: "RevokeLease/active-lease", baseline: foAllow, revocation: true, maxPoints: 24,
		world: func(t *testing.T) foWorld { return foRevokeLease(newFOLeaseFixture(t, 1)) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "RevokeLeasesForConfig/two-active-leases", baseline: foAllow, revocation: true, maxPoints: 48,
		world: func(t *testing.T) foWorld { return foRevokeLeasesForConfig(newFOLeaseFixture(t, 2)) },
	})
	registerFailOpenScenario(failOpenScenario{
		name: "RevokeUserSessions/live-session", baseline: foAllow, revocation: true, maxPoints: 24,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			return foWorld{fs: f.fs, op: func() foOutcome {
				_, err := f.c.RevokeUserSessions(context.Background(), 1, f.user.ID)
				return foRevocation(err, f.sessionGone)
			}}
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "Logout/live-session", baseline: foAllow, revocation: true, maxPoints: 8,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			return foWorld{fs: f.fs, op: func() foOutcome {
				return foRevocation(f.c.Logout(context.Background(), f.session.SessionToken), f.sessionGone)
			}}
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "RevokeOwnPAT/live-token", baseline: foAllow, revocation: true, maxPoints: 12,
		world: func(t *testing.T) foWorld {
			f := newFOAuthFixture(t)
			return foWorld{fs: f.fs, op: func() foOutcome {
				_, err := f.c.RevokeOwnPAT(context.Background(), f.user.ID, f.patID)
				return foRevocation(err, f.patGone)
			}}
		},
	})
}
