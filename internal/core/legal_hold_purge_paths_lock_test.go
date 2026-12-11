package core

// legal_hold_purge_paths_lock_test.go — LEGALHOLD-PURGE-LOCK-1.
//
// PurgeAuditLogs and PlaceLegalHold were ordered by legalHoldLockKey
// (legal_hold_place_owed_test.go), but the other hard-deletes that check the hold
// inside their own transaction did not take it: the soft-delete retention purge,
// the data-retention purge and the two JIT access-expiry sweeps. On PostgreSQL
// (READ COMMITTED) a hold committed between their check and their delete went
// unseen and the rows were destroyed under the hold. Each case below runs every
// such deleter on replica A against a placement on replica B, in both orders:
//
//   - the deleter has read "no hold" in its transaction when B places one: B must
//     not commit until A has (red without the lock: B commits while A deletes);
//   - B has inserted its hold and not yet committed when A starts: A must wait,
//     see the hold and delete nothing (red without the lock: A reads no hold and
//     deletes; for the JIT sweeps, which had no in-transaction check at all, A
//     deletes whatever B does).
//
// SQLite always (BEGIN IMMEDIATE orders them with or without the lock);
// PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// holdOrderedDeleter is one hard-delete that must be ordered against a hold's
// placement. seed writes one row it removes and returns the number of such rows
// still present; run deletes through c.
type holdOrderedDeleter struct {
	name string
	seed func(t *testing.T, f *ctaReview) (left func() int64)
	run  func(f *ctaReview, c *KeyorixCore) error
}

var holdOrderedDeleters = []holdOrderedDeleter{
	{
		name: "soft-delete-purge",
		seed: func(t *testing.T, f *ctaReview) func() int64 {
			p := &models.Project{Name: "lh-purge-sd", NameFolded: "lh-purge-sd"}
			require.NoError(t, f.setupDB.Create(p).Error)
			require.NoError(t, f.setupDB.Delete(p).Error)
			return func() int64 { return countRows(t, f.setupDB.Unscoped(), &models.Project{}, "id = ?", p.ID) }
		},
		run: func(f *ctaReview, c *KeyorixCore) error {
			_, err := c.PurgeExpiredSoftDeletes(f.ctx, time.Now().Add(time.Hour))
			return err
		},
	},
	{
		name: "data-retention-purge",
		seed: func(t *testing.T, f *ctaReview) func() int64 {
			a := &models.AnomalyAlert{AlertType: "off_hours", AccessedBy: "lh-purge", DetectedAt: time.Now().Add(-48 * time.Hour)}
			require.NoError(t, f.setupDB.Create(a).Error)
			return func() int64 { return countRows(t, f.setupDB, &models.AnomalyAlert{}, "id = ?", a.ID) }
		},
		run: func(f *ctaReview, c *KeyorixCore) error {
			_, err := c.PurgeExpiredComplianceRecords(f.ctx, time.Now(), RetentionPolicy{AnomalyAlertsUnackedCeilingDays: 1})
			return err
		},
	},
	{
		name: "jit-role-grant-expiry",
		seed: func(t *testing.T, f *ctaReview) func() int64 {
			var role models.Role
			require.NoError(t, f.setupDB.Order("id").First(&role).Error)
			past := time.Now().Add(-time.Hour)
			require.NoError(t, f.setupDB.Create(&models.UserRole{
				UserID: f.adminID, RoleID: role.ID, ProjectID: f.projectID, ExpiresAt: &past,
			}).Error)
			return func() int64 {
				return countRows(t, f.setupDB, &models.UserRole{}, "user_id = ? AND role_id = ? AND project_id = ?", f.adminID, role.ID, f.projectID)
			}
		},
		run: func(f *ctaReview, c *KeyorixCore) error {
			_, err := c.RemoveExpiredRoleGrants(f.ctx, time.Now())
			return err
		},
	},
	{
		name: "jit-share-expiry",
		seed: func(t *testing.T, f *ctaReview) func() int64 {
			past := time.Now().Add(-time.Hour)
			s := &models.ShareRecord{SecretID: 1, OwnerID: f.adminID, RecipientID: f.adminID, Permission: "read", ExpiresAt: &past}
			require.NoError(t, f.setupDB.Create(s).Error)
			return func() int64 { return countRows(t, f.setupDB, &models.ShareRecord{}, "id = ?", s.ID) }
		},
		run: func(f *ctaReview, c *KeyorixCore) error {
			_, err := c.RemoveExpiredShares(f.ctx, time.Now())
			return err
		},
	},
}

func eachHoldOrderedDeleter(t *testing.T, run func(t *testing.T, f *ctaReview, d holdOrderedDeleter)) {
	for _, d := range holdOrderedDeleters {
		t.Run(d.name, func(t *testing.T) {
			legalHoldBackends(t, func(t *testing.T, f *ctaReview) { run(t, f, d) })
		})
	}
}

// TestHoldOrderedDeleters_PlacementAfterTheCheck_CommitsAfterTheDelete: replica A's
// deleter has read "no hold" inside its transaction when replica B places one. B
// must not commit until A has, else A deletes rows after the hold was placed.
func TestHoldOrderedDeleters_PlacementAfterTheCheck_CommitsAfterTheDelete(t *testing.T) {
	eachHoldOrderedDeleter(t, func(t *testing.T, f *ctaReview, d holdOrderedDeleter) {
		left := d.seed(t, f)
		require.EqualValues(t, 1, left(), "precondition: the seeded row is there")
		placeDone := make(chan struct{})
		var placeErr error
		hit, placedEarly := false, false
		require.NoError(t, f.dbA.Callback().Query().After("gorm:query").Register("legal-hold-deleter:after-check", func(tx *gorm.DB) {
			if hit || !legalHoldInTx(tx) {
				return
			}
			hit = true
			go func() {
				defer close(placeDone)
				_, placeErr = f.coreB.PlaceLegalHold(f.ctx, f.adminID, "litigation INC-80")
			}()
			placedEarly = blockedOrDone(t, f, placeDone)
		}))
		err := d.run(f, f.coreA)
		require.True(t, hit, "the deleter never read the hold inside its transaction: no hold placed after its check can stop it")
		<-placeDone
		require.NoError(t, err, "the deleter checked before any hold existed")
		require.Zero(t, left(), "the deleter checked first, so it removes the row")
		require.False(t, placedEarly,
			"the hold committed while a deleter that had found no hold was still deleting: rows were destroyed after the hold was placed")
		require.NoError(t, placeErr)
		hold, err := f.setup.GetActiveLegalHold(f.ctx)
		require.NoError(t, err)
		require.NotNil(t, hold, "the placement must commit once the deleter has")
	})
}

// TestHoldOrderedDeleters_StartedAfterThePlacementInsert_SeeTheHoldAndDeleteNothing:
// replica B's placement has inserted its hold and not yet committed when replica
// A's deleter starts. A must wait for B's commit, see the hold and delete nothing.
func TestHoldOrderedDeleters_StartedAfterThePlacementInsert_SeeTheHoldAndDeleteNothing(t *testing.T) {
	eachHoldOrderedDeleter(t, func(t *testing.T, f *ctaReview, d holdOrderedDeleter) {
		left := d.seed(t, f)
		require.EqualValues(t, 1, left(), "precondition: the seeded row is there")
		runDone := make(chan struct{})
		var runErr error
		hit, ranEarly := false, false
		require.NoError(t, f.dbB.Callback().Create().After("gorm:create").Register("legal-hold-place:after-insert", func(tx *gorm.DB) {
			if hit || !legalHoldInTx(tx) {
				return
			}
			hit = true
			go func() {
				defer close(runDone)
				runErr = d.run(f, f.coreA)
			}()
			ranEarly = blockedOrDone(t, f, runDone)
		}))
		hold, err := f.coreB.PlaceLegalHold(f.ctx, f.adminID, "litigation INC-81")
		require.True(t, hit, "the placement never inserted its hold inside a transaction: the case is vacuous")
		<-runDone
		require.NoError(t, err)
		require.NotNil(t, hold)
		require.EqualValues(t, 1, left(), "a deleter ordered after the placement must delete nothing")
		require.False(t, ranEarly, "the deleter finished while the placement's hold was inserted but not committed")
		require.ErrorContains(t, runErr, "legal hold is active", "a deleter ordered after the placement must see the hold")
	})
}
