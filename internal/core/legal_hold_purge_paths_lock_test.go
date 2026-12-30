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
	{
		// The operator command (INFOSEC-VERSION-RETENTION-1): refused under a hold.
		name: "purge-old-secret-versions",
		seed: func(t *testing.T, f *ctaReview) func() int64 {
			id := lhVersionedSecret(t, f, "lh-purge-versions")
			return func() int64 {
				return countRows(t, f.setupDB, &models.SecretVersion{}, "secret_node_id = ? AND version_number = 1", id)
			}
		},
		run: func(f *ctaReview, c *KeyorixCore) error {
			var node models.SecretNode
			require.NoError(f.t, f.setupDB.Where("name = ?", "lh-purge-versions").First(&node).Error)
			_, _, err := c.PurgeOldSecretVersions(f.ctx, node.ID, f.adminID, "admin")
			return err
		},
	},
}

// lhVersionedSecret creates a secret with two versions through the fixture's setup
// core (no version limit) and returns its ID: version 1 is what a purge or a trim
// removes.
func lhVersionedSecret(t *testing.T, f *ctaReview, name string) uint {
	t.Helper()
	s, err := f.setup.CreateSecret(f.ctx, &CreateSecretRequest{
		Name: name, Value: []byte("v1-" + name), ProjectID: f.projectID, EnvironmentID: f.envID,
		Type: "generic", CreatedBy: "admin", OwnerID: f.adminID,
	})
	require.NoError(t, err)
	_, err = f.setup.UpdateSecret(f.ctx, &UpdateSecretRequest{ID: s.ID, Value: []byte("v2-" + name), UpdatedBy: "admin"})
	require.NoError(t, err)
	return s.ID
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

// The version limit's trim (pruneVersionsOverLimitTx) is ordered against a
// placement like the deleters above, but a hold never refuses the WRITE it rides
// on: under a hold the new version commits and the trim removes nothing. The two
// tests below are the trim's counterparts of the two above. Secret "lh-trim" has
// versions 1 and 2 and the limit is 2, so the next write stores version 3 and the
// trim removes version 1.

func lhTrimWorld(t *testing.T, f *ctaReview) (id uint, v1Left func() int64, write func() error) {
	t.Helper()
	require.NoError(t, f.coreA.SetDefaultKeepVersions(intPtr(2)))
	id = lhVersionedSecret(t, f, "lh-trim")
	v1Left = func() int64 {
		return countRows(t, f.setupDB, &models.SecretVersion{}, "secret_node_id = ? AND version_number = 1", id)
	}
	write = func() error {
		_, err := f.coreA.UpdateSecret(f.ctx, &UpdateSecretRequest{ID: id, Value: []byte("v3-lh-trim"), UpdatedBy: "admin"})
		return err
	}
	return id, v1Left, write
}

// TestVersionLimitTrim_PlacementAfterTheCheck_CommitsAfterTheWrite: replica A's
// write has read "no hold" in its transaction when replica B places one. B must not
// commit until A has: the trim removed version 1 before the hold existed.
func TestVersionLimitTrim_PlacementAfterTheCheck_CommitsAfterTheWrite(t *testing.T) {
	legalHoldBackends(t, func(t *testing.T, f *ctaReview) {
		id, v1Left, write := lhTrimWorld(t, f)
		require.EqualValues(t, 1, v1Left(), "precondition: version 1 is there")
		placeDone := make(chan struct{})
		var placeErr error
		hit, placedEarly := false, false
		require.NoError(t, f.dbA.Callback().Query().After("gorm:query").Register("legal-hold-trim:after-check", func(tx *gorm.DB) {
			if hit || !legalHoldInTx(tx) {
				return
			}
			hit = true
			go func() {
				defer close(placeDone)
				_, placeErr = f.coreB.PlaceLegalHold(f.ctx, f.adminID, "litigation INC-82")
			}()
			placedEarly = blockedOrDone(t, f, placeDone)
		}))
		err := write()
		require.True(t, hit, "the trim never read the hold inside the write's transaction: no hold placed after its check can stop it")
		<-placeDone
		require.NoError(t, err)
		require.Zero(t, v1Left(), "the trim checked first, so it removes version 1")
		require.False(t, placedEarly,
			"the hold committed while a trim that had found no hold was still removing versions")
		require.NoError(t, placeErr)
		hold, err := f.setup.GetActiveLegalHold(f.ctx)
		require.NoError(t, err)
		require.NotNil(t, hold, "the placement must commit once the write has")
		require.Equal(t, []int{2, 3}, versionNumbersOf(t, f, id))
	})
}

// TestVersionLimitTrim_StartedAfterThePlacementInsert_StoresTheVersionAndRemovesNothing:
// replica B's placement has inserted its hold and not yet committed when replica
// A's write starts. A waits for B's commit, sees the hold, still stores version 3
// (a hold never refuses the write) and removes nothing.
func TestVersionLimitTrim_StartedAfterThePlacementInsert_StoresTheVersionAndRemovesNothing(t *testing.T) {
	legalHoldBackends(t, func(t *testing.T, f *ctaReview) {
		id, v1Left, write := lhTrimWorld(t, f)
		require.EqualValues(t, 1, v1Left(), "precondition: version 1 is there")
		runDone := make(chan struct{})
		var runErr error
		hit, ranEarly := false, false
		require.NoError(t, f.dbB.Callback().Create().After("gorm:create").Register("legal-hold-place:after-insert-trim", func(tx *gorm.DB) {
			if hit || !legalHoldInTx(tx) {
				return
			}
			hit = true
			go func() {
				defer close(runDone)
				runErr = write()
			}()
			ranEarly = blockedOrDone(t, f, runDone)
		}))
		hold, err := f.coreB.PlaceLegalHold(f.ctx, f.adminID, "litigation INC-83")
		require.True(t, hit, "the placement never inserted its hold inside a transaction: the case is vacuous")
		<-runDone
		require.NoError(t, err)
		require.NotNil(t, hold)
		require.NoError(t, runErr, "a legal hold must never refuse the write the trim rides on")
		require.False(t, ranEarly, "the write finished while the placement's hold was inserted but not committed")
		require.Equal(t, []int{1, 2, 3}, versionNumbersOf(t, f, id), "the new version is stored and nothing is removed under the hold")
		require.Zero(t, countRows(t, f.setupDB, &models.AuditEvent{}, "event_type = ? AND secret_node_id = ?", EventSecretVersionsPruned, id),
			"no pruned row: nothing was pruned")
	})
}

func versionNumbersOf(t *testing.T, f *ctaReview, id uint) []int {
	t.Helper()
	var out []int
	require.NoError(t, f.setupDB.Model(&models.SecretVersion{}).Where("secret_node_id = ?", id).
		Order("version_number").Pluck("version_number", &out).Error)
	return out
}
