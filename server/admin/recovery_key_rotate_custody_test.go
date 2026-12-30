package admin

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// The repair-row help and the audit-chain-break runbook say that the recovery
// key and the two names of repair-row are not two-person control: rotate asks
// for neither the old recovery key nor the master passphrase, so one person with
// a shell on the host can get a valid recovery key alone. This pins that premise.
// If rotate starts to require the old key or the passphrase, this test fails and
// that wording (server/admin/audit_repair_row.go, the runbook section 7 option 4,
// known-limitations, the repair draft section 5.1) must be revisited. What the
// wording says can be noticed afterwards is pinned too: the rotated event with
// the new generation.
func TestRotateRecoveryKey_NeedsNeitherOldKeyNorPassphrase(t *testing.T) {
	env := newCeremonyEnv(t)
	require.NoError(t, withUsableStorage(env.cfg, func(store corestorage.Storage) error {
		seedAdminUser(t, context.Background(), store, "ops", "ops@example.com", "Correct-Horse-9")
		return nil
	}))
	// No passphrase from the environment, and stdin (where the old key would be
	// read) is empty and not a terminal.
	t.Setenv("KEYORIX_MASTER_PASSWORD", "")
	sheet := sheetPath(t)
	_, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = sheet })
	require.NoError(t, r.err, "rotate needed something beyond a shell on the host")

	rec := env.record(t)
	assert.Equal(t, 2, rec.KeyVersion)
	assert.True(t, recoverykey.Verify(keyFromSheet(t, sheet), rec.KeyHash), "the new key does not verify")
	assert.False(t, recoverykey.Verify(env.oldKey, rec.KeyHash), "the old key still verifies")

	db, err := gorm.Open(sqlite.Open(env.cfg.Storage.Database.Path), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() { closeGormDB(db) })
	var audits []models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", "admin.recovery_key.rotated").Find(&audits).Error)
	require.Len(t, audits, 1, "the rotation must be visible in the audit chain")
	assert.Contains(t, audits[0].Description, "rotated the recovery key (now generation 2, key id "+recoveryKeyID(rec.KeyHash)+")")
}
