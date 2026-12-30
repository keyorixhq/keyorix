package admin

// recovery_key_id_test.go: ADR-108 Amendment 1 T6. The key id ("RK-" and the
// first 8 hex characters of the stored verifier) is shown wherever the
// generation is: `admin diagnose` and the audit event of a new key. It is the
// public part of the verifier; neither the key nor the whole verifier appears in
// any output, audit row or notification.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

func expectedKeyID(verifier string) string { return "RK-" + strings.ToUpper(verifier[:8]) }

// Red on main: the [ OK ] line names only the generation.
func TestDiagnoseRecoveryKey_ShowsKeyID(t *testing.T) {
	k, err := recoverykey.GenerateSymbols()
	require.NoError(t, err)
	verifier := recoverykey.HashNormalized(k)
	db := newDiagnoseTestDB(t)
	require.NoError(t, db.Create(&models.RecoveryKeyRecord{ID: 1, KeyHash: verifier, KeyVersion: 2}).Error)

	out, err := captureStdout(t, func() error { diagnoseRecoveryKey(db, &config.Config{}); return nil })
	require.NoError(t, err)
	assert.Contains(t, out, "[ OK ] recovery key configured (generation 2, key id "+expectedKeyID(verifier)+")")
	assert.NotContains(t, out, verifier, "diagnose printed the whole verifier")
}

// A verifier too short for an id (a hand-edited or foreign record) still gets
// its [ OK ] line, without an id and without a panic.
func TestDiagnoseRecoveryKey_ShortVerifier_NoKeyID(t *testing.T) {
	db := newDiagnoseTestDB(t)
	require.NoError(t, db.Create(&models.RecoveryKeyRecord{ID: 1, KeyHash: "x", KeyVersion: 2}).Error)

	out, err := captureStdout(t, func() error { diagnoseRecoveryKey(db, &config.Config{}); return nil })
	require.NoError(t, err)
	assert.Contains(t, out, "[ OK ] recovery key configured (generation 2)")
	assert.NotContains(t, out, "key id")
}

// The audit event of a stored key names its id next to the generation, and no
// output, audit row or notification of the run carries the key or the whole
// verifier. Red on main: the description names only the generation.
func TestRecoveryKeyAudit_NamesKeyID_NeverKeyOrVerifier(t *testing.T) {
	env := newCeremonyEnv(t)
	sheet := sheetPath(t)
	key, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = sheet })
	require.NoError(t, r.err, "output:\n%s%s", r.stdout, r.out)
	rec := env.record(t)
	verifier := rec.KeyHash
	keyID := expectedKeyID(verifier)

	db, err := gorm.Open(sqlite.Open(env.cfg.Storage.Database.Path), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() { closeGormDB(db) })
	var audits []models.AuditEvent
	require.NoError(t, db.Order("id").Find(&audits).Error)
	var notes []models.Notification
	require.NoError(t, db.Find(&notes).Error)

	var rotated *models.AuditEvent
	for i := range audits {
		if audits[i].EventType == "admin.recovery_key.rotated" {
			rotated = &audits[i]
		}
	}
	require.NotNil(t, rotated, "no admin.recovery_key.rotated audit event")
	assert.Contains(t, rotated.Description, "rotated the recovery key (now generation 2, key id "+keyID+")")
	assert.Contains(t, r.stdout, "rotated the recovery key (now generation 2, key id "+keyID+")")

	texts := []string{r.stdout, r.out, r.errOut}
	for _, a := range audits {
		texts = append(texts, a.Description, a.EventType)
	}
	for _, n := range notes {
		texts = append(texts, n.Title, n.Message)
	}
	requireKeyNowhere(t, key, texts...)
	for i, s := range texts {
		assert.NotContains(t, strings.ToLower(s), verifier, "text %d carries the whole verifier", i)
	}
}
