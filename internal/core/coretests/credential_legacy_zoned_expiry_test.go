package coretests

// #5320 (SQLITE-FIDELITY-1): an expiry a release before SQLITE-UTC-NOWFUNC-1
// stored with an RFC3339 offset ("+02:00", a zone with no name) comes back from
// the production SQLite driver as text. The session, PAT and machine-token
// validators must read it as the instant it names: a future one is accepted, a
// past one is rejected, and a value that is not a time is rejected (fail
// closed), never read as "no expiry".

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

func TestValidateCredential_LegacyZonedExpiryOnProductionSQLite(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	db := sqlitetest.OpenWithDialector(t, "legacyzoned", sqlite.Open, &gorm.Config{Logger: logger.Discard})
	require.NoError(t, db.AutoMigrate(models.AllTestModels()...))

	t0 := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetClockForTesting(func() time.Time { return t0 })
	c.SetBootstrapToken("legacy-zoned-bootstrap")
	ctx := context.Background()
	const password = "LegacyZonedAdmin-Pass123!"
	boot, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{
		Username: "lzadmin", Email: "lzadmin@example.com", Password: password, Token: "legacy-zoned-bootstrap",
	})
	require.NoError(t, err)

	offset := time.FixedZone("", 2*3600) // what time.Parse gives "+02:00"
	future := t0.Add(time.Hour).In(offset)
	past := t0.Add(-time.Hour).In(offset)
	plant := func(table string, id uint, col string, v any) {
		t.Helper()
		require.NoError(t, db.Exec("UPDATE "+table+" SET "+col+" = ? WHERE id = ?", v, id).Error)
	}
	cases := []struct {
		name   string
		value  any
		accept bool
	}{
		{"future offset expiry", future, true},
		{"past offset expiry", past, false},
		{"unparseable expiry", "not-a-time", false},
	}

	for _, tc := range cases {
		t.Run("PAT/"+tc.name, func(t *testing.T) {
			res, err := c.CreateOwnPAT(ctx, boot.User.ID, "lz-"+tc.name, nil, nil, 0, 0, nil)
			require.NoError(t, err)
			plant("personal_access_tokens", res.Token.ID, "expires_at", tc.value)
			_, _, _, _, err = c.ValidatePATToken(ctx, res.PlainToken)
			require.Equal(t, tc.accept, err == nil, "ValidatePATToken err=%v", err)
		})
		t.Run("session/"+tc.name, func(t *testing.T) {
			sess, _, err := c.Login(ctx, &core.LoginRequest{Username: "lzadmin", Password: password})
			require.NoError(t, err)
			plant("sessions", sess.ID, "absolute_expires_at", future)
			plant("sessions", sess.ID, "expires_at", tc.value)
			_, _, err = c.ValidateSessionToken(ctx, sess.SessionToken)
			require.Equal(t, tc.accept, err == nil, "ValidateSessionToken err=%v", err)
		})
		t.Run("machine/"+tc.name, func(t *testing.T) {
			m, err := c.CreateMachineIdentity(ctx, boot.Project.ID, "lz-m-"+tc.name[:4], core.MachineTypeService, "", "", boot.User.ID, 0)
			require.NoError(t, err)
			issued, err := c.IssueMachineToken(ctx, boot.Project.ID, m.ID, boot.User.ID, core.IssueMachineTokenParams{Name: "lz-t"})
			require.NoError(t, err)
			plant("machine_identity_credentials", issued.Credential.ID, "expires_at", tc.value)
			_, _, _, _, err = c.ValidateMachineToken(ctx, issued.PlainToken)
			require.Equal(t, tc.accept, err == nil, "ValidateMachineToken err=%v", err)
		})
	}
}
