package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestNormalizeTags_RejectsControlAndInvalidUTF8 is the fuzz-corpus#227 regression.
// A tag with a NUL byte passed normalisation, PostgreSQL rejected it at the tag write,
// the create answered 201 with the secret untagged, and the failure line in the
// server log carried the secret name and the driver text that quotes the tag.
// A tag PostgreSQL cannot store is now refused up front, and the refusal does not
// quote it.
func TestNormalizeTags_RejectsControlAndInvalidUTF8(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	const marker = "kxcanary"
	for name, tag := range map[string]string{
		"NUL in the middle":    marker + "\x00" + marker,
		"NUL only":             "\x00",
		"leading NUL":          "\x00" + marker,
		"C0 control":           marker + "\x01",
		"DEL":                  marker + "\x7f",
		"C1 control":           marker + "\u0085" + marker, // inside the value; a trailing NEL is trimmed (#5066)
		"newline in the tag":   marker + "\n" + marker,
		"invalid UTF-8":        marker + "\xff",
		"truncated UTF-8 rune": marker + "\xe2\x82",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := normalizeTags([]string{"fine", tag})
			require.Error(t, err)
			assert.Nil(t, out)
			assert.NotContains(t, err.Error(), marker, "a rejected tag must not be quoted back")
			assert.Contains(t, err.Error(), "tag 2", "the error names the position instead")
		})
	}

	t.Run("an over-long tag is rejected without being quoted", func(t *testing.T) {
		t.Parallel()
		_, err := normalizeTags([]string{marker + strings.Repeat("a", maxSecretTagLen)})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), marker)
		assert.Contains(t, err.Error(), "exceeds")
	})

	t.Run("ordinary text, spaces and non-ASCII letters still pass", func(t *testing.T) {
		t.Parallel()
		got, err := normalizeTags([]string{" Prod ", "tier 1", "Ünïcode", "データ", "a-b_c.d:e"})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"prod", "tier 1", "ünïcode", "データ", "a-b_c.d:e"}, got)
	})
}

// TestTagWriteFailureLogLine_CarriesNoNameAndNoErrorText: the operator-log line for a
// failed best-effort tag write names the secret by id and, for a PostgreSQL error, by
// SQLSTATE only.
func TestTagWriteFailureLogLine_CarriesNoNameAndNoErrorText(t *testing.T) {
	t.Parallel()
	const marker = "kxcanary"
	driverText := fmt.Errorf("upsert tag %q: %w", marker+"\x00", &pgconn.PgError{
		Code: "22021", Message: "invalid byte sequence for encoding \"UTF8\": 0x00 " + marker,
	})
	line := tagWriteFailureLogLine(7, driverText)
	assert.Equal(t, "warning: secret 7 created successfully but tags could not be set (sqlstate 22021)", line)
	assert.NotContains(t, line, marker)

	line = tagWriteFailureLogLine(7, errors.New("simulated "+marker))
	assert.Equal(t, "warning: secret 7 created successfully but tags could not be set (storage error)", line)
	assert.NotContains(t, line, marker)
}

// TestCreateSecret_TagWithNULRefusedBeforeCreate: the whole create is refused with a
// validation error, and no secret is left behind.
func TestCreateSecret_TagWithNULRefusedBeforeCreate(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&models.SecretNode{}, &models.SecretVersion{}, &models.Project{},
		&models.Environment{}, &models.AuditEvent{}, &models.Tag{}, &models.SecretTag{}, &models.SecretAccessLog{}))

	real := store.NewLocalStorage(db)
	c := &KeyorixCore{storage: real, now: time.Now}
	ctx := context.Background()
	p, err := real.CreateProject(ctx, &models.Project{Name: "p1"})
	require.NoError(t, err)
	e, err := real.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: p.ID})
	require.NoError(t, err)

	_, err = c.CreateSecret(ctx, &CreateSecretRequest{
		Name: "DB_PASSWORD", Value: []byte("supersecret1"), ProjectID: p.ID, EnvironmentID: e.ID,
		Type: "password", CreatedBy: "owner", OwnerID: 1, Tags: []string{"prod", "bad\x00tag"},
	})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "bad")

	_, getErr := real.GetSecretByName(ctx, "DB_PASSWORD", p.ID, e.ID)
	assert.Error(t, getErr, "a refused create must not leave the secret behind")
}
