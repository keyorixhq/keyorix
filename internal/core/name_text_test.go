package core

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// unsafeNames are names the boundary rule refuses: C0 controls, CR/LF that would start
// a new line in a mail body or log, DEL, a C1 control, bidirectional formatting and
// invalid UTF-8.
var unsafeNames = map[string]string{
	"ESC CSI":       "db\x1b[2Jpass",
	"OSC title":     "x\x1b]0;title\a",
	"CR LF":         "name\r\nOpen in Keyorix: https://example.invalid",
	"LF only":       "name\n\nforged",
	"NUL":           "a\x00b",
	"TAB":           "a\tb",
	"DEL":           "a\x7fb",
	"C1 CSI":        "a\u009bb",
	"RLO":           "abc\u202Etxt.exe",
	"LRI":           "a\u2066b",
	"invalid UTF-8": "a\xffb",
}

// safeNames are accepted: ordinary punctuation, spaces and non-ASCII letters stay
// allowed (the rule refuses control and formatting characters only).
var safeNames = []string{"DB_PASSWORD", "prod db password", "пароль-база", "naïve.key/2"}

func newNameTextCore(t *testing.T) (*KeyorixCore, *gorm.DB, uint, uint) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(models.AllTestModels()...))
	c := &KeyorixCore{storage: store.NewLocalStorage(db), now: time.Now}
	ensureActiveActor(t, c.storage, 1)
	ctx := context.Background()
	p, err := c.storage.CreateProject(ctx, &models.Project{Name: "p1"})
	require.NoError(t, err)
	e, err := c.storage.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: p.ID})
	require.NoError(t, err)
	return c, db, p.ID, e.ID
}

// assertNameRefusal checks a refusal of an unsafe name: it matches want, names the
// field, and does not repeat the name.
func assertNameRefusal(t *testing.T, err error, want error, kind, name string) {
	t.Helper()
	require.Error(t, err)
	assert.ErrorIs(t, err, want)
	assert.Contains(t, err.Error(), kind+" must not contain control characters")
	assert.NotContains(t, err.Error(), name)
	assert.Equal(t, "name", ValidationField(err))
}

func TestNameText_CreateSecretRefusesUnsafeNames(t *testing.T) {
	t.Parallel()
	c, _, pid, eid := newNameTextCore(t)
	ctx := context.Background()
	mk := func(name string) *CreateSecretRequest {
		return &CreateSecretRequest{Name: name, Value: []byte("v"), ProjectID: pid, EnvironmentID: eid, Type: "password", CreatedBy: "owner", OwnerID: 1}
	}
	for label, name := range unsafeNames {
		_, err := c.CreateSecret(ctx, mk(name))
		t.Run(label, func(t *testing.T) { assertNameRefusal(t, err, ErrSecretInvalidInput, "secret name", name) })
	}
	for _, name := range safeNames {
		_, err := c.CreateSecret(ctx, mk(name))
		assert.NoError(t, err, "safe name %q", name)
	}
}

func TestNameText_CreateFolderRefusesUnsafeNames(t *testing.T) {
	t.Parallel()
	c, _, pid, eid := newNameTextCore(t)
	ctx := context.Background()
	for label, name := range unsafeNames {
		if strings.TrimSpace(name) != name {
			continue // CreateFolder trims first; every entry here is untrimmed text
		}
		_, err := c.CreateFolder(ctx, 1, name, pid, eid, nil)
		t.Run(label, func(t *testing.T) { assertNameRefusal(t, err, ErrSecretInvalidInput, "folder name", name) })
	}
	_, err := c.CreateFolder(ctx, 1, "configs", pid, eid, nil)
	assert.NoError(t, err)
}

func TestNameText_BulkRenameSkipsUnsafeNewName(t *testing.T) {
	t.Parallel()
	c, db, pid, eid := newNameTextCore(t)
	ctx := context.Background()
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: 1, ProjectID: pid}).Error)
	grantProjectSecretsWrite(t, db, 1, pid)
	now := time.Now()
	s, err := c.storage.CreateSecret(ctx, &models.SecretNode{Name: "old", ProjectID: pid, EnvironmentID: eid, Type: "password", OwnerID: 1, IsSecret: true, CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	// Control and bidi characters were already refused here by the address-name
	// normalisation (identity.NewAddressName); invalid UTF-8 passed it and is what the
	// boundary rule adds on this path. Every unsafe name must be skipped either way.
	for label, bad := range unsafeNames {
		rep, err := c.BulkRenameSecrets(ctx, pid, []SecretRename{{ID: s.ID, NewName: bad}}, false, "owner", 1, "", "")
		require.NoError(t, err, label)
		require.Len(t, rep.Outcomes, 1, label)
		assert.Equal(t, renameStatusSkipped, rep.Outcomes[0].Status, label)
		assert.NotContains(t, rep.Outcomes[0].Reason, bad, label)
		if label == "invalid UTF-8" {
			assert.Contains(t, rep.Outcomes[0].Reason, "secret name must not contain control characters", label)
		}
	}
	got, err := c.storage.GetSecret(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, "old", got.Name, "a refused rename leaves the name as it was")
}

func TestNameText_RotationPolicyRefusesUnsafeNamesKeepsLegacy(t *testing.T) {
	t.Parallel()
	c, db, pid, _ := newNameTextCore(t)
	ctx := context.Background()
	mk := func(name string) *CreateRotationPolicyRequest {
		return &CreateRotationPolicyRequest{Name: name, Scope: "project", ProjectID: &pid, IntervalDays: 30, AlertDaysBefore: 7, CreatedBy: "owner"}
	}
	for label, name := range unsafeNames {
		_, err := c.CreateRotationPolicy(ctx, 1, mk(name))
		t.Run(label, func(t *testing.T) { assertNameRefusal(t, err, ErrInvalidInput, "rotation policy name", name) })
	}
	ok, err := c.CreateRotationPolicy(ctx, 1, mk("quarterly"))
	require.NoError(t, err)
	_, err = c.UpdateRotationPolicy(ctx, 1, &UpdateRotationPolicyRequest{ID: ok.ID, Name: "a\x1bb", IntervalDays: 30, AlertDaysBefore: 7, IsActive: true})
	assertNameRefusal(t, err, ErrInvalidInput, "rotation policy name", "a\x1bb")

	// A row stored before the rule keeps its name and stays editable.
	legacy := unsafeNames["CR LF"]
	require.NoError(t, db.Model(&models.RotationPolicy{}).Where("id = ?", ok.ID).Update("name", legacy).Error)
	upd, err := c.UpdateRotationPolicy(ctx, 1, &UpdateRotationPolicyRequest{ID: ok.ID, Name: legacy, IntervalDays: 60, AlertDaysBefore: 7, IsActive: true})
	require.NoError(t, err)
	assert.Equal(t, legacy, upd.Name)
	assert.Equal(t, 60, upd.IntervalDays)
}

func TestNameText_NotificationChannelRefusesUnsafeNamesKeepsLegacy(t *testing.T) {
	t.Parallel()
	c, db, _, _ := newNameTextCore(t)
	ctx := context.Background()
	mk := func(name string) *models.NotificationChannel {
		return &models.NotificationChannel{Name: name, Type: "email", Email: "ops@example.invalid", Events: "secret.expiring", Enabled: true}
	}
	for label, name := range unsafeNames {
		if strings.TrimSpace(name) == "" {
			continue
		}
		_, err := c.CreateNotificationChannel(ctx, mk(name), "owner", 1)
		t.Run(label, func(t *testing.T) { assertNameRefusal(t, err, ErrInvalidInput, "notification channel name", name) })
	}
	ok, err := c.CreateNotificationChannel(ctx, mk("ops mail"), "owner", 1)
	require.NoError(t, err)
	_, err = c.UpdateNotificationChannel(ctx, ok.ID, map[string]any{"name": "a\u202Eb"}, 1)
	assertNameRefusal(t, err, ErrInvalidInput, "notification channel name", "a\u202Eb")

	legacy := unsafeNames["LF only"]
	require.NoError(t, db.Model(&models.NotificationChannel{}).Where("id = ?", ok.ID).Update("name", legacy).Error)
	upd, err := c.UpdateNotificationChannel(ctx, ok.ID, map[string]any{"enabled": false}, 1)
	require.NoError(t, err)
	assert.Equal(t, legacy, upd.Name)
	assert.False(t, upd.Enabled)
}

func TestNameText_DynamicSecretConfigRefusesUnsafeNames(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	for label, name := range unsafeNames {
		err := validateCreateDynamicSecretConfigRequest(&CreateDynamicSecretConfigRequest{Name: name, ProjectID: 1, AdminDSN: "postgres://u:p@db.example.invalid/x"})
		t.Run(label, func(t *testing.T) { assertNameRefusal(t, err, ErrValidation, "dynamic-secret config name", name) })
	}
	assert.NoError(t, validateCreateDynamicSecretConfigRequest(&CreateDynamicSecretConfigRequest{Name: "ci readonly", ProjectID: 1, AdminDSN: "postgres://u:p@db.example.invalid/x"}))
}

func TestNameText_SecretTemplateRefusesUnsafeNamesKeepsLegacy(t *testing.T) {
	t.Parallel()
	c, db, _, _ := newNameTextCore(t)
	ctx := context.Background()
	for label, name := range unsafeNames {
		if strings.TrimSpace(name) == "" {
			continue
		}
		_, err := c.CreateSecretTemplate(ctx, &CreateSecretTemplateRequest{Name: name})
		t.Run(label, func(t *testing.T) { assertNameRefusal(t, err, ErrSecretInvalidInput, "template name", name) })
	}
	ok, err := c.CreateSecretTemplate(ctx, &CreateSecretTemplateRequest{Name: "db creds"})
	require.NoError(t, err)
	_, err = c.UpdateSecretTemplate(ctx, ok.ID, &UpdateSecretTemplateRequest{Name: "a\x00b"})
	assertNameRefusal(t, err, ErrSecretInvalidInput, "template name", "a\x00b")

	legacy := unsafeNames["ESC CSI"]
	require.NoError(t, db.Model(&models.SecretTemplate{}).Where("id = ?", ok.ID).Update("name", legacy).Error)
	upd, err := c.UpdateSecretTemplate(ctx, ok.ID, &UpdateSecretTemplateRequest{Name: legacy, Description: "kept"})
	require.NoError(t, err)
	assert.Equal(t, legacy, upd.Name)
}

func TestNameText_RejectionReasonTemplateRefusesUnsafeNames(t *testing.T) {
	t.Parallel()
	c, _, _, _ := newNameTextCore(t)
	ctx := context.Background()
	for label, name := range unsafeNames {
		_, err := c.CreateRejectionReasonTemplate(ctx, 1, name, "not needed")
		t.Run(label, func(t *testing.T) {
			assertNameRefusal(t, err, ErrValidation, "rejection reason template name", name)
		})
	}
	_, err := c.CreateRejectionReasonTemplate(ctx, 1, "out of scope", "not needed")
	assert.NoError(t, err)
}

// TestSecretValue_RoundTripsEveryByte pins the other side of the rule: a secret VALUE is
// never inspected, refused or rewritten. Every byte 0x00..0xFF (ESC, NUL, CR, LF, C1,
// invalid UTF-8) goes in through CreateSecret and comes back from GetSecretValue
// unchanged.
func TestSecretValue_RoundTripsEveryByte(t *testing.T) {
	t.Parallel()
	c, _, pid, eid := newNameTextCore(t)
	ctx := context.Background()
	val := make([]byte, 0, 512)
	for i := range 256 {
		val = append(val, byte(i))
	}
	val = append(val, []byte("\x1b]52;c;Zm9v\a\r\nforged\u202E")...)
	s, err := c.CreateSecret(ctx, &CreateSecretRequest{Name: "BINARY", Value: val, ProjectID: pid, EnvironmentID: eid, Type: "password", CreatedBy: "owner", OwnerID: 1})
	require.NoError(t, err)
	got, err := c.GetSecretValue(ctx, s.ID)
	require.NoError(t, err)
	if !bytes.Equal(got, val) {
		t.Fatalf("value changed in storage: got %d bytes %q, want %d bytes", len(got), got, len(val))
	}
	if errors.Is(err, ErrSecretInvalidInput) {
		t.Fatal("unreachable")
	}
}
