package core

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestNormalizeTags_TrimsBeforeRejectingControlCharacters is the #5066 regression.
// #4965 ran the control-character check on the raw text, so `prod<TAB>` or a pasted
// trailing CRLF answered 400 where it used to be trimmed. Padding is trimmed first;
// only a control character inside the trimmed value is refused.
func TestNormalizeTags_TrimsBeforeRejectingControlCharacters(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())

	cases := []struct {
		name    string
		in      string
		want    string // expected stored tag when accepted
		wantErr bool
	}{
		{name: "trailing tab", in: "prod\t", want: "prod"},
		{name: "leading tab", in: "\tprod", want: "prod"},
		{name: "trailing CRLF", in: "prod\r\n", want: "prod"},
		{name: "trailing LF", in: "prod\n", want: "prod"},
		{name: "trailing NEL", in: "prod\u0085", want: "prod"},
		{name: "mixed padding", in: " \t Prod \r\n", want: "prod"},
		{name: "inner space is kept", in: "tier 1", want: "tier 1"},
		{name: "inner tab", in: "pr\tod", wantErr: true},
		{name: "inner CRLF", in: "pr\r\nod", wantErr: true},
		{name: "NUL", in: "\x00", wantErr: true},
		{name: "trailing NUL is not padding", in: "prod\x00", wantErr: true},
		{name: "NUL after padding", in: "prod\t\x00", wantErr: true},
		{name: "inner NUL", in: "pr\x00od", wantErr: true},
		{name: "invalid UTF-8", in: "prod\xff", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := normalizeTags([]string{tc.in})
			if tc.wantErr {
				require.Error(t, err)
				assert.Nil(t, got)
				assert.Contains(t, err.Error(), "tag 1", "the error names the position, not the value")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{tc.want}, got)
		})
	}

	t.Run("whitespace-only entries are dropped and padded duplicates collapse", func(t *testing.T) {
		t.Parallel()
		got, err := normalizeTags([]string{"\t", "\r\n", "prod\t", "PROD\r\n", "prod"})
		require.NoError(t, err)
		assert.Equal(t, []string{"prod"}, got)
	})
}

// TestSecretTemplate_DefaultTagsTrimmedBeforeControlCheck is the #5066 template half:
// default_tags "prod<TAB>,db<CRLF>" is padding, not a control character, on create and
// update; an interior control character is still refused.
func TestSecretTemplate_DefaultTagsTrimmedBeforeControlCheck(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	ctx := context.Background()

	t.Run("create accepts padded default tags", func(t *testing.T) {
		t.Parallel()
		c, m := newCoreWithMock()
		m.On("CreateSecretTemplate", ctx, mock.Anything).Return(nil)
		_, err := c.CreateSecretTemplate(ctx, &CreateSecretTemplateRequest{
			Name: "db-prod", DefaultClassification: "confidential", DefaultTags: "prod\t,db\r\n", CreatedBy: 1,
		})
		require.NoError(t, err)
	})
	t.Run("create refuses an interior control character", func(t *testing.T) {
		t.Parallel()
		c, _ := newCoreWithMock()
		_, err := c.CreateSecretTemplate(ctx, &CreateSecretTemplateRequest{
			Name: "db-prod", DefaultClassification: "confidential", DefaultTags: "pr\tod,db", CreatedBy: 1,
		})
		require.Error(t, err)
	})
	t.Run("update accepts padded default tags", func(t *testing.T) {
		t.Parallel()
		c, m := newCoreWithMock()
		m.On("GetSecretTemplate", ctx, uint(5)).Return(&models.SecretTemplate{ID: 5, Name: "old"}, nil)
		m.On("UpdateSecretTemplateFields", ctx, mock.Anything, mock.Anything, mock.Anything).Return(true, nil)
		_, err := c.UpdateSecretTemplate(ctx, 5, &UpdateSecretTemplateRequest{
			Name: "new", DefaultClassification: "internal", DefaultTags: "prod\t,db\r\n",
		})
		require.NoError(t, err)
	})
	t.Run("update refuses an interior control character", func(t *testing.T) {
		t.Parallel()
		c, m := newCoreWithMock()
		m.On("GetSecretTemplate", ctx, uint(5)).Return(&models.SecretTemplate{ID: 5, Name: "old"}, nil)
		_, err := c.UpdateSecretTemplate(ctx, 5, &UpdateSecretTemplateRequest{
			Name: "new", DefaultClassification: "internal", DefaultTags: "pr\tod",
		})
		require.Error(t, err)
	})
}

// TestCreateSecret_TagWriteFailureLogsNoErrorText pins the call site in CreateSecret
// (secrets.go): when the best-effort tag write fails, the line that reaches the
// operator log is tagWriteFailureLogLine's, not the raw storage error. The tag tables
// are left unmigrated so SetSecretTags fails for real ("no such table"); logging the
// error itself would put that text in the log.
func TestCreateSecret_TagWriteFailureLogsNoErrorText(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&models.SecretNode{}, &models.SecretVersion{}, &models.Project{},
		&models.Environment{}, &models.AuditEvent{}, &models.SecretAccessLog{}))

	real := store.NewLocalStorage(db)
	c := &KeyorixCore{storage: real, now: time.Now}
	ctx := context.Background()
	p, err := real.CreateProject(ctx, &models.Project{Name: "p1"})
	require.NoError(t, err)
	e, err := real.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: p.ID})
	require.NoError(t, err)

	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	created, err := c.CreateSecret(ctx, &CreateSecretRequest{
		Name: "DB_PASSWORD", Value: []byte("supersecret1"), ProjectID: p.ID, EnvironmentID: e.ID,
		Type: "password", CreatedBy: "owner", OwnerID: 1, Tags: []string{"prod"},
	})
	require.NoError(t, err, "a failed tag write must not fail or unwind the create")

	want := fmt.Sprintf("warning: secret %d created successfully but tags could not be set (storage error)", created.ID)
	assert.Contains(t, buf.String(), want)
	assert.NotContains(t, buf.String(), "no such table", "the raw storage error must not reach the log")
	assert.NotContains(t, buf.String(), "DB_PASSWORD", "the secret name must not reach the log")
}
