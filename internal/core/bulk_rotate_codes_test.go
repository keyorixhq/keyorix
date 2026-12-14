package core

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// N3 (AUDIT-FAILCLOSED-FOLLOWUPS-NOV-1): every BulkRotateError item carries a stable
// `code`, so a client tells the failures apart without parsing the message.
func TestBulkRotateSecrets_EveryFailedItemCarriesACode(t *testing.T) {
	t.Parallel()
	c, ls := bulkRotateDBRaw(t)
	ctx := context.Background()

	p, err := ls.CreateProject(ctx, &models.Project{Name: "code-proj"})
	require.NoError(t, err)
	other, err := ls.CreateProject(ctx, &models.Project{Name: "code-other"})
	require.NoError(t, err)
	env, err := ls.CreateEnvironment(ctx, &models.Environment{Name: "prod", ProjectID: p.ID})
	require.NoError(t, err)
	otherEnv, err := ls.CreateEnvironment(ctx, &models.Environment{Name: "prod", ProjectID: other.ID})
	require.NoError(t, err)

	mk := func(name string, projectID, envID uint, isSecret, auto bool) uint {
		s, serr := ls.CreateSecret(ctx, &models.SecretNode{
			Name: name, ProjectID: projectID, EnvironmentID: envID,
			Type: "password", IsSecret: isSecret, Status: "active",
			AutoRotate: auto, OwnerID: 1,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		})
		require.NoError(t, serr)
		_, serr = ls.CreateSecretVersion(ctx, &models.SecretVersion{
			SecretNodeID: s.ID, VersionNumber: 1,
			EncryptedValue: []byte("v1"), EncryptionMetadata: []byte("{}"),
			CreatedAt: time.Now(),
		})
		require.NoError(t, serr)
		return s.ID
	}
	good := mk("good", p.ID, env.ID, true, true)
	noConfig := mk("no-config", p.ID, env.ID, true, false)
	folder := mk("folder", p.ID, env.ID, false, true)
	foreign := mk("foreign", other.ID, otherEnv.ID, true, true)
	const missing = uint(99999)

	result, err := c.BulkRotateSecrets(ctx, 0, BulkRotateRequest{
		ProjectID: p.ID,
		SecretIDs: []uint{good, noConfig, folder, foreign, missing},
		RotatedBy: "ops",
	})
	require.NoError(t, err)
	assert.Equal(t, []uint{good}, result.Triggered)

	codes := map[uint]string{}
	for _, f := range result.Failed {
		assert.NotEmpty(t, f.Code, "item %d (%q) has no code", f.SecretID, f.Error)
		codes[f.SecretID] = f.Code
	}
	assert.Equal(t, map[uint]string{
		noConfig: BulkRotateCodeNoRotationConfig,
		folder:   BulkRotateCodeNotASecret,
		// A secret of another project is reported exactly as a nonexistent one (#G31).
		foreign: BulkRotateCodeNotFound,
		missing: BulkRotateCodeNotFound,
	}, codes)

	// The project-wide path reports the same code for an unconfigured secret.
	result, err = c.BulkRotateSecrets(ctx, 0, BulkRotateRequest{ProjectID: p.ID, RotatedBy: "ops"})
	require.NoError(t, err)
	var projectWide []string
	for _, f := range result.Failed {
		projectWide = append(projectWide, f.Code)
	}
	assert.Contains(t, projectWide, BulkRotateCodeNoRotationConfig)
	assert.NotContains(t, projectWide, "")
}

func TestBulkRotateFailure_ClassifiesByError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		code string
		msg  string // "" = the error's own text
	}{
		{"audit outage", fmt.Errorf("rotate: %w: driver said no", ErrMutationAuditUnavailable), BulkErrCodeAuditUnavailable, MutationAuditUnavailableMessage},
		{"refusal", permissionDeniedf("not allowed"), BulkRotateCodePermissionDenied, ""},
		{"storage outage", fmt.Errorf("load: %w: driver said no", ErrStorageReadUnavailable), BulkErrCodeStorageUnavailable, StorageReadUnavailableMessage},
		{"typed 53300", fmt.Errorf("gate: %w", storage.NewPostgresTooManyClientsError(errors.New("dial tcp db-host:5432: too many clients"))), BulkErrCodeStorageUnavailable, StorageReadUnavailableMessage},
		{"anything else", errors.New("boom"), BulkRotateCodeRotationFailed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg, code := bulkRotateFailure(context.Background(), tc.err)
			assert.Equal(t, tc.code, code)
			if tc.msg == "" {
				assert.Equal(t, tc.err.Error(), msg)
			} else {
				assert.Equal(t, tc.msg, msg)
				assert.NotContains(t, msg, "driver said no", "an outage never echoes the driver text")
				assert.NotContains(t, msg, "53300", "an outage never names the backend's capacity state")
			}
		})
	}
}
