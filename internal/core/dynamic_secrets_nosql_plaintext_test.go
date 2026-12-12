package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// DSN-SAVE-TAILS-2 item 1: a plaintext (no TLS) redis or mongodb admin_dsn was
// accepted at save and refused only when a lease was issued (netutil.Guard.RequireTLS
// in connectRedisTracked / connectMongoTracked). It is now refused at save with a
// dsn.ForbiddenOptionError typed as a validation error, which the API client sees
// (HTTP 400) and which names the fix but no host (REVIEW-5476-DEEP-1 MEDIUM-1).

var noSQLPlaintextRefusals = []struct{ name, backend, dsn, host string }{
	{"redis plaintext", "redis", "redis://admin:s3cret@127.0.0.1:6379/0", "127.0.0.1"},
	{"mongodb plaintext", "mongodb", "mongodb://admin:s3cret@127.0.0.1:27017/admin", "127.0.0.1"},
	{"mongodb tls=false", "mongodb", "mongodb://admin:s3cret@127.0.0.1:27017/admin?tls=false", "127.0.0.1"},
	{"mongodb+srv tls=false", "mongodb", "mongodb+srv://admin:s3cret@cluster.example.com/?tls=false", "cluster.example.com"},
}

// assertNoTLSRefusal checks a plaintext redis/mongodb refusal: the displayable
// ForbiddenOptionError for backend, saying it connects without TLS, with neither
// the credentials nor the host.
func assertNoTLSRefusal(t *testing.T, err error, backend, host string) {
	t.Helper()
	forbidden, ok := errors.AsType[*dsn.ForbiddenOptionError](err)
	require.True(t, ok, "the handler shows a ForbiddenOptionError's text: %v", err)
	assert.Equal(t, backend, forbidden.Backend)
	assert.Equal(t, forbidden.Error(), err.Error())
	assert.Contains(t, err.Error(), "without TLS")
	assert.NotContains(t, err.Error(), "s3cret")
	assert.NotContains(t, err.Error(), host, "the refusal names no host")
}

func TestDynamicSecrets_CreateConfig_RefusesPlaintextNoSQL(t *testing.T) {
	t.Parallel()
	for _, tc := range noSQLPlaintextRefusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, db := newSQLTransportCore(t, false)
			_, err := createSQLConfig(c, "plain", tc.backend, tc.dsn)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrValidation, "the client sees the refusal (400)")
			assertNoTLSRefusal(t, err, tc.backend, tc.host)
			var n int64
			require.NoError(t, db.Model(&models.DynamicSecretConfig{}).Count(&n).Error)
			assert.Zero(t, n, "nothing is stored")
		})
	}
}

func TestDynamicSecrets_UpdateAdminDSN_RefusesPlaintextNoSQL(t *testing.T) {
	t.Parallel()
	for _, tc := range noSQLPlaintextRefusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _ := newSQLTransportCore(t, false)
			good := noSQLGood[tc.backend]
			cfg, err := createSQLConfig(c, "edit", tc.backend, good)
			require.NoError(t, err)
			_, err = c.UpdateDynamicSecretConfigAdminDSN(context.Background(), &UpdateDynamicSecretConfigAdminDSNRequest{
				ConfigID: cfg.ID, AdminDSN: tc.dsn, ActorID: testAdminActorID,
			})
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrValidation)
			assertNoTLSRefusal(t, err, tc.backend, tc.host)
			assert.Equal(t, good, storedTransportTestDSN(t, c, cfg), "the stored admin_dsn is unchanged")
		})
	}
}

// rediss and mongodb+srv (TLS by default) stay accepted.
func TestDynamicSecrets_CreateConfig_TLSNoSQLStillAccepted(t *testing.T) {
	t.Parallel()
	c, _ := newSQLTransportCore(t, false)
	for name, tc := range map[string]struct{ backend, dsn string }{
		"rediss":      {"redis", "rediss://admin:s3cret@127.0.0.1:6380/0"},
		"mongo tls":   {"mongodb", "mongodb://admin:s3cret@127.0.0.1:27017/admin?tls=true"},
		"mongo ssl":   {"mongodb", "mongodb://admin:s3cret@127.0.0.1:27017/admin?ssl=true"},
		"mongodb+srv": {"mongodb", "mongodb+srv://admin:s3cret@cluster.example.com/"},
	} {
		_, err := createSQLConfig(c, "good-"+name, tc.backend, tc.dsn)
		assert.NoError(t, err, name)
	}
}

// With the operator's flag a plaintext redis/mongodb save goes through and is audited.
func TestDynamicSecrets_CreateConfig_PlaintextNoSQLOperatorFlagAllowsAndAudits(t *testing.T) {
	t.Parallel()
	for _, tc := range noSQLPlaintextRefusals[:2] {
		c, db := newSQLTransportCore(t, true)
		_, err := createSQLConfig(c, "flagged", tc.backend, tc.dsn)
		require.NoError(t, err, tc.name)
		descs := auditDescriptions(t, db, "dynamic_secret.config_insecure_transport")
		require.Len(t, descs, 1, tc.name)
		assert.NotContains(t, descs[0], "s3cret")
	}
}

// A refusal for a stored plaintext DSN at issue carries the same text, typed as a
// precondition (409): the stored config is at fault, not the issuer's request
// (REVIEW-5476-DEEP-1 LOW-1).
func TestDynamicSecrets_IssueLease_StoredPlaintextNoSQLRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range noSQLPlaintextRefusals[:2] {
		c, _ := newSQLTransportCore(t, false)
		c.SetDynamicSweepEnabled(true)
		cfg := storeTransportTestConfig(t, c, "stored", tc.backend, tc.dsn)
		_, err := c.IssueLease(context.Background(), cfg.ID, 0, testAdminActorID)
		require.Error(t, err, tc.name)
		assertNoTLSRefusal(t, err, tc.backend, tc.host)
		assert.ErrorIs(t, err, ErrDynamicSecretPrecondition, tc.name)
		assert.NotErrorIs(t, err, ErrValidation, tc.name)
		assert.False(t, errors.Is(err, ErrMutationAuditUnavailable))
	}
}
