package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// DSN-EGRESS-TAILS-1 (N1-T04 / C4-T05): a redis or mongodb admin_dsn that turns
// certificate verification off was accepted at create and refused only when a
// lease was issued. It is now refused when saved with the typed validation error
// (HTTP 400), like postgres and mysql (#4374), and a stored one gets no soft period.

var noSQLTransportRefusals = []struct{ name, backend, dsn, option string }{
	{"redis skip_verify", "redis", "rediss://admin:s3cret@127.0.0.1:6380/0?skip_verify=true", "skip_verify=true"},
	{"mongodb tlsInsecure", "mongodb", "mongodb://admin:s3cret@127.0.0.1:27017/admin?tls=true&tlsInsecure=true", "tlsInsecure=true"},
	{"mongodb sslInsecure", "mongodb", "mongodb://admin:s3cret@127.0.0.1:27017/admin?ssl=true&sslInsecure=true", "tlsInsecure=true"},
	{"mongodb+srv tlsInsecure", "mongodb", "mongodb+srv://admin:s3cret@cluster.example.com/?tlsInsecure=true", "tlsInsecure=true"},
}

var noSQLGood = map[string]string{
	"redis":   "rediss://admin:s3cret@127.0.0.1:6380/0",
	"mongodb": "mongodb://admin:s3cret@127.0.0.1:27017/admin?tls=true",
}

func TestDynamicSecrets_CreateConfig_RefusesNoSQLSkipVerify(t *testing.T) {
	t.Parallel()
	for _, tc := range noSQLTransportRefusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, db := newSQLTransportCore(t, false)
			_, err := createSQLConfig(c, "weak", tc.backend, tc.dsn)
			fe, ok := errors.AsType[*dsn.ForbiddenOptionError](err)
			require.True(t, ok, "want a transport refusal, got %v", err)
			assert.Equal(t, tc.option, fe.Option)
			assert.Contains(t, err.Error(), "dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport")
			assert.NotContains(t, err.Error(), "s3cret")
			var n int64
			require.NoError(t, db.Model(&models.DynamicSecretConfig{}).Count(&n).Error)
			assert.Zero(t, n, "nothing is stored")
		})
	}
}

func TestDynamicSecrets_CreateConfig_VerifyingNoSQLAccepted(t *testing.T) {
	t.Parallel()
	c, _ := newSQLTransportCore(t, false)
	for backend, d := range noSQLGood {
		_, err := createSQLConfig(c, "good-"+backend, backend, d)
		require.NoError(t, err, backend)
	}
}

func TestDynamicSecrets_UpdateAdminDSN_RefusesNoSQLSkipVerify(t *testing.T) {
	t.Parallel()
	for _, tc := range noSQLTransportRefusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _ := newSQLTransportCore(t, false)
			good := noSQLGood[tc.backend]
			cfg, err := createSQLConfig(c, "edit", tc.backend, good)
			require.NoError(t, err)
			_, err = c.UpdateDynamicSecretConfigAdminDSN(context.Background(), &UpdateDynamicSecretConfigAdminDSNRequest{
				ConfigID: cfg.ID, AdminDSN: tc.dsn, ActorID: testAdminActorID,
			})
			fe, ok := errors.AsType[*dsn.ForbiddenOptionError](err)
			require.True(t, ok, "want a transport refusal, got %v", err)
			assert.Equal(t, tc.option, fe.Option)
			assert.Equal(t, good, storedTransportTestDSN(t, c, cfg), "the stored admin_dsn is unchanged")
		})
	}
}

// With the operator's flag the save goes through and is audited, as for SQL.
func TestDynamicSecrets_CreateConfig_NoSQLOperatorFlagAllowsAndAudits(t *testing.T) {
	t.Parallel()
	c, db := newSQLTransportCore(t, true)
	_, err := createSQLConfig(c, "flagged", "redis", noSQLTransportRefusals[0].dsn)
	require.NoError(t, err)
	descs := auditDescriptions(t, db, "dynamic_secret.config_insecure_transport")
	require.Len(t, descs, 1)
	assert.Contains(t, descs[0], "skip_verify=true")
	assert.NotContains(t, descs[0], "s3cret")
}

// A redis or mongodb DSN stored before this check never issued (connect refused
// it), so it gets no dsn.StoredSQLTransportGrace soft period at issue.
func TestDynamicSecrets_IssueLease_StoredNoSQLSkipVerifyNoGrace(t *testing.T) {
	t.Parallel()
	for _, tc := range noSQLTransportRefusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, db := newSQLTransportCore(t, false)
			c.SetDynamicSweepEnabled(true) // redis/mongodb issue needs the sweeper
			cfg := storeTransportTestConfig(t, c, "stored", tc.backend, tc.dsn)
			_, err := c.IssueLease(context.Background(), cfg.ID, 0, testAdminActorID)
			fe, ok := errors.AsType[*dsn.ForbiddenOptionError](err)
			require.True(t, ok, "want a transport refusal, got %v", err)
			assert.Equal(t, tc.option, fe.Option)
			assert.Empty(t, auditDescriptions(t, db, "dynamic_lease.insecure_transport"), "no grace issue")
		})
	}
}

// storeTransportTestConfig stores adminDSN past create's checks, the way a server
// before the check did.
func storeTransportTestConfig(t *testing.T, c *KeyorixCore, name, backend, adminDSN string) *models.DynamicSecretConfig {
	t.Helper()
	cfg, err := createSQLConfig(c, name, backend, noSQLGoodOrSQL(backend))
	require.NoError(t, err)
	enc, meta, err := c.encryptAuthSecret(adminDSN, ports.DynamicSecretConfigAAD(cfg.ID, cfg.ProjectID, cfg.EnvironmentID))
	require.NoError(t, err)
	require.NoError(t, c.storage.SetDynamicSecretConfigAdminDSN(context.Background(), cfg.ID, enc, meta))
	return cfg
}

func noSQLGoodOrSQL(backend string) string {
	if d, ok := noSQLGood[backend]; ok {
		return d
	}
	if backend == "mysql" {
		return "admin:s3cret@tcp(127.0.0.1:3306)/app?tls=true"
	}
	return "postgres://admin:s3cret@127.0.0.1:5432/app?sslmode=verify-full"
}

func storedTransportTestDSN(t *testing.T, c *KeyorixCore, cfg *models.DynamicSecretConfig) string {
	t.Helper()
	stored, err := c.storage.GetDynamicSecretConfig(context.Background(), cfg.ID)
	require.NoError(t, err)
	plain, err := c.decryptAuthSecret(stored.AdminDSNEnc, stored.AdminDSNMeta, ports.DynamicSecretConfigAAD(cfg.ID, cfg.ProjectID, cfg.EnvironmentID))
	require.NoError(t, err)
	return plain
}
