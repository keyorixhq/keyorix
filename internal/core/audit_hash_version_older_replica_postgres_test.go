// audit_hash_version_older_replica_postgres_test.go — AUDIT-HASHV3-DBGUARD-1
// (#6027): two replicas on one PostgreSQL database during a rolling upgrade to
// hash version 3, one of them still running a binary that appends audit rows
// without hash_version.
//
// The older binary is emulated the way #3708 emulates an older replica: by its
// exact stored effect, not a second build. Its connection carries an
// application_name of its own, and a test-only BEFORE INSERT trigger, named to
// fire before the #6027 trigger, clears hash_version on every audit row that
// connection inserts: the column set of an epoch-14 append. No production
// code changes.
//
// The older replica's audited mutation must fail as an audit outage
// (ErrMutationAuditUnavailable, which the HTTP layer answers 503
// audit_unavailable, sendAuditUnavailable) because the database refused its
// row, and must leave nothing behind. The upgraded replica next to it keeps
// working, and the chain verifies VALID. SQLite is one process: no older
// binary appends next to the upgraded one, and the trigger is not installed.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

func TestAuditHashVersion_OlderReplicaMutationFailsClosed_UpgradedReplicaUnaffected_Postgres(t *testing.T) {
	base := pgdsn.IsolatedDatabase(t, pgTestDSN(t), "core_hv_older")
	oldApp := pgdsn.UniqueApplicationName("kx_hv_older")
	opened := 0
	f := newCTAReviewOn(t, func() *gorm.DB {
		opened++
		switch opened {
		case 1: // setup: the upgraded binary's real migration installs the #6027 trigger
			db := pgOpen(t, base)
			require.NoError(t, kxstorage.MigrateExisting(db))
			return db
		case 3: // replica B: the older binary
			return pgOpen(t, pgdsn.WithApplicationName(base, oldApp))
		default: // replica A: upgraded
			return pgOpen(t, base)
		}
	})
	require.NoError(t, f.setupDB.Exec(`CREATE FUNCTION test_older_replica_column_set() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('application_name') = '`+oldApp+`' THEN
    NEW.hash_version := NULL;
  END IF;
  RETURN NEW;
END;
$$`).Error)
	require.NoError(t, f.setupDB.Exec(`CREATE TRIGGER a_test_older_replica_column_set BEFORE INSERT ON audit_events
FOR EACH ROW EXECUTE PROCEDURE test_older_replica_column_set()`).Error)

	count := func(where string, args ...any) int64 {
		t.Helper()
		var n int64
		require.NoError(t, f.setupDB.Model(&models.AuditEvent{}).Where(where, args...).Count(&n).Error)
		return n
	}
	secrets := func(name string) int64 {
		t.Helper()
		var n int64
		require.NoError(t, f.setupDB.Unscoped().Model(&models.SecretNode{}).Where("name = ?", name).Count(&n).Error)
		return n
	}
	require.Positive(t, count("hash_version = 3"), "fixture: the upgraded setup wrote version 3 rows")

	ctx := WithSecretMutationAudit(context.Background(), SecretMutationAudit{
		UserID: f.adminID, Username: "admin", IP: "198.51.100.7", UserAgent: "hv-older-test",
	})
	create := func(c *KeyorixCore, name string) error {
		_, err := c.CreateSecret(ctx, &CreateSecretRequest{
			Name: name, Value: []byte("value-" + name), ProjectID: f.projectID, EnvironmentID: f.envID,
			Type: "generic", CreatedBy: "admin", OwnerID: f.adminID,
		})
		return err
	}

	for i, name := range []string{"older-1", "older-2"} {
		err := create(f.coreB, name)
		require.Error(t, err, "round %d: the older replica's change committed with an audit row lacking hash_version: the chain is BROKEN for good", i)
		require.ErrorIs(t, err, ErrMutationAuditUnavailable, "round %d: the refusal must be the audit-outage class (HTTP 503 audit_unavailable)", i)
		require.Contains(t, err.Error(), "SQLSTATE 23514", "round %d: the cause must be the #6027 trigger's check_violation", i)
		require.Zero(t, secrets(name), "round %d: the refused change must roll back with its audit row", i)

		upgraded := "upgraded-" + name
		require.NoError(t, create(f.coreA, upgraded), "round %d: the upgraded replica must be unaffected", i)
		require.EqualValues(t, 1, secrets(upgraded))
	}
	require.Zero(t, count("hash_version IS NULL"), "no row without hash_version may be stored")
	require.EqualValues(t, 2, count("event_type = ? AND hash_version = 3", "secret.created"),
		"each upgraded create appended one version 3 row")

	v, err := f.coreA.VerifyAuditChain(context.Background())
	require.NoError(t, err)
	require.True(t, v.Valid, "the chain must stay VALID: %s", v.Reason)
}
