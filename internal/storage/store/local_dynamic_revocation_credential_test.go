package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestRecordDynamicSecretLeaseRevocation_ClearsCredentialOnlyWhenRevoked (F6,
// FABLE-INFOSEC-DATA-1): recording status "revoked" also empties credential_enc
// and credential_meta, in the same statement, for every caller (RevokeLease, the
// expiry sweep through it, an aborted unaudited issue). Recording "revoke_failed"
// leaves them as they were. No other column moves. SQLite and, with
// KEYORIX_TEST_PG_DSN, PostgreSQL.
func TestRecordDynamicSecretLeaseRevocation_ClearsCredentialOnlyWhenRevoked(t *testing.T) {
	for _, be := range purgeBackends(t, &models.DynamicSecretLease{}) {
		t.Run(be.name, func(t *testing.T) {
			ls := NewLocalStorage(be.db)
			ctx := context.Background()
			issued := time.Now().UTC().Truncate(time.Second)
			for _, tc := range []struct {
				status    string
				keepsCred bool
			}{{"revoked", false}, {"revoke_failed", true}} {
				l := &models.DynamicSecretLease{LeaseID: "lease-" + tc.status, ConfigID: 1, ProjectID: 2, RoleName: "role-" + tc.status,
					CredentialEnc: []byte("ciphertext"), CredentialMeta: []byte("meta"), Status: "active",
					IssuedAt: issued, ExpiresAt: issued.Add(time.Hour)}
				require.NoError(t, be.db.Create(l).Error)

				at := issued.Add(time.Minute)
				matched, err := ls.RecordDynamicSecretLeaseRevocation(ctx, l.LeaseID, tc.status, "manual", "err-text", &at)
				require.NoError(t, err)
				require.True(t, matched)

				var got models.DynamicSecretLease
				require.NoError(t, be.db.Where("lease_id = ?", l.LeaseID).First(&got).Error)
				if tc.keepsCred {
					require.Equal(t, []byte("ciphertext"), got.CredentialEnc, tc.status)
					require.Equal(t, []byte("meta"), got.CredentialMeta, tc.status)
				} else {
					require.Empty(t, got.CredentialEnc, "%s: the credential must be gone", tc.status)
					require.Empty(t, got.CredentialMeta, tc.status)
				}
				require.Equal(t, tc.status, got.Status)
				require.Equal(t, "manual", got.RevokeReason)
				require.Equal(t, "err-text", got.RevokeError)
				require.NotNil(t, got.RevokedAt)
				require.Equal(t, "role-"+tc.status, got.RoleName)
				require.True(t, got.ExpiresAt.Equal(issued.Add(time.Hour)), "expires_at must not move")
			}
		})
	}
}
