package core

// connect_read_audit_before_disclosure_test.go — LOGIN-OUTAGE-SALVAGE-1 item 4:
// ReadFederatedSecret returns the upstream value only once its connect.secret_read
// success row is recorded (ADR-112, Secrets and audit). A refused row fails the read
// with the audit-unavailable error and no value; with the audit log up, exactly one
// success row exists when the call returns.
//
// Red on main: the success row's result was dropped and the value returned anyway.
//
// SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestReadFederatedSecret_SuccessRowIsPartOfTheDisclosure(t *testing.T) {
	run := func(t *testing.T, w *govWorld) {
		const upstream = "federated-upstream-value"
		w.c.SetConnectManager(connect.NewManager([]connect.Connector{fakeConnector{name: "fed", val: upstream}}))
		w.c.SetConnectOwnership(map[string]ConnectOwnership{"fed": {Scope: "platform"}})
		successRows := func() int64 {
			return w.count(&models.AuditEvent{}, "event_type = ? AND success = ?", EventConnectSecretRead, true)
		}

		// Up: the value comes back with exactly one committed success row.
		before := successRows()
		val, err := w.c.ReadFederatedSecret(w.ctx, ActorTypeUser, w.f.adminID, "fed", "app/db")
		require.NoError(t, err)
		require.Equal(t, upstream, val)
		require.EqualValues(t, 1, successRows()-before, "exactly one connect.secret_read success row per disclosure")

		// Down: the audit log refuses connect.secret_read, so the value is withheld.
		before = successRows()
		w.outage.arm(EventConnectSecretRead)
		val, err = w.c.ReadFederatedSecret(w.ctx, ActorTypeUser, w.f.adminID, "fed", "app/db")
		fired := w.outage.fired()
		w.outage.arm("")
		require.Positive(t, fired, "the read never tried to append its success row")
		require.ErrorIs(t, err, ErrMutationAuditUnavailable)
		require.Empty(t, val, "a value whose read was not recorded must not be returned")
		require.NotContains(t, err.Error(), upstream, "the error must not carry the value either")
		require.Equal(t, before, successRows())
	}
	t.Run("sqlite", func(t *testing.T) { run(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { run(t, newGovWorld(t, newCTAReview(t))) })
}
