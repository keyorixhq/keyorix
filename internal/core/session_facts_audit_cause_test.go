package core

// session_facts_audit_cause_test.go — #5088. ResolveSessionAuthFacts audits a
// refused request under EventSessionFactsUnavailable. The row used to embed the
// error text (%v), and for a panicking session lookup that is the recovered panic
// value, which can carry stored data (FuzzPanicDumpCanary, grpc-create
// GetSession#2). The row now names only the cause's class.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestResolveSessionAuthFacts_AuditRowNamesTheCauseClassNotItsText(t *testing.T) {
	t.Parallel()
	const leak = "kx-session-facts-canary-5088"
	for _, tc := range []struct {
		name string
		kind faultstorage.FaultKind
		want string
	}{
		{"panic", faultstorage.KindPanic, "(the session lookup panicked)"},
		{"error", faultstorage.KindError, "(the session read failed)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, st := newBootstrappedCore(t)
			ctx := context.Background()
			faulty := faultstorage.NewFaultyStorage(st, nil)
			c.storage = faulty
			faulty.Arm(&faultstorage.FaultSpec{Method: "GetSession", NthCall: 1, Kind: tc.kind, Err: errors.New(leak)})

			facts, err := c.ResolveSessionAuthFacts(ctx, 1, "some-token", "grpc")
			require.ErrorIs(t, err, ErrSessionFactsUnavailable)
			assert.Nil(t, facts)

			var rows []models.AuditEvent
			require.NoError(t, st.DB().Where("event_type = ?", EventSessionFactsUnavailable).Find(&rows).Error)
			require.Len(t, rows, 1, "the refusal is audited")
			assert.Contains(t, rows[0].Description, tc.want)
			assert.False(t, strings.Contains(rows[0].Description, leak), "the audit row must not carry the error text: %q", rows[0].Description)
		})
	}
}
