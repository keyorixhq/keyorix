// session_facts_audit_no_echo_test.go — KFZ-2026-206 (FuzzPanicDumpCanary, intake #258): when the
// session re-read after token validation fails, ResolveSessionAuthFacts audits the refusal. The
// audit row must say what happened, not repeat the text of the failure: a recovered panic value or
// a storage error can quote row data, and an audit row is read by auditors and exported.
package core

import (
	"context"
	"errors"
	"testing"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sessionFactsEchoCanary = "kxfS-canary-0123456789abcdef"

func TestResolveSessionAuthFacts_AuditRowDoesNotEchoTheFailure(t *testing.T) {
	for name, fail := range map[string]func() error{
		"recovered panic value":  func() error { panic(sessionFactsEchoCanary) },
		"returned storage error": func() error { return errors.New(sessionFactsEchoCanary) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, db, _ := newMFATestCore(t)
			ctx := context.Background()
			c.storage = hooked(c.storage, &storeHooks{
				GetSession: func(_ corestorage.Storage, _ context.Context, _ string) (*models.Session, error) {
					return nil, fail()
				},
			})

			_, err := c.ResolveSessionAuthFacts(ctx, 1, "any-token", "grpc")
			require.ErrorIs(t, err, ErrSessionFactsUnavailable)

			var events []models.AuditEvent
			require.NoError(t, db.Where("event_type = ?", EventSessionFactsUnavailable).Find(&events).Error)
			require.Len(t, events, 1, "the refusal must still be audited")
			assert.Contains(t, events[0].Description, "grpc request by user 1")
			assert.NotContains(t, events[0].Description, sessionFactsEchoCanary,
				"the audit row must not repeat the text of the failed read")
		})
	}
}
