package core_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// FAULT-TRIAGE-1: RevokeLeasesForConfig reads the config after the revokes only to
// put its project on the dynamic_secret.bulk_revoke summary row. A failed read
// already left the row without a project; a PANIC escaped, so a kill switch whose
// revokes had all committed answered 500 (REST) / Internal (gRPC), named no lease,
// and wrote no summary row. The read is best-effort now: panic or error, the call
// returns the real counts and the summary row is written without the project.

// bulkRevokeSummarySpy serves only what RevokeLeasesForConfig touches when the
// config has no active lease; any other call reaches the nil inner store and fails
// loudly.
type bulkRevokeSummarySpy struct {
	readFault   string // "", "error" or "panic"
	auditEvents []*models.AuditEvent
}

func (s *bulkRevokeSummarySpy) store() storage.Storage {
	return storagetest.Hooked(nil, &storagetest.StoreHooks{
		ListDynamicSecretLeases: func(_ storage.Storage, _ context.Context, _ uint) ([]*models.DynamicSecretLease, error) {
			return []*models.DynamicSecretLease{{LeaseID: "already-revoked", Status: "revoked"}}, nil
		},
		GetDynamicSecretConfig: func(_ storage.Storage, _ context.Context, id uint) (*models.DynamicSecretConfig, error) {
			switch s.readFault {
			case "panic":
				panic("simulated GetDynamicSecretConfig panic")
			case "error":
				return nil, errors.New("simulated GetDynamicSecretConfig error")
			}
			return &models.DynamicSecretConfig{ID: id, ProjectID: 7}, nil
		},
		LogAuditEvent: func(_ storage.Storage, _ context.Context, event *models.AuditEvent) error {
			s.auditEvents = append(s.auditEvents, event)
			return nil
		},
	})
}

func TestRevokeLeasesForConfig_SummaryConfigReadFault_StillReportsTheRevokes(t *testing.T) {
	for _, fault := range []string{"panic", "error"} {
		t.Run(fault, func(t *testing.T) {
			spy := &bulkRevokeSummarySpy{readFault: fault}
			c := core.NewKeyorixCore(spy.store())

			var (
				revoked, failed int
				err             error
			)
			require.NotPanics(t, func() {
				revoked, failed, err = c.RevokeLeasesForConfig(context.Background(), 5, 1, "bulk")
			}, "the revokes already committed: the read that only labels the summary row must not escape")
			require.NoError(t, err)
			assert.Zero(t, revoked)
			assert.Zero(t, failed)

			require.Len(t, spy.auditEvents, 1, "the summary row is still written")
			ev := spy.auditEvents[0]
			assert.Equal(t, "dynamic_secret.bulk_revoke", ev.EventType)
			require.NotNil(t, ev.Success)
			assert.True(t, *ev.Success)
			assert.Nil(t, ev.ProjectID, "the project could not be read, so the row carries none")
			assert.NotContains(t, ev.Description, "simulated", "the fault text stays in the server log")
		})
	}
}

// The control: with the read working the summary row names the config's project.
func TestRevokeLeasesForConfig_SummaryRowNamesTheProject(t *testing.T) {
	spy := &bulkRevokeSummarySpy{}
	c := core.NewKeyorixCore(spy.store())

	_, _, err := c.RevokeLeasesForConfig(context.Background(), 5, 1, "bulk")
	require.NoError(t, err)
	require.Len(t, spy.auditEvents, 1)
	require.NotNil(t, spy.auditEvents[0].ProjectID)
	assert.Equal(t, uint(7), *spy.auditEvents[0].ProjectID)
}
