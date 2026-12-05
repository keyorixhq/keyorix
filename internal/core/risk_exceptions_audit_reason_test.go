package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestApproveRiskException_SoDRefusalAuditNamesTheReasonWithoutErrorText: the denial row of an
// approval whose SoD reference does not validate tells "no longer a live violation" from "the
// SoD scan failed" in fixed words (errors.Is over errSoDReferenceNotLive /
// errSoDReferenceUnvalidated), and carries neither the scan's storage error nor the
// validation error's own text (INV-CORE-audit-description-no-external-error-text).
func TestApproveRiskException_SoDRefusalAuditNamesTheReasonWithoutErrorText(t *testing.T) {
	t.Parallel()
	const canary = "pq: duplicate key value violates unique constraint (canary-row-data-7f3a)"
	cases := []struct {
		name     string
		policies []*models.SoDPolicy
		listErr  error
		want     string
		wantErr  error
		notWant  string
	}{
		{name: "reference no longer live", policies: []*models.SoDPolicy{}, wantErr: errSoDReferenceNotLive,
			want: "no longer matches a live violation", notWant: "could not be validated"},
		{name: "scan failed", listErr: errors.New(canary), wantErr: errSoDReferenceUnvalidated,
			want: "could not be validated (the SoD violation scan failed)", notWant: "no longer matches"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := time.Now()
			store := new(MockStorage)
			stubActiveActors(store)
			store.On("GetRiskException", mock.Anything, uint(5)).Return(&models.RiskException{
				ID: 5, Title: "x", Category: "sod", Reference: "sod:policy:1:user:10", CreatedBy: 9, ExpiresAt: now.Add(24 * time.Hour),
			}, nil)
			store.On("ListSoDPolicies", mock.Anything).Return(tc.policies, tc.listErr)
			var audited *models.AuditEvent
			store.On("LogAuditEvent", mock.Anything, mock.MatchedBy(func(ev *models.AuditEvent) bool {
				if ev.EventType == EventRiskExceptionApproved {
					audited = ev
					return true
				}
				return false
			})).Return(nil)

			err := riskCore(store, now).ApproveRiskException(context.Background(), 3, false, 5)
			require.ErrorIs(t, err, tc.wantErr)
			require.NotNil(t, audited, "the denial is audited")
			require.NotNil(t, audited.Success)
			assert.False(t, *audited.Success)
			assert.Contains(t, audited.Description, "risk exception 5 approval DENIED: ")
			assert.Contains(t, audited.Description, tc.want)
			assert.NotContains(t, audited.Description, tc.notWant)
			assert.NotContains(t, audited.Description, "canary-row-data")
			assert.NotContains(t, audited.Description, "does not match any currently-detected", "the validation error's text stays out of the row")
			store.AssertNotCalled(t, "ApproveRiskExceptionIfPending", mock.Anything, mock.Anything)
		})
	}
}
