package handlers

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/notary"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// legacyProviderNotary stamps the full TSA URL into the receipt, as checkpoints
// anchored before #3762 stored it.
type legacyProviderNotary struct{}

const legacyAnchorProvider = "rfc3161:https://tsauser:tsapass@tsa.example/x?k=tsatoken"

func (legacyProviderNotary) Anchor(_ context.Context, _ []byte) (*notary.Receipt, error) {
	return &notary.Receipt{Token: []byte("tok"), Time: time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC), Provider: legacyAnchorProvider}, nil
}
func (legacyProviderNotary) Provider() string { return legacyAnchorProvider }

// #5310: GET /api/v1/audit/verify and POST /api/v1/audit/checkpoint serve the
// stored anchor provider as scheme://host only, even for a row holding the
// full TSA URL with userinfo, a path and a query token.
func TestAuditHandler_AnchorProviderServedRedacted(t *testing.T) {
	db := openTestDB(t)
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}))
	coreService := core.NewKeyorixCore(store.NewLocalStorage(db))
	coreService.SetAuditCheckpointKey(bytes.Repeat([]byte{0x7}, 32), "v1")
	coreService.SetCheckpointNotary(legacyProviderNotary{})
	tr := true
	require.NoError(t, db.Create(&models.AuditEvent{
		EventType: "secret.read", Description: "e", Success: &tr, ActorType: "user",
		EventTime: time.Date(2026, 6, 13, 10, 0, 0, 0, time.UTC),
	}).Error)
	h := NewAuditHandler(coreService)

	requireRedacted := func(body string) {
		t.Helper()
		require.Contains(t, body, `"anchor_provider":"rfc3161:https://tsa.example"`)
		for _, s := range []string{"tsauser", "tsapass", "tsatoken", "tsa.example/x"} {
			require.NotContains(t, body, s)
		}
	}
	wRec := httptest.NewRecorder()
	h.WriteAuditCheckpoint(wRec, withUserCtx(httptest.NewRequest(http.MethodPost, "/api/v1/audit/checkpoint", nil)))
	require.Equal(t, http.StatusOK, wRec.Code)
	requireRedacted(wRec.Body.String())

	var stored string
	require.NoError(t, db.Raw("SELECT anchor_provider FROM audit_checkpoints").Scan(&stored).Error)
	require.Equal(t, legacyAnchorProvider, stored, "test bug: the row does not hold the legacy value")

	vRec := httptest.NewRecorder()
	h.VerifyAuditChain(vRec, withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil)))
	require.Equal(t, http.StatusOK, vRec.Code)
	requireRedacted(vRec.Body.String())
}
