package services

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/keyorixhq/keyorix/internal/notary"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// legacyProviderNotary stamps the full TSA URL into the receipt, as checkpoints
// anchored before #3762 stored it.
type legacyProviderNotary struct{}

const legacyAnchorProvider = "rfc3161:https://tsauser:tsapass@tsa.example/x?k=tsatoken"

func (legacyProviderNotary) Anchor(_ context.Context, _ []byte) (*notary.Receipt, error) {
	return &notary.Receipt{Token: []byte("tok"), Time: time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC), Provider: legacyAnchorProvider}, nil
}
func (legacyProviderNotary) Provider() string { return legacyAnchorProvider }

// #5310: WriteAuditCheckpoint serves the anchor provider as scheme://host only.
func TestAuditService_WriteAuditCheckpoint_AnchorProviderRedacted(t *testing.T) {
	svc, db := newAuditServiceDB(t)
	require.NoError(t, db.AutoMigrate(&models.AuditCheckpoint{}, &models.SystemMetadata{}))
	svc.core.SetAuditCheckpointKey(bytes.Repeat([]byte{0x7}, 32), "v1")
	svc.core.SetCheckpointNotary(legacyProviderNotary{})

	resp, err := svc.WriteAuditCheckpoint(auditCtx(), &emptypb.Empty{})
	require.NoError(t, err)
	require.Equal(t, "rfc3161:https://tsa.example", resp.GetAnchorProvider())
	var stored string
	require.NoError(t, db.Raw("SELECT anchor_provider FROM audit_checkpoints").Scan(&stored).Error)
	require.Equal(t, legacyAnchorProvider, stored, "test bug: the row does not hold the legacy value")
}
