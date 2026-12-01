package services

// share_expired_secret_test.go — ERRMAP-EXPIRED-NOV-1 item 1, the gRPC twin of
// server/http's TestExpiredSecretRoutes_AnswerTheirStatus. core.ShareSecret,
// ShareSecretWithGroup and ListSecretSharesWithPermissionCheck read the secret through
// core.GetSecret before they judge ownership and return core.ErrSecretExpired, which was
// in no errclass class: Internal over gRPC, 500 over REST. It is NotFound on both, so a
// caller who is not the owner cannot tell an expired secret from an absent one.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestShareService_ExpiredSecret_IsNotFound(t *testing.T) {
	r := newShareTestRig(t)
	past := time.Now().Add(-time.Hour)
	// Through Save() so SecretNode's BeforeSave hook runs (G1619).
	var row models.SecretNode
	require.NoError(t, r.db.First(&row, r.secretID).Error)
	row.Expiration = &past
	require.NoError(t, r.db.Save(&row).Error)
	require.NoError(t, r.db.Create(&models.Group{ID: 10, Name: "expired-share-group"}).Error)

	_, err := r.svc.ShareSecret(ownerCtx(), &pb.ShareSecretRequest{SecretId: r.secretID, RecipientId: 2, Permission: "read"})
	assert.Equal(t, codes.NotFound, status.Code(err), "ShareSecret, user recipient: %v", err)

	_, err = r.svc.ShareSecret(ownerCtx(), &pb.ShareSecretRequest{SecretId: r.secretID, RecipientId: 10, IsGroup: true, Permission: "read"})
	assert.Equal(t, codes.NotFound, status.Code(err), "ShareSecret, group recipient: %v", err)

	_, err = r.svc.ListSecretShares(ownerCtx(), &pb.ListSecretSharesRequest{SecretId: r.secretID})
	assert.Equal(t, codes.NotFound, status.Code(err), "ListSecretShares: %v", err)
}
