package services

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// headerCapturingStream is a grpc.ServerTransportStream that records SetHeader calls.
type headerCapturingStream struct {
	grpc.ServerTransportStream
	header metadata.MD
}

func (s *headerCapturingStream) Method() string { return "/keyorix.SecretService/ListSecrets" }

func (s *headerCapturingStream) SetHeader(md metadata.MD) error {
	s.header = metadata.Join(s.header, md)
	return nil
}

// TestSecretService_ListSecrets_TruncatedListSetsTheHeader: ListSecretsResponse has no
// truncation field, so a list cut at the 10000-row storage bound must say so in the
// x-keyorix-list-truncated response header (INV-CORE-46 (d)), as HTTP's truncated and
// truncated_reason do, and a complete list must not carry it.
func TestSecretService_ListSecrets_TruncatedListSetsTheHeader(t *testing.T) {
	r := newSecretTestRig(t)
	ctx := authCtx(1, "owner")

	capture := func() (context.Context, *headerCapturingStream) {
		stream := &headerCapturingStream{}
		return grpc.NewContextWithServerTransportStream(ctx, stream), stream
	}

	// One row: complete, no header.
	r.createSecret(t, ctx, "only-one", "v")
	complete, stream := capture()
	_, err := r.svc.ListSecrets(complete, &pb.ListSecretsRequest{})
	require.NoError(t, err)
	assert.Empty(t, stream.header.Get(listTruncatedHeader), "a complete list must not claim truncation")

	// One row past the bound the scope read is limited to.
	const bound = 10000
	nodes := make([]*models.SecretNode, bound)
	for i := range nodes {
		nodes[i] = &models.SecretNode{
			Name: "bulk", ProjectID: 1, EnvironmentID: 1, IsSecret: true, Status: "active", OwnerID: 1,
		}
	}
	require.NoError(t, r.db.CreateInBatches(nodes, 500).Error)

	truncated, stream := capture()
	_, err = r.svc.ListSecrets(truncated, &pb.ListSecretsRequest{})
	require.NoError(t, err)
	got := stream.header.Get(listTruncatedHeader)
	require.Len(t, got, 1, "a list cut at the storage bound must set the truncation header")
	assert.NotEmpty(t, got[0], "the header carries the reason")
}
