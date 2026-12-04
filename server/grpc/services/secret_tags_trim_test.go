package services

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// TestSecretService_CreateSecret_TagPaddingTrimmed_5066 covers the gRPC path to the shared
// tag validator: padding around a tag is trimmed (the create succeeds), a control
// character inside the value is InvalidArgument.
func TestSecretService_CreateSecret_TagPaddingTrimmed_5066(t *testing.T) {
	cases := []struct {
		name     string
		tag      string
		wantCode codes.Code
	}{
		{name: "trailing tab", tag: "prod\t", wantCode: codes.OK},
		{name: "trailing CRLF", tag: "prod\r\n", wantCode: codes.OK},
		{name: "inner tab", tag: "pr\tod", wantCode: codes.InvalidArgument},
		{name: "NUL", tag: "prod\x00", wantCode: codes.InvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newSecretTestRig(t)
			require.NoError(t, r.db.AutoMigrate(&models.Tag{}, &models.SecretTag{}))
			ctx := authCtx(1, "writer", "secrets.write", "secrets.read")
			_, err := r.svc.CreateSecret(ctx, &pb.CreateSecretRequest{
				Name: "tagged", Value: "v", ProjectId: 1, EnvironmentId: 1, Type: "password",
				Tags: []string{tc.tag},
			})
			assert.Equal(t, tc.wantCode, status.Code(err), "err=%v", err)
		})
	}
}
