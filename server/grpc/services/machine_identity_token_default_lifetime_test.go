package services

// MACHTOKEN-DEFAULT-1 (ADR-030, amendment 2026-12-24): gRPC cannot tell an absent
// expires_in_days from 0, so both mean the 90-day default, never "never expires".

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestGRPCIssueMachineToken_NoLifetime_Expires90Days(t *testing.T) {
	svc, coreService := newMachineCacheTestRig(t)
	admin := authCtx(1, "admin")
	m, err := svc.CreateMachineIdentity(admin, &pb.CreateMachineIdentityRequest{ProjectId: 1, Name: "default-lifetime", IdentityType: "ci"})
	require.NoError(t, err)

	res, err := svc.IssueMachineToken(admin, &pb.IssueMachineTokenRequest{ProjectId: 1, MachineId: m.GetId(), Name: "dl"})
	require.NoError(t, err)

	creds, err := coreService.Storage().ListMachineIdentityCredentials(context.Background(), uint(m.GetId()))
	require.NoError(t, err)
	require.Len(t, creds, 1)
	require.NotNil(t, creds[0].ExpiresAt, "a token issued without a lifetime must expire")
	assert.WithinDuration(t, time.Now().AddDate(0, 0, 90), *creds[0].ExpiresAt, time.Hour)
	require.NotNil(t, res.GetExpiresAt(), "the answer carries the resulting expiry")
	assert.WithinDuration(t, *creds[0].ExpiresAt, res.GetExpiresAt().AsTime(), time.Second)
}
