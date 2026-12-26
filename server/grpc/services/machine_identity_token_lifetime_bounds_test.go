package services

// IDENTITY-INPUT-BOUNDS-1 item 2, gRPC twin: expires_in_days (uint32 on the wire,
// so no negatives) above core.MaxMachineTokenLifetimeDays is InvalidArgument and
// mints nothing. MACHTOKEN-DEFAULT-1 (ADR-030 amendment 2026-12-24): 0 is the
// 90-day default; only never_expires (without a day count) never expires.

import (
	"context"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestGRPCIssueMachineToken_ExpiresInDaysBounds(t *testing.T) {
	for _, tc := range []struct {
		days     uint32
		never    bool
		wantCode codes.Code
	}{
		{0, false, codes.OK},
		{36500, false, codes.OK},
		{36501, false, codes.InvalidArgument},
		{math.MaxInt32, false, codes.InvalidArgument},
		{math.MaxUint32, false, codes.InvalidArgument},
		{0, true, codes.OK},
		{1, true, codes.InvalidArgument},
		{36500, true, codes.InvalidArgument},
		{36501, true, codes.InvalidArgument},
	} {
		t.Run(strconv.FormatUint(uint64(tc.days), 10)+"/never="+strconv.FormatBool(tc.never), func(t *testing.T) {
			svc, coreService := newMachineCacheTestRig(t)
			admin := authCtx(1, "admin")
			m, err := svc.CreateMachineIdentity(admin, &pb.CreateMachineIdentityRequest{ProjectId: 1, Name: "lifetime", IdentityType: "ci"})
			require.NoError(t, err)

			res, err := svc.IssueMachineToken(admin, &pb.IssueMachineTokenRequest{ProjectId: 1, MachineId: m.GetId(), Name: "lt", ExpiresInDays: tc.days, NeverExpires: tc.never})
			require.Equal(t, tc.wantCode, status.Code(err), "%v", err)

			creds, lerr := coreService.Storage().ListMachineIdentityCredentials(context.Background(), uint(m.GetId()))
			require.NoError(t, lerr)
			if tc.wantCode != codes.OK {
				assert.Empty(t, creds, "a refused lifetime must not mint a token")
				return
			}
			require.Len(t, creds, 1)
			if tc.never {
				assert.Nil(t, creds[0].ExpiresAt, "never_expires = never expires")
				assert.Nil(t, res.GetExpiresAt())
				return
			}
			wantDays := int(tc.days)
			if wantDays == 0 {
				wantDays = 90
			}
			require.NotNil(t, creds[0].ExpiresAt, "0 = the 90-day default, not never")
			assert.WithinDuration(t, time.Now().AddDate(0, 0, wantDays), *creds[0].ExpiresAt, time.Hour)
			require.NotNil(t, res.GetExpiresAt())
		})
	}
}
