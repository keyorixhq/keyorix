package interceptors

// auth_failure_budget_prelookup_test.go -- AUTH-BUDGET-EXACT-1 (F2), the gRPC
// twin of server/middleware's TestHandleAuthRequest_SpentFailureBudgetSkipsStoreLookup:
// a peer that has spent its failed-token budget gets ResourceExhausted with no
// database work. Before, grpcAuthFailure ran after the store lookup, so every
// refused call still cost the lookup.

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestAuthInterceptor_SpentFailureBudgetSkipsStoreLookup(t *testing.T) {
	h := setupAuthHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.PersonalAccessToken{}))

	// Every query the store runs, counted at the database handle the core uses.
	var queries atomic.Int32
	require.NoError(t, h.DB.Callback().Query().After("gorm:query").Register("authbudget:count", func(*gorm.DB) { queries.Add(1) }))
	t.Cleanup(func() { _ = h.DB.Callback().Query().Remove("authbudget:count") })

	interceptor := AuthInterceptor(h.CoreService, false)
	info := &grpc.UnaryServerInfo{FullMethod: secretMethod}
	var seq atomic.Int32
	call := func(ip string) codes.Code {
		tok := fmt.Sprintf("kx_pat_not-issued-%d", seq.Add(1))
		_, err := interceptor(bearerCtxFromIP(tok, ip), nil, info, okHandler(nil))
		return status.Code(err)
	}

	for i := range grpcTokenAuthFailureBurst {
		require.Equal(t, codes.Unauthenticated, call("198.51.100.99"), "attempt %d", i)
	}
	start := time.Now()
	require.Equal(t, codes.ResourceExhausted, call("198.51.100.99"), "the peer has spent its budget")

	spent := queries.Load()
	var wg sync.WaitGroup
	var refused atomic.Int32
	sem := make(chan struct{}, 64)
	for range 500 {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if call("198.51.100.99") == codes.ResourceExhausted {
				refused.Add(1)
			}
		})
	}
	wg.Wait()
	// One refilled token (1/s) may buy one lookup; a lookup is a few queries.
	slots := int32(time.Since(start)/time.Second) + 1
	assert.GreaterOrEqual(t, refused.Load(), 500-slots)
	assert.LessOrEqual(t, queries.Load()-spent, 8*slots,
		"500 concurrent calls from a spent peer must cost no store lookup each (%d queries)", queries.Load()-spent)

	// A different peer still reaches the store.
	assert.Equal(t, codes.Unauthenticated, call("198.51.100.20"))
	assert.Greater(t, queries.Load(), spent)
}
