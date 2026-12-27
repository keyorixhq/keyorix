package interceptors

// auth_failure_budget_fresh_burst_test.go -- AUTH-BUDGET-EXACT-1 (F2),
// REVIEW-6150-DEEP-1 M1, the gRPC twin of server/middleware's
// TestHandleAuthRequest_FreshAddressConcurrentBurstBoundedLookups: a
// simultaneous burst from a peer that has NOT spent its failed-token budget
// reaches the store at most as often as the budget allows.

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

func TestAuthInterceptor_FreshAddressConcurrentBurstBoundedLookups(t *testing.T) {
	ResetGRPCTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetGRPCTokenAuthFailureLimiterForTest)
	h := setupAuthHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.PersonalAccessToken{}))
	// The helper's database is ":memory:", private to each pool connection: a
	// burst that opened a second connection would read a database without the
	// table, and a storage fault answers Unavailable and hands the budget token
	// back, which is not the invalid-token path this test measures.
	sqlDB, err := h.DB.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)

	// Every query the store runs, counted at the database handle the core
	// uses, and slowed so the burst is really in flight at once.
	var queries atomic.Int32
	require.NoError(t, h.DB.Callback().Query().After("gorm:query").Register("authbudget:freshcount", func(*gorm.DB) {
		queries.Add(1)
		time.Sleep(5 * time.Millisecond)
	}))
	t.Cleanup(func() { _ = h.DB.Callback().Query().Remove("authbudget:freshcount") })

	interceptor := AuthInterceptor(h.CoreService, false)
	info := &grpc.UnaryServerInfo{FullMethod: secretMethod}
	start := time.Now()
	var wg sync.WaitGroup
	var refused atomic.Int32
	for i := range 500 {
		wg.Go(func() {
			tok := fmt.Sprintf("kx_pat_fresh-not-issued-%d", i)
			_, err := interceptor(bearerCtxFromIP(tok, "198.51.100.98"), nil, info, okHandler(nil))
			if status.Code(err) == codes.ResourceExhausted {
				refused.Add(1)
			}
		})
	}
	wg.Wait()
	// The budget plus one per refilled token (1/s) may buy a lookup each; a
	// lookup is a few queries.
	slots := int32(grpcTokenAuthFailureBurst) + int32(time.Since(start)/time.Second) + 1
	assert.LessOrEqual(t, queries.Load(), 8*slots,
		"500 simultaneous calls from a fresh peer must not each cost a store lookup (%d queries)", queries.Load())
	assert.GreaterOrEqual(t, refused.Load(), 500-slots)
}
