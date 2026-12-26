package faultops

import (
	"github.com/keyorixhq/keyorix/server/grpc/interceptors"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// resetTokenAuthFailureBudgets empties the process-wide failed-token budgets of
// both transports. Since AUTH-BUDGET-EXACT-1 the budget is asked before the
// store lookup, so a budget spent by an earlier world's wrong tokens (every
// world dials from the same address: httptest's client and bufconn) refuses a
// later world's valid, not yet cached token with ResourceExhausted. A world
// builder that stands up fresh servers calls this so each world starts with a
// full budget.
func resetTokenAuthFailureBudgets() {
	customMiddleware.ResetTokenAuthFailureLimiterForTest()
	interceptors.ResetGRPCTokenAuthFailureLimiterForTest()
}
