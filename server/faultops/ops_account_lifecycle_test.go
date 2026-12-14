package faultops

import (
	"context"
	"fmt"
	"net/http"
)

// Account-lifecycle credential ops (FAULTOPS-COVERAGE-1, #5335):
//
//   - POST /api/v1/users/{id}/resend-setup-link supersedes the user's setup link and
//     issues a new one with its setup_token.issued row (AUDIT-DISCLOSURE-NOV-1): no
//     new link without the row. Setup creates one ordinary user (never the acting
//     admin) and runs unfaulted.
//   - POST /api/v1/users/{id}/reissue-one-time-password and gRPC
//     UserService.ReissueOneTimePassword are NOT opCatalog ops: they apply as two
//     commits by design (core.ReissueOneTimePassword, audit_split.go), so a fault on
//     the second leaves the first (account restricted, sessions ended) standing and
//     the plain oracles rightly see a changed state behind an error. Their own
//     oracle is the split rule in owed_audit_split_ops_test.go, which drives both
//     transports and checks the partial answer, the owed row and the retry.
const (
	restReissueOTPKey      = "REST POST /api/v1/users/{id}/reissue-one-time-password"
	grpcReissueOTPKey      = "GRPC keyorix.v1.UserService.ReissueOneTimePassword"
	restResendSetupLinkKey = "REST POST /api/v1/users/{id}/resend-setup-link"

	reissueOTPExcludedReason = "two commits by design (core.ReissueOneTimePassword, MERGE-FIX-3482G): the narrowing commits first and stands if the credential commit fails, answering 503/Unavailable with mutation_partially_applied; the plain no-partial-commit oracles cannot express that, so it is driven by the split-ops oracle (owed_audit_split_ops_test.go, scenario key suffixed [split], both transports)"
)

func accountLifecycleSetup(ctx context.Context, w *faultWorld) (any, error) {
	return createUserForFuzz(ctx, w, "fuzz-lifecycle")
}

func restResendSetupLinkExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/users/%d/resend-setup-link", state.(uint)), nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	registerOps("account_lifecycle",
		operation{Key: restResendSetupLinkKey, Setup: accountLifecycleSetup, Execute: restResendSetupLinkExec},
	)
	registerOverrides("account_lifecycle", map[string]overrideEntry{
		restResendSetupLinkKey: {StatusFuzzed, "opCatalog[account_lifecycle] — ops_account_lifecycle_test.go"},
		restReissueOTPKey:      {StatusExcluded, reissueOTPExcludedReason},
		grpcReissueOTPKey:      {StatusExcluded, reissueOTPExcludedReason},
	})
}
