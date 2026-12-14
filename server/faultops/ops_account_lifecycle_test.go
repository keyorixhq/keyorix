package faultops

import (
	"context"
	"fmt"
	"net/http"
)

// FAULTOPS-COVERAGE-2 family 2 (#5335): the admin account-lifecycle routes that
// inventory_overrides_test.go left StatusPending.
//
//   - Resend of the account-setup link is an ordinary fuzzed op. Setup creates an ordinary
//     target user (never the acting admin).
//   - ReissueOneTimePassword (REST and gRPC) is NOT an opCatalog op. It is a SPLIT op
//     (MERGE-FIX-3482G, internal/core/audit_split.go): commit 1 narrows access (account
//     restricted, sessions deleted) and its audit row is owed; commit 2 issues the credential
//     and fails closed. A fault on commit 2 leaves commit 1 standing BY DESIGN (503 /
//     Unavailable with mutation_partially_applied), which oracles (a) and (d) read as a
//     partial commit (the generic sweep reported 30+ of them on the REST route). The split
//     verdict (owedAuditSplitVerdict) is the right judge: both routes are scenarios of
//     TestOwedAuditSplit_SweepEverySplitOp (owed_audit_split_ops_test.go), which refuses every
//     LogAuditEvent write and requires the narrowing exactly applied, the owed row written or
//     queued once, the credential absent, and a retry to succeed.
const (
	restReissueOTPKey      = "REST POST /api/v1/users/{id}/reissue-one-time-password"
	grpcReissueOTPKey      = "GRPC keyorix.v1.UserService.ReissueOneTimePassword"
	restResendSetupLinkKey = "REST POST /api/v1/users/{id}/resend-setup-link"
)

func accountLifecycleSetup(ctx context.Context, w *faultWorld) (any, error) {
	return createUserForFuzz(ctx, w, "fuzz-lifecycle-target")
}

func restResendSetupLinkExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/users/%d/resend-setup-link", state.(uint)), nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	const splitReason = "two-commit split op (MERGE-FIX-3482G): a fault on the credential commit leaves the owed narrowing commit standing by design, which the generic oracles (a)/(d) cannot judge; judged by the split verdict in TestOwedAuditSplit_SweepEverySplitOp (owed_audit_split_ops_test.go), scenario \"... [split]\""
	registerOps("account_lifecycle",
		operation{Key: restResendSetupLinkKey, Setup: accountLifecycleSetup, Execute: restResendSetupLinkExec},
	)
	registerOverrides("account_lifecycle", map[string]overrideEntry{
		restResendSetupLinkKey: {StatusFuzzed, "opCatalog[account_lifecycle] — ops_account_lifecycle_test.go, swept by TestFaultopsCoverage2Sweep"},
		restReissueOTPKey:      {StatusExcluded, splitReason},
		grpcReissueOTPKey:      {StatusExcluded, splitReason},
	})
	faultopsCoverage2SweepOps = append(faultopsCoverage2SweepOps, restResendSetupLinkKey)
}
