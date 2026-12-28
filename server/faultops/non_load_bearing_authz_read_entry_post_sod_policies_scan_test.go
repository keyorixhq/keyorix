// One file per entry; never append to a shared list. See registry_entries_test.go.
// (This file registers the two rows of one call chain, so they stay together.)
package faultops

import "fmt"

func init() {
	// SOD-SCAN-1. CreateSoDPolicy's authorization is the actor's admin check
	// (isGlobalAdminRoleName, call #1 of each role read, before the transaction),
	// which fails closed (TestCreateSoDPolicy_ActorAdminCheckFault_FailsClosed).
	// Call #2 of GetUserRoleIDsAt / GetUserGroupRoleIDsAt is the pre-existing-
	// violation scan's admin check of the one user the fault world holds, after the
	// policy committed. The op has no setup, so no other user and no machine
	// identity is scanned and no later call number exists.
	for _, method := range []string{"GetUserRoleIDsAt", "GetUserGroupRoleIDsAt"} {
		registerNonLoadBearingAuthzRead(fmt.Sprintf("post_sod_policies_scan_%s_2", method), nonLoadBearingException{
			op: "REST POST /api/v1/sod/policies", method: method, nth: 2,
			designComment: "internal/core/sod.go CreateSoDPolicy: authorization is isGlobalAdminRoleName before the transaction " +
				"(denies on any error); the later role reads belong to recordPreExistingSoDViolations -> scanPolicyViolations, " +
				"which runs after the policy committed and records an unfinished scan as a Success=false " +
				"sod.pre_existing_violations row plus a log line, never failing the committed create",
			provingTest: "internal/core/TestCreateSoDPolicy_UserScanError_RecordedAsIncomplete",
			why: "These calls look for principals who already hold both permissions of the new policy, after the policy " +
				"committed; they are not an authorization decision: the actor was already authorized by a read that fails " +
				"closed (TestCreateSoDPolicy_ActorAdminCheckFault_FailsClosed). A fault here leaves the scan unfinished, which " +
				"is recorded and logged (TestSoDPolicyCreate_ScanFault_IsRecordedNotFailed), and failing the request would " +
				"report an already-committed policy as not created.",
		})
	}
}
