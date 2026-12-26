package guards

import "testing"

// TestResolveSSOUser_ClaimIsColumnScopedAndReReads pins both halves of the
// #2699 fix structurally, so they hold in a DSN-less run too
// (TestCTAReview_ResolveSSOUser_vs_DeleteUser_CrossReplicaPostgres is the
// behavioural proof, and it needs real Postgres).
//
//	(1) the bind writes the SSO owner columns and external_id alone, through a
//	    conditional UPDATE, and neither resolveSSOUser nor bindSSOOwner reaches
//	    UpdateUser (the full-row Save whose upsert fallback resurrected a deleted
//	    account) or a bare Save again;
//	(2) bindSSOOwner re-reads the user through storage.GetUser.
//
// (2) is asserted separately on purpose: it is the half that stops a session
// being minted. Without the re-read, bindSSOOwner hands CompleteSSO's login
// gate the pre-claim snapshot — which still says is_active/active — so a
// deleted or suspended account logs in even once the row itself is correctly
// left alone. A guard on the write shape alone would certify half a fix.
//
// Hops checked (INFOSEC-SSO-BINDING-1 moved the write from the external_id claim
// to the owner bind): resolveSSOUser -> c.bindSSOOwner -> tx.SetUserSSOOwnerIfMatches
// (inside its audited link transaction) -> its LocalStorage body;
// bindSSOOwner -> c.storage.GetUser.
func TestResolveSSOUser_ClaimIsColumnScopedAndReReads(t *testing.T) {
	assertColumnScopedStorageWrite(t, "../../storage/store/local_users.go", "SetUserSSOOwnerIfMatches")
	assertCoreWritesOnlyVia(t, "../sso.go", "resolveSSOUser", "c", "bindSSOOwner", "Save", "UpdateUser")
	assertCoreWritesOnlyVia(t, "../sso.go", "bindSSOOwner", "tx", "SetUserSSOOwnerIfMatches", "Save", "UpdateUser")
	assertCoreWritesOnlyVia(t, "../sso.go", "bindSSOOwner", "storage", "GetUser", "Save", "UpdateUser")
}
