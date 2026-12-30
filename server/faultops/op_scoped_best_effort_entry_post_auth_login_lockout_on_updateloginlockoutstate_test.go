// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// clearLoginFailures (internal/core/login_lockout.go) is best effort: the
	// login has already succeeded, so a failed (or panicking) clear is logged and
	// the session stands. The counter row is then exactly what it was before the
	// request: the strict side, the next wrong password counts on from it.
	registerOpScopedBestEffort("post_auth_login_lockout_on_updateloginlockoutstate", opScopedBestEffortTable{
		op: loginLockoutOnOpKey, method: "UpdateLoginLockoutState", tables: []string{"User"},
		pinnedKinds: []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic},
		acceptState: lockoutOnClearLeftState,
	})
}
