package storage

// legacy_service_accounts_drop_hooks_test.go — connects
// legacy_service_accounts_drop_test.go to the refusal type and the drop hook
// (kept apart so that file compiles, and fails on behaviour, against a tree
// without the #2541 drop step).

import "errors"

func init() {
	legacyDropRefusalCountsFn = func(err error) (int64, int64, bool) {
		var refusal *LegacyServiceAccountRowsError
		if !errors.As(err, &refusal) {
			return 0, 0, false
		}
		return refusal.APIClients, refusal.APITokens, true
	}
	legacyDropSetHookFn = func(hook func(table string) error) { legacyServiceAccountsDropHook = hook }
}
