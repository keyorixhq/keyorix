package core

// SessionCacheHitLiveness reads the account by the cached user id and the session
// by its row id, and does not compare the row's user_id with the cached one; the
// slow path (ValidateSessionToken) reads the account through the row's user_id.
// Found by the empty-value oracle (docs/fuzzing/failopen-oracle.md).
func init() {
	registerEmptyValueKnownOpen("SessionCacheHitLiveness", "session.user_id", "zero", "ORACLE-FAILOPEN-2 survey")
}
