package core

// A session row with a NULL expires_at is read as having no access window: every
// session writer sets one, and models.Session does not document NULL as "never
// expires" (it does so only for AbsoluteExpiresAt). The absolute ceiling still
// applies. Found by the empty-value oracle (docs/fuzzing/failopen-oracle.md).
func init() {
	registerEmptyValueKnownOpen("ValidateSessionToken", "session.expires_at", "null", "ORACLE-FAILOPEN-2 survey")
	registerEmptyValueKnownOpen("SessionCacheHitLiveness", "session.expires_at", "null", "ORACLE-FAILOPEN-2 survey")
}
