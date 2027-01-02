package guards

// actorLivenessClasses rows for internal/core/secret_extend_expiring.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_extend_expiring.go:ExtendExpiringSecrets", "no-grant:moves secrets' expiry dates; nobody's roles, shares, ACLs or ownership change")
}
