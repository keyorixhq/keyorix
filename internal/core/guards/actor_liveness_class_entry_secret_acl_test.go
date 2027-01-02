package guards

// actorLivenessClasses rows for internal/core/secret_acl.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_acl.go:RevokeSecretACL", "restricting:removes an ACL grant")
}
