package guards

// actorLivenessClasses rows for internal/core/access_review_revoke.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("access_review_revoke.go:RevokeAccessReviewGrant", "restricting:revokes the grant under review")
	registerActorLivenessClass("access_review_revoke.go:AttestAccessReviewGrant", "no-grant:attests that an existing grant stays; confers nothing new")
}
