package guards

// actorLivenessClasses rows for internal/core/access_review_campaign.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("access_review_campaign.go:DecideAccessReviewItem", "no-grant:records a reviewer's keep or revoke decision; keep leaves an existing grant as it is and revoke removes one (decideReviewItemRevokeAtomically), neither confers access")
	registerActorLivenessClass("access_review_campaign.go:CloseAccessReviewCampaign", "no-grant:closes a campaign and tallies its items; grants nothing")
}
