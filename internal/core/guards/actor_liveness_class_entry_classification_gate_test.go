package guards

// actorLivenessClasses rows for internal/core/classification_gate.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("classification_gate.go:loadSecretAccessRequestForResolver", "no-grant:the loader shared by approve and reject; ApproveSecretAccessRequest re-checks the approver in its own transaction")
}
