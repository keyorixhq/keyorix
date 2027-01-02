package guards

// actorLivenessClasses rows for internal/core/certificate.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("certificate.go:InspectCertificate", "no-grant:a read")
}
