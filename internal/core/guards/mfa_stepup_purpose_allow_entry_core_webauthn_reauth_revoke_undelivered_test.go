// One file per entry; never append to a shared list. See registry_entries_test.go.
package guards

func init() {
	registerMFAStepUpPurposeAllow("internal/core/mfa_stepup.go:(*KeyorixCore).revokeUndeliveredReauthGrant:tx.ConsumeUndeliveredMFAStepUpGrants", mfaStepUpAllowEntry{
		expectedPurpose: "MFAStepUpPurposeReauth",
		reason:          "not an authorization decision: it ends the grant a refused passkey re-authentication's write left behind, so the refusal leaves no proof for requireReauth. Pinned to MFAStepUpPurposeReauth: consuming a restricted-secret-read grant here would end an unrelated, delivered TOTP step-up.",
	})
}
