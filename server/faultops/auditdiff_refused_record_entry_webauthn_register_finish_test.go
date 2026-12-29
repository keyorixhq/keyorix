// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

func init() {
	registerAuditDiffRefusedRecord(adRefusedRecord{
		Key:   "REST POST /api/v1/auth/webauthn/register/finish",
		Event: "mfa.reauth_verified",
		// reauth/finish, then register/finish: the catalog authenticator
		// re-registers the credential id the first step's Setup stored, the
		// insert fails the credential_id UNIQUE constraint and the step answers 400.
		Seed: []byte("\x01\xf8\xf8\xf8\xc4\xd7\xc4"),
		Reason: "EXPECTED: internal/core/webauthn.go FinishWebAuthnRegistration runs requireReauth before " +
			"ConsumeWebAuthnSession and its passkey transaction, and requireReauth writes mfa.reauth_verified " +
			"fail closed (#4718, #5209) as the record of the password or code that did match. When the " +
			"registration itself is then refused, that row stays true: the re-auth passed, nothing claims a " +
			"passkey was added. Seed testdata/fuzz/FuzzAuditStateDiff/refused-register-after-reauth-v2",
	})
}
