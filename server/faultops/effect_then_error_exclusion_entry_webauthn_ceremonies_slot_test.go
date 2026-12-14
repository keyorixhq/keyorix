// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "strings"

func init() {
	// FAULTOPS-COVERAGE-2 (#5335): a write that lands and then reports an error ends exactly like
	// the plain error rows in oracle_a_by_design_entry_webauthn_ceremonies_slot_test.go: the
	// request is refused, nothing is minted or removed, and only the kept login slot (and the
	// audit row naming the fault) is left. Excluding those two tables leaves every other table
	// compared against the pre-fault state.
	type exclusion struct {
		op, method string
		tables     []string
	}
	for _, e := range []exclusion{
		{restWebAuthnDeleteCredentialKey, "LogAuditEvent", []string{"LoginAttempt", "AuditEvent"}},
		{restWebAuthnLoginBeginKey, "GetUser", []string{"LoginAttempt"}},
		{restWebAuthnPasswordlessFinish, "GetUserPermissions", []string{"LoginAttempt", "AuditEvent"}},
		{restWebAuthnPasswordlessFinish, "GetUserRoles", []string{"LoginAttempt", "AuditEvent"}},
		{restWebAuthnLoginBeginKey, "GetActiveMFAChallenge", []string{"LoginAttempt"}},
		{restWebAuthnLoginBeginKey, "ListWebAuthnCredentials", []string{"LoginAttempt"}},
		{restWebAuthnPasswordlessFinish, "ConsumeWebAuthnSession", []string{"LoginAttempt"}},
		{restWebAuthnPasswordlessFinish, "CreateSession", []string{"LoginAttempt", "AuditEvent"}},
		{restWebAuthnPasswordlessFinish, "LogAuditEvent", []string{"LoginAttempt", "AuditEvent"}},
	} {
		name := "webauthn_ceremonies_" + strings.ToLower(e.method) + "_" + strings.NewReplacer("/", "_", " ", "_", "{", "", "}", "").Replace(strings.ToLower(e.op))
		registerEffectThenErrorExclusion(name, effectThenErrorExclusion{op: e.op, method: e.method, tables: e.tables})
	}
}
