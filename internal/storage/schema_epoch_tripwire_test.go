// schema_epoch_tripwire_test.go — #1674 / ADR-101.
//
// currentSchemaEpoch's monotonic-refusal mechanism (ADR-097) is a known,
// deliberately-not-yet-fixed gap for multi-replica rolling upgrades: it cannot
// distinguish "a sibling replica already migrated, this pod is mid-rollout" from
// "an operator genuinely downgraded" (see docs/adr-101-schema-epoch-compatibility-
// floor.md for the full reasoning and the rejected alternatives). ADR-101's
// compatibility floor (minCompatibleSchemaEpoch, recorded as
// schema_min_compatible_epoch) is the mechanism that closes it, and it is in place.
//
// This test is the enforcement mechanism ADR-101 itself requires: it fails on any
// change to currentSchemaEpoch that is not accompanied by an update of the expected
// value here, with a message pointing straight at the design decision. It is not a
// statement that raising the epoch is wrong -- it's a checkpoint ensuring whoever
// does it meets ADR-101 (decide minCompatibleSchemaEpoch) at the moment it matters.
//
// History: 1 -> 2 for secret_nodes.purge_at (#3021), an additive nullable column an
// older binary neither reads nor maintains. That is NOT safe (an epoch-1 restore/delete
// leaves a stale purge_at), so minCompatibleSchemaEpoch is raised to 2.
// 2 -> 3 for pending_audit_events (SUSPEND-AUDIT-LOUD), an additive table an epoch-2
// binary never reads or writes; rows it leaves are drained by the next epoch-3
// replica's backfill, so the floor stays 2.
// 3 -> 4 for machine_identities.cascade_suspended_project_id/_at (#3433). An epoch-3
// binary neither sets nor clears the marker; its writes still move updated_at, which the
// epoch-4 restore requires unchanged, so it can only make the restore re-activate LESS
// (fail closed). The floor stays 2 (see minCompatibleSchemaEpoch's doc).
// 4 -> 5 for break_glass_activations.degraded/audit_settled_at and
// pending_audit_events.break_glass_activation_id (BREAKGLASS-OWED-1), additive columns
// an epoch-4 binary leaves at their "not degraded" defaults. The floor stays 3.
// 5 -> 6 for audit_events.request_id (AUDIT-REQUEST-ID-1), a nullable column outside
// the hash chain that an epoch-5 binary never reads and leaves NULL ("no request id").
// The floor stays 3.
// 6 -> 7 for roles.assignable_scope (GROUP-ROLE-SCOPE-1 Phase 2, #3546): an epoch-6
// binary's new roles take the column default (project, fail closed) and its grant
// check is the Phase 1 name rule. The floor stays 3.
// 7 -> 8 for users.mfa_enrolment_required and the mfa_reset_requests table
// (RECOVERY-MFA-RESET-1): an epoch-7 binary never reads or writes either, and a reset
// account is also password_reset_required, which it honours. The floor stays 3.
// 8 -> 9 for pending_audit_events.request_id (AUDIT-REQUEST-ID-2), a nullable column an
// epoch-8 binary never writes (its owed rows read as "no request id") and outside the
// hash chain. The floor stays 3.
// 9 -> 10 for projects.name_folded (the project-name unique index moves from LOWER(name)
// to the Go-folded column). An epoch-9 binary would write projects without it, which is
// not safe, but no released binary has an epoch between 3 and 9 (all unreleased v0.97.0
// builds) and v0.96.x is already refused, so the floor stays 3 (see
// minCompatibleSchemaEpoch's doc for the alternative).
// 10 -> 11 for the tls_ca table (ADR-126 PR-4): additive, never read or written by an
// epoch-10 binary. The floor stays 3.
// 11 -> 12 for the acme_cache table (ADR-126 PR-11): additive, never read or written by
// an epoch-11 binary. The floor stays 3.
// 12 -> 13 for sessions.second_factor, personal_access_tokens.parent_pat_id and
// machine_identity_credentials.issued_by_credential_id (FIX-AUTHN-TAILS-1). An epoch-12
// binary writes sessions with second_factor false, which the per-project MFA gate reads
// as "no second factor" (refuses, the safe direction), and mints child tokens without a
// parent link, which is the pre-change behaviour (no cap, no cascade). The floor stays 3.
// 13 -> 14 for groups.scim_managed (SCIM-GROUP-OWNERSHIP-3, #5370/#5363). An epoch-13
// binary never writes it, so a group it creates is native, which SCIM cannot touch (the
// safe direction). The floor stays 3.
// 14 -> 15 for audit_events.hash_version (AUDIT-HASH-V3-1, ADR-029 amendment "hash
// version 3"). An epoch-14 binary appends rows with a NULL version, which after the
// first version-3 row breaks the chain for good, so the floor is raised to 15.
// 15 -> 16 for the audit segment restart (ADR-134), no DDL. An epoch-15 binary reads the
// restart's version-3 seal record as malformed and saves a sticky discontinuity into the
// shared verification state (#6027 F5), so the floor is raised to 16.
// 16 -> 17 for dynamic_secret_leases.issued_by_user_id and issued_by_machine_identity_id
// (ADR-061 Amendment 1 §4, A1-LEASE-1): nullable, never written by an epoch-16 binary,
// whose leases then have no issuer and are refused by revoke-own. The floor stays 16.
// 17 -> 18 for machine_identity_credentials.issued_by_user_id and the
// dynamic_secret_leases.issued_by_user_id index (INFOSEC-LEASE-HOLDER-1): attribution
// for the offboarding view, never written by an epoch-17 binary (issuer unknown) and
// never read for an access decision. The floor stays 16.
// 18 -> 19 for users.sso_provider/sso_subject (INFOSEC-SSO-BINDING-1). An older
// binary never reads or writes them and resolves SSO by the sso: external_id, which
// epoch 19 still writes and reads as the legacy owner. The floor stays 16.
// 19 -> 20 drops api_clients and api_tokens (#2541, ADR-113). No release since v0.87.0
// reads or writes them; an older replica's migration only re-creates them empty, and
// an epoch-20 rotation refuses until the next epoch-20 start drops them again. The
// floor stays 16.
// 20 -> 21 for projects.keep_versions (INFOSEC-VERSION-RETENTION-1). An older binary
// never reads it and keeps every version, the default. The floor stays 16.
// 21 -> 22 for the server_replicas registry table (#6330). An older binary never reads or
// writes it, so it is simply not in the registry. The floor stays 16.
// 22 -> 23 for the replica_presence table (ADR-142 section 8, OVERLOAD-SHED-2). An
// older binary never reads it; its readiness simply never reports overloaded. The
// floor stays 16.
package storage

import "testing"

func TestCurrentSchemaEpoch_Is23_SeeADR101(t *testing.T) {
	if currentSchemaEpoch != 23 {
		t.Fatalf(
			"currentSchemaEpoch is now %d (expected 23) -- STOP: docs/adr-101-schema-epoch-compatibility-floor.md "+
				"requires every bump to also decide minCompatibleSchemaEpoch (additive-and-safe leaves it "+
				"unchanged; a migration an older binary cannot safely run against raises it to the new epoch). "+
				"Make that decision in factory.go, THEN update this test's expected value alongside your "+
				"epoch bump -- do not just raise the constant here.",
			currentSchemaEpoch)
	}
	if minCompatibleSchemaEpoch != 16 {
		t.Fatalf("minCompatibleSchemaEpoch is %d; the floor must be 16. Epoch-15 binaries read an audit segment restart's "+
			"seal record as malformed and record a sticky discontinuity into the shared verification state (#6027 F5); "+
			"epoch-14 binaries append audit rows with a NULL "+
			"hash_version, which after a version-3 row breaks the chain for good (ADR-029 amendment \"hash version 3\"); "+
			"epoch-2 binaries also rewrite the v2 audit retention anchor as v1 (#3359)", minCompatibleSchemaEpoch)
	}
}
