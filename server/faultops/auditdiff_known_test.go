package faultops

// Surveyed hits of the audit-state differential (survey of main, committed sequences).
// Each is classified, not silently ignored: TestAuditDiffKnownHitsStillHit fails on an
// entry that no longer hits.
func init() {
	registerAuditDiffKnown(adPhantomAudit, "REST PUT /api/v1/roles/{id}",
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/anomaly-alerts",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/rotation-reminders",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/expiry-reminders",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/compliance-digest",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/record-hygiene-snapshot",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/role-expiry-check",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/check-read-quotas",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/run-alert-escalation",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/token-expiry-check",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/suspend-inactive-users",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/purge-audit-logs",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/impersonate",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/auth/end-impersonation",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/access-review/attest",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/environments/{envId}/clone",
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/environments/{envId}/copy-secrets",
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adUnexplainedChange, "REST PATCH /scim/v2/Groups/{id}",
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST PUT /scim/v2/Groups/{id}",
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST DELETE /scim/v2/Groups/{id}",
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adPhantomAudit, "REST PUT /api/v1/projects/{id}/members/{userId}",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/bulk-rotate",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/extend-expiring",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/reassign-owner",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/resume-all",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/suspend-all",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/secrets/{id}/move",
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST DELETE /api/v1/secrets/{id}/schedule",
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/secret-templates/{id}/apply",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/users/{id}/unlock",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/users/{id}/revoke-sessions",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST DELETE /api/v1/auth/sessions/{id}",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST DELETE /api/v1/auth/tokens/expired",
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/compliance/digest/send",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/compliance/evidence/verify",
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/compliance/snapshots",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/dynamic-secrets/leases/{leaseID}/renew",
		"ARTEFACT: the change is in a masked column (expiry timestamp or encrypted DSN, presence-only in the snapshot)")
	registerAuditDiffKnown(adPhantomAudit, "GRPC keyorix.v1.DynamicSecretService.RenewLease",
		"ARTEFACT: the change is in a masked column (expiry timestamp or encrypted DSN, presence-only in the snapshot)")
	registerAuditDiffKnown(adUnexplainedChange, "REST POST /scim/v2/Users",
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST PUT /scim/v2/Users/{id}",
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST PATCH /scim/v2/Users/{id}",
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST DELETE /scim/v2/Users/{id}",
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST POST /scim/v2/Groups",
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/audit/checkpoint",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "GRPC keyorix.v1.AuditService.WriteAuditCheckpoint",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST PATCH /api/v1/dynamic-secrets/configs/{id}/admin-dsn",
		"ARTEFACT: the change is in a masked column (expiry timestamp or encrypted DSN, presence-only in the snapshot)")
	registerAuditDiffKnown(adPhantomAudit, "GRPC keyorix.v1.DynamicSecretService.UpdateConfigAdminDSN",
		"ARTEFACT: the change is in a masked column (expiry timestamp or encrypted DSN, presence-only in the snapshot)")
	registerAuditDiffKnown(adUnexplainedChange, "REST POST /system/init",
		"EXPECTED: unauthenticated first-run bootstrap, no principal exists")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/auth/webauthn/reauth/finish",
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
}
