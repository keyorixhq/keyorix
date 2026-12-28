package faultops

// Surveyed hits of the audit-state differential: TestAuditDiffSurvey's catalog rows
// (single step, fresh world, admin). Each row suppresses its class on catalog steps only,
// and a PHANTOM-AUDIT row only for the event types listed. Each is classified, not
// silently ignored: TestAuditDiffKnownHitsStillHit fails on a row (or event type) that
// no longer hits.
func init() {
	registerAuditDiffKnown(adPhantomAudit, "REST PUT /api/v1/roles/{id}", []string{"role.updated"},
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/anomaly-alerts", []string{"admin_job.anomaly_alerts_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/rotation-reminders", []string{"admin_job.rotation_reminders_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/expiry-reminders", []string{"admin_job.expiry_reminders_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/compliance-digest", []string{"compliance.digest_skipped_no_channel"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/record-hygiene-snapshot", []string{"admin_job.record_hygiene_snapshot_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/role-expiry-check", []string{"admin_job.role_expiry_check_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/check-read-quotas", []string{"admin_job.check_read_quotas_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/run-alert-escalation", []string{"admin_job.run_alert_escalation_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/token-expiry-check", []string{"admin_job.token_expiry_check_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/suspend-inactive-users", []string{"admin_job.suspend_inactive_users_run"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/jobs/purge-audit-logs", []string{"system.audit_purge"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/admin/impersonate", []string{"impersonation.start"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/auth/end-impersonation", []string{"impersonation.end"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/access-review/attest", []string{"access_review.attested"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/environments/{envId}/clone", []string{"environment.clone_started", "environment.cloned"},
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/environments/{envId}/copy-secrets", []string{"environment.secrets_copy_started", "environment.secrets_copied"},
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adUnexplainedChange, "REST PATCH /scim/v2/Groups/{id}", nil,
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST PUT /scim/v2/Groups/{id}", nil,
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST DELETE /scim/v2/Groups/{id}", nil,
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adPhantomAudit, "REST PUT /api/v1/projects/{id}/members/{userId}", []string{"project_member.role_confirmed_unchanged"},
		"EXPECTED: the event records a role confirmed unchanged (core SetProjectMemberRole); the fixture sets project_viewer on a member its Setup just added as project_viewer")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/bulk-rotate", []string{"secret.bulk_rotate_attempted"},
		"EXPECTED: the bulk summary, written whether or not anything rotated (core BulkRotateSecrets, F5); fixture no-op: project 1 holds no auto-rotate secret. A no-change secret.rotated row is not covered")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/extend-expiring", []string{"secret.bulk_extend_expiring_attempted"},
		"ARTEFACT: masked column: an extension changes only expires_at, which the snapshot drops; the summary is written unconditionally (core ExtendExpiringSecrets, F5); fixture no-op: project 1 holds no expiring secret")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/reassign-owner", []string{"secret.bulk_reassign_owner_attempted"},
		"EXPECTED: the attempt summary, written unconditionally (core ReassignOwnedSecrets, F5); fixture no-op: both users were just created by the Setup and own nothing")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/resume-all", []string{"secret.bulk_resume_attempted"},
		"EXPECTED: the attempt summary, written unconditionally (core ResumeProjectSecrets, F5); fixture no-op: project 1 holds no suspended secret")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/projects/{id}/secrets/suspend-all", []string{"secret.bulk_suspend_attempted"},
		"EXPECTED: the attempt summary, written unconditionally (core SuspendProjectSecretsWithOptions, F5); fixture no-op: project 1 holds no secret to suspend")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/secrets/{id}/move", []string{"secret.moved"},
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST DELETE /api/v1/secrets/{id}/schedule", []string{"secret.schedule_deleted"},
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/secret-templates/{id}/apply", []string{"secret_template.applied"},
		"EXPECTED: apply is a preview: core ApplyTemplate merges the template defaults into the request and stores nothing; the event records the preview")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/users/{id}/unlock", []string{"account.unlocked"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/users/{id}/revoke-sessions", []string{"account.sessions_revoked"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST DELETE /api/v1/auth/sessions/{id}", []string{"session.revoked"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST DELETE /api/v1/auth/tokens/expired", []string{"pat.revoked"},
		"ARTEFACT: fixture no-op (zero target rows, or the request repeats the stored values); the audit row is the attempt record")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/compliance/digest/send", []string{"compliance.digest_skipped_no_channel"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/compliance/evidence/verify", []string{"compliance.evidence_verified"},
		"EXPECTED: the audit row is the effect or records a run/attempt/confirmation; the code states it changes no state (e.g. AttestAccessReviewGrant)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/compliance/snapshots", []string{"compliance.snapshot_taken"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/dynamic-secrets/leases/{leaseID}/renew", []string{"dynamic_lease.renewed"},
		"ARTEFACT: the change is in a masked column (expiry timestamp or encrypted DSN, presence-only in the snapshot)")
	registerAuditDiffKnown(adPhantomAudit, "GRPC keyorix.v1.DynamicSecretService.RenewLease", []string{"dynamic_lease.renewed"},
		"ARTEFACT: the change is in a masked column (expiry timestamp or encrypted DSN, presence-only in the snapshot)")
	registerAuditDiffKnown(adUnexplainedChange, "REST POST /scim/v2/Users", nil,
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST PUT /scim/v2/Users/{id}", nil,
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST PATCH /scim/v2/Users/{id}", nil,
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST DELETE /scim/v2/Users/{id}", nil,
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adUnexplainedChange, "REST POST /scim/v2/Groups", nil,
		"EXPECTED: SCIM requests carry the static-token principal, no user id (ProvisionSCIMUser: actorID is 0 for the provisioner)")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/audit/checkpoint", []string{"audit.checkpoint_written"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "GRPC keyorix.v1.AuditService.WriteAuditCheckpoint", []string{"audit.checkpoint_written"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
	registerAuditDiffKnown(adPhantomAudit, "REST PATCH /api/v1/dynamic-secrets/configs/{id}/admin-dsn", []string{"dynamic_secret.config_admin_dsn_updated"},
		"ARTEFACT: the change is in a masked column (expiry timestamp or encrypted DSN, presence-only in the snapshot)")
	registerAuditDiffKnown(adPhantomAudit, "GRPC keyorix.v1.DynamicSecretService.UpdateConfigAdminDSN", []string{"dynamic_secret.config_admin_dsn_updated"},
		"ARTEFACT: the change is in a masked column (expiry timestamp or encrypted DSN, presence-only in the snapshot)")
	registerAuditDiffKnown(adUnexplainedChange, "REST POST /system/init", nil,
		"EXPECTED: unauthenticated first-run bootstrap, no principal exists")
	registerAuditDiffKnown(adPhantomAudit, "REST POST /api/v1/auth/webauthn/reauth/finish", []string{"mfa.reauth_verified", "auth.session_second_factor_confirmed"},
		"ARTEFACT: the change is confined to an exempt model (sessions, lockout counters, audit checkpoints, snapshots, step-up grants) or the fixture user was not locked")
}
