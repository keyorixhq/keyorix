// local_purge_user_refs.go — the rows PurgeDeletedUsersBefore deletes with a
// purged user beyond its own hand-written statements (role and group
// membership, shares, PATs, secret ACLs, sessions): second-factor material,
// password history, the IdP link, outstanding tokens, the user's inbox and
// preferences, and the requests filed about or by the user.
//
// Every column that references a user has exactly one answer, as for secrets
// (local_purge_secret_refs.go):
//
//   - CASCADE: deleted in the purge's transaction (UserPurgeCascades, plus
//     UserPurgeIndirectCascades for the children of a cascaded table), or by
//     one of PurgeDeletedUsersBefore's own statements.
//   - NULLIFIED: a row that outlives the user but whose reference to it is an
//     authority grant, not attribution (UserPurgeNullifies): the purge sets the
//     column to 0 in the same transaction, so a later user who reuses the id
//     (restore resyncs sequences to max(id)) can never inherit it.
//   - HISTORICAL: a record with its own lifetime that keeps naming the purged
//     user (audit trail, call log, break-glass review, approval sign-off);
//     backupfmt.HistoricalReferences lists those with a reason each, and
//     restore's dangling-reference check skips exactly them.
//   - ATTRIBUTION: an actor column (created_by, decided_by, ...) that records
//     who did something and grants that user nothing (UserPurgeAttributions,
//     with a reason each). Restore does not check these columns.
//
// TestUserReferencesAreClassified (backupfmt/user_purge_refs_guard_test.go)
// fails when a new column referencing a user is in none of these lists;
// TestUserActorColumnsAreClassified does the same for actor columns.
package store

import (
	"fmt"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// UserPurgeCascade is one column holding a users.id whose rows
// PurgeDeletedUsersBefore deletes.
type UserPurgeCascade struct {
	Model  any
	Table  string
	Column string
}

// UserPurgeIndirectCascade is a table that references a CASCADED table (not the
// user itself): its rows go before the rows they reference.
type UserPurgeIndirectCascade struct {
	Model       any
	Table       string
	Column      string
	ParentTable string // the cascaded table the column references
}

// UserPurgeNullification is one column holding a users.id that
// PurgeDeletedUsersBefore sets to 0 instead of deleting the row. The table is
// the Model's: the update goes through the model, and readers derive the name.
type UserPurgeNullification struct {
	Model  any
	Column string
}

// UserPurgeNullifies lists the columns the user purge clears to 0. Deleted rows
// included (Unscoped): a soft-deleted secret can be restored later.
//
// secret_nodes.owner_id: ownership is an AUTHORITY GRANT (core
// secret_ownership.go), so a purged owner's id left on the secret would hand
// owner authority to whichever user next gets that id. 0 is the codebase's
// "ownerless" state (ClearProjectSecretOwnership does the same for an offboarded
// member); restore's dangling check skips 0 and still refuses any other value.
//
// sod_policies.created_by: the creator may delete the policy without being
// admin-tier (core DeleteSoDPolicy), and deleting a policy loosens a preventive
// control. Machine identities reach core with actor id 0, so 0 is not "nobody"
// by itself: core DeleteSoDPolicy refuses the creator branch when CreatedBy is
// 0, which leaves deletion to admin-tier principals only. Every column listed
// here needs such a 0 refusal at each place that compares it with the caller.
//
// project_memberships.invited_by: the inviter is notified when the invitee
// becomes active (core notifyMembershipActivated), so a reused id would receive
// another user's membership and project name. 0 is "nobody to notify".
func UserPurgeNullifies() []UserPurgeNullification {
	return []UserPurgeNullification{
		{&models.SecretNode{}, "owner_id"},
		{&models.SoDPolicy{}, "created_by"},
		{&models.ProjectMembership{}, "invited_by"},
	}
}

// UserPurgeAttribution is one actor column the user purge keeps on purpose:
// it names who did something, and nothing reads it as a grant of authority.
type UserPurgeAttribution struct {
	Table  string
	Column string
	Why    string
}

// UserPurgeAttributions lists the actor columns (created_by, decided_by, ...) and
// the polymorphic principal columns that keep a purged user's id after the purge.
// Each is a bare number with no personal data; the audit trail holds the same
// fact. A column that some code path reads as authority (the user it names may
// do more than others) does not belong here: it goes to UserPurgeNullifies.
func UserPurgeAttributions() []UserPurgeAttribution {
	const decision = "who decided; a decision record, read by no authorization check"
	const creator = "who created the row; read by no authorization check"
	return []UserPurgeAttribution{
		{"access_requests", "resolved_by", decision},
		{"access_review_campaigns", "created_by", creator},
		{"access_review_campaigns", "closed_by", decision},
		{"access_review_items", "decided_by", decision},
		{"access_review_items", "principal_id", "snapshot of the reviewed principal (user or group) at campaign open; " +
			"the review record, removed with its closed campaign by access-review retention"},
		{"alert_escalation_policies", "created_by", creator},
		{"anomaly_alerts", "acknowledged_by", decision},
		{"audit_events", "impersonated_by", "audit_events is append-only and hash-chained; audit retention removes it"},
		{"break_glass_activations", "reviewed_by", decision},
		{"break_glass_activations", "revoked_by", decision},
		{"legal_holds", "placed_by", "lets the placer lift an ACTIVE hold, but the purge never runs while a hold is " +
			"active (core PurgeExpiredSoftDeletes), so at purge time it names only released holds and grants nothing"},
		{"legal_holds", "released_by", decision},
		{"machine_identities", "created_by", "who created the identity; access review only uses it to REFUSE that " +
			"user reviewing the identity (self-review), so a reused id gains nothing"},
		{"machine_identity_oidc_bindings", "created_by", creator},
		{"mfa_reset_requests", "requested_by", "who asked; only used to refuse the requester approving the same " +
			"request (core mfa_reset.go), and the request is cascaded when its TARGET is purged"},
		{"mfa_reset_requests", "decided_by", decision},
		{"project_invitations", "invited_by", "the inviter's authority makes the grants when the invitation is accepted " +
			"(core applyInvitationGrants, requireInviterActive), so it is not attribution only; kept because 0 would " +
			"skip requireInviterActive and fail open; a purged inviter is not found, so a pending invitation is " +
			"refused at accept unless the id is reused first, and it expires after 14 days"},
		{"rejection_reason_templates", "created_by", creator},
		{"risk_exceptions", "created_by", "the creator may revoke the exception (tightens, never loosens) and may not " +
			"approve it; clearing it to 0 would let anyone approve a pending exception nobody answers for (#1529)"},
		{"risk_exceptions", "approved_by", decision},
		{"risk_exceptions", "revoked_by", decision},
		{"secret_acls", "granted_by", "who granted the ACL; read by no authorization check"},
		{"secret_dependencies", "created_by", creator},
		{"secret_templates", "created_by", creator},
		{"setup_tokens", "created_by", "who issued the token; read by no authorization check"},
	}
}

// UserPurgeCascades lists every mutable table whose rows belong to a purged
// user and are deleted with it. Order is the deletion order.
//
// access_requests filed BY the user and mfa_reset_requests ABOUT the user are
// cascaded: neither can ever be acted on once the user is gone, and their
// decisions are audit events, which stay.
func UserPurgeCascades() []UserPurgeCascade {
	return []UserPurgeCascade{
		{&models.MFASecret{}, "mfa_secrets", "user_id"},
		{&models.MFARecoveryCode{}, "mfa_recovery_codes", "user_id"},
		{&models.MFAStepupToken{}, "mfa_stepup_tokens", "user_id"},
		{&models.MFAStepUpGrant{}, "mfa_step_up_grants", "user_id"},
		{&models.MFAChallenge{}, "mfa_challenges", "user_id"},
		{&models.MFAResetRequest{}, "mfa_reset_requests", "target_user_id"},
		{&models.WebAuthnCredential{}, "web_authn_credentials", "user_id"},
		{&models.WebAuthnSession{}, "web_authn_sessions", "user_id"},
		{&models.PasswordHistory{}, "password_histories", "user_id"},
		{&models.PasswordReset{}, "password_resets", "user_id"},
		{&models.ExternalIdentity{}, "external_identities", "user_id"},
		{&models.APIToken{}, "api_tokens", "user_id"},
		{&models.SetupToken{}, "setup_tokens", "subject_user_id"},
		{&models.ProjectMembership{}, "project_memberships", "user_id"},
		{&models.AccessRequest{}, "access_requests", "user_id"},
		{&models.Notification{}, "notifications", "user_id"},
		{&models.Setting{}, "settings", "user_id"},
		{&models.StatsSnapshot{}, "stats_snapshots", "user_id"},
	}
}

// UserPurgeIndirectCascades lists the children of cascaded tables. They are
// deleted BEFORE the cascades above (children first).
func UserPurgeIndirectCascades() []UserPurgeIndirectCascade {
	return []UserPurgeIndirectCascade{
		{&models.AccessRequestApproval{}, "access_request_approvals", "request_id", "access_requests"},
	}
}

// purgeUserReferences deletes every row classified CASCADE above and clears
// every column classified NULLIFIED. eligible
// returns a fresh subquery of the users ids being purged (a *gorm.DB is
// stateful, so one per use).
func purgeUserReferences(tx *gorm.DB, eligible func() *gorm.DB) error {
	cascades := UserPurgeCascades()
	for _, c := range UserPurgeIndirectCascades() {
		var parents *gorm.DB
		for _, d := range cascades {
			if d.Table == c.ParentTable {
				parents = tx.Unscoped().Table(d.Table).Select("id").Where(d.Column+" IN (?)", eligible())
			}
		}
		if parents == nil {
			return fmt.Errorf("user purge: indirect cascade %s.%s names parent table %q, which is not a user-keyed cascade",
				c.Table, c.Column, c.ParentTable)
		}
		if e := tx.Unscoped().Where(c.Column+" IN (?)", parents).Delete(c.Model).Error; e != nil {
			return e
		}
	}
	for _, c := range cascades {
		if e := tx.Unscoped().Where(c.Column+" IN (?)", eligible()).Delete(c.Model).Error; e != nil {
			return e
		}
	}
	for _, n := range UserPurgeNullifies() {
		// The model is named in the chain (not read from the registry) so the
		// full-row-writer guard can tell which table this write updates.
		var q *gorm.DB
		switch n.Model.(type) {
		case *models.SecretNode:
			q = tx.Unscoped().Model(&models.SecretNode{})
		case *models.SoDPolicy:
			q = tx.Model(&models.SoDPolicy{})
		case *models.ProjectMembership:
			q = tx.Model(&models.ProjectMembership{})
		default:
			return fmt.Errorf("user purge: no update path for nullified %T.%s", n.Model, n.Column)
		}
		if e := q.Where(n.Column+" IN (?)", eligible()).Update(n.Column, 0).Error; e != nil {
			return fmt.Errorf("user purge: clear %T.%s: %w", n.Model, n.Column, e)
		}
	}
	return nil
}
