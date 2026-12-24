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
//   - HISTORICAL: a record with its own lifetime that keeps naming the purged
//     user (audit trail, call log, break-glass review, approval sign-off, the
//     secret a user created); backupfmt.HistoricalReferences lists those with a
//     reason each, and restore's dangling-reference check skips exactly them.
//
// TestUserReferencesAreClassified (backupfmt/user_purge_refs_guard_test.go)
// fails when a new column referencing a user is in neither list.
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

// purgeUserReferences deletes every row classified CASCADE above. eligible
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
	return nil
}
