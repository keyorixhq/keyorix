package admin

// restore_end_credentials.go: a restore ends the credentials its archive
// carried (REDTEAM D-2, DATA F4, ASBUILT-1 decision 3(b), 2026-12-25). An
// archive holds every session, personal access token and machine credential
// that was valid when it was taken, and every one-time code not yet used;
// restored as they are, a token revoked or a code used since the backup works
// again, and anyone who copied the archive holds the rows that go with them.
//
// By default the load transaction ends them, after the pre-install audit
// verification and before the commit, so a restore never commits with them
// valid: sessions and in-flight login steps are deleted, tokens are marked
// revoked, unused recovery codes are marked used, password-reset rows are
// deleted and active setup links are marked expired. Dynamic-secret leases
// are not touched: they are credentials issued to external systems, which a
// restore cannot revoke there. --keep-credentials opts out, recorded in the
// audit trail like --allow-rollback.

import (
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// restoreKeepCredentials is --keep-credentials.
var restoreKeepCredentials bool

func init() {
	restoreCmd.Flags().BoolVar(&restoreKeepCredentials, "keep-credentials", false,
		"Keep the sessions, personal access tokens, machine credentials and one-time codes the archive carried valid (dangerous; recorded in the audit trail). By default the restore ends them")
}

// credentialsEndedEventText is appended to the admin.restore_completed text
// (no event of its own: audit counts of a default restore stay as they were).
// The journal carries it, and on PostgreSQL the journal is written before the
// load, so it names the kinds, not the counts (stdout prints those).
const credentialsEndedEventText = "restore ended the credentials the archive carried: every session, personal access token, machine " +
	"credential and service-account token, unused MFA recovery code, password-reset and setup link, and in-flight MFA or SSO step " +
	"is no longer valid; dynamic-secret leases were not touched"

// credentialsKeptEventText is the admin.restore_credentials_kept text.
const credentialsKeptEventText = "--keep-credentials was used -- every session, personal access token, machine credential and one-time " +
	"code the archive carried is valid on this host again, including any that was revoked or used after the backup was taken"

// endedCredentials counts what endRestoredCredentials ended, per kind.
type endedCredentials struct {
	sessions, pats, machineCredentials, serviceTokens   int64
	recoveryCodes, passwordResets, setupLinks, inFlight int64
}

func (c endedCredentials) String() string {
	return fmt.Sprintf("%d session(s), %d personal access token(s), %d machine credential(s), %d service-account token(s), "+
		"%d MFA recovery code(s), %d password-reset row(s), %d setup link(s), %d in-flight MFA/SSO step(s)",
		c.sessions, c.pats, c.machineCredentials, c.serviceTokens, c.recoveryCodes, c.passwordResets, c.setupLinks, c.inFlight)
}

// endRestoredCredentials ends, in tx, every credential the loaded archive
// carried (the list in the file comment). Column updates skip model hooks:
// they change one column of many rows, never a whole model.
func endRestoredCredentials(tx *gorm.DB, now time.Time) (endedCredentials, error) {
	var c endedCredentials
	now = now.UTC()
	steps := []struct {
		what  string
		count *int64
		run   func() *gorm.DB
	}{
		{"sessions", &c.sessions, func() *gorm.DB { return tx.Where("1 = 1").Delete(&models.Session{}) }},
		{"personal access tokens", &c.pats, func() *gorm.DB {
			return tx.Model(&models.PersonalAccessToken{}).Where("revoked = ?", false).UpdateColumn("revoked", true)
		}},
		{"machine credentials", &c.machineCredentials, func() *gorm.DB {
			return tx.Model(&models.MachineIdentityCredential{}).Where("revoked = ?", false).UpdateColumn("revoked", true)
		}},
		{"service-account tokens", &c.serviceTokens, func() *gorm.DB {
			return tx.Model(&models.APIToken{}).Where("revoked = ?", false).UpdateColumn("revoked", true)
		}},
		{"MFA recovery codes", &c.recoveryCodes, func() *gorm.DB {
			return tx.Model(&models.MFARecoveryCode{}).Where("used_at IS NULL").UpdateColumn("used_at", now)
		}},
		{"password resets", &c.passwordResets, func() *gorm.DB { return tx.Where("1 = 1").Delete(&models.PasswordReset{}) }},
		{"setup links", &c.setupLinks, func() *gorm.DB {
			return tx.Model(&models.SetupToken{}).Where("state = ?", core.SetupTokenActive).UpdateColumn("state", core.SetupTokenExpired)
		}},
		{"MFA challenges", &c.inFlight, func() *gorm.DB { return tx.Where("1 = 1").Delete(&models.MFAChallenge{}) }},
		{"WebAuthn ceremonies", &c.inFlight, func() *gorm.DB { return tx.Where("1 = 1").Delete(&models.WebAuthnSession{}) }},
		{"MFA step-up tokens", &c.inFlight, func() *gorm.DB { return tx.Where("1 = 1").Delete(&models.MFAStepupToken{}) }},
		{"MFA step-up grants", &c.inFlight, func() *gorm.DB { return tx.Where("1 = 1").Delete(&models.MFAStepUpGrant{}) }},
		{"SSO login states", &c.inFlight, func() *gorm.DB { return tx.Where("1 = 1").Delete(&models.SSOLoginState{}) }},
	}
	for _, s := range steps {
		res := s.run()
		if res.Error != nil {
			return c, fmt.Errorf("end the restored %s: %w", s.what, res.Error)
		}
		*s.count += res.RowsAffected
	}
	return c, nil
}

// endOrKeepRestoredCredentials is the load transaction's credential step:
// it ends them unless --keep-credentials, and prints what it did.
func endOrKeepRestoredCredentials(tx *gorm.DB) error {
	if restoreKeepCredentials {
		fmt.Println("WARNING: --keep-credentials is in effect: the sessions, tokens, machine credentials and one-time codes this " +
			"archive carried stay valid, including any revoked or used after the backup was taken. Recording this to the audit trail.")
		return nil
	}
	ended, err := endRestoredCredentials(tx, time.Now())
	if err != nil {
		return err
	}
	fmt.Printf("Ended the credentials the archive carried: %s. Users sign in again; tokens and machine credentials are "+
		"reissued (pass --keep-credentials to keep them).\n", ended)
	return nil
}
