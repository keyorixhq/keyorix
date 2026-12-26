package core

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// EventSSOUnlinked is written when an administrator removes the SSO owner of an
// account (UnlinkUserSSO), in the same transaction as the removal.
const EventSSOUnlinked = "auth.sso_unlinked"

// ErrNoSSOIdentity is returned (wrapped in ErrValidation) by UnlinkUserSSO for an
// account no SSO identity owns.
var ErrNoSSOIdentity = errors.New("the account has no SSO identity to unlink")

// errSSOUnlinkRaced ends UnlinkUserSSO's transaction without a row when the
// conditional write matched nothing.
var errSSOUnlinkRaced = errors.New("the account's SSO identity changed while it was being unlinked; retry")

// UnlinkUserSSO removes the SSO owner of userID (INFOSEC-SSO-BINDING-1): the
// recorded provider and subject, and an sso:<provider>:<subject> external_id. A
// bare SCIM externalId stays, so SCIM keeps managing the account. Afterwards the
// account has no SSO owner, and the next SSO login whose verified e-mail matches
// it binds it again (resolveSSOUser), under the same administrator-tier rule.
// An sso: external_id becomes the unlinked marker (ssoUnlinkedExternalID), not
// empty: the account stays off local login and off reissue-one-time-password
// until it is bound again. Turning an account local is a different, explicit act.
// This is the step an IdP migration that changes subjects needs: until it is
// done, the new subject is refused (auth.sso_bound_elsewhere_refused).
//
// Gated like the other identity edits of another account: users.write at the
// HTTP layer, and here the admin-rank ceiling (an actor never unlinks a
// higher-ranked account). Existing sessions are not revoked: the account and its
// owner are the same person, only the binding is reset. The write is a
// column-scoped compare-and-set that commits with its auth.sso_unlinked row or
// not at all.
func (c *KeyorixCore) UnlinkUserSSO(ctx context.Context, adminID, userID uint) error {
	if userID == 0 {
		return validationErrorf("%s: user ID is required", i18n.T("ErrorValidation", nil))
	}
	if adminID == 0 {
		return fmt.Errorf("%w: an SSO unlink needs an identified administrator", ErrInsufficientAdminAuthority)
	}
	if err := c.requireAdminRankCeilingForTarget(ctx, adminID, userID, "unlink the SSO identity of"); err != nil {
		return err
	}
	u, err := c.storage.GetUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("user not found: %w", err)
	}
	legacy := strings.HasPrefix(u.ExternalID, ssoExternalIDScheme)
	if u.SSOProvider == "" && (!legacy || isSSOUnlinkedExternalID(u.ExternalID)) {
		return fmt.Errorf("%w: %w", ErrValidation, ErrNoSSOIdentity)
	}
	from := storage.SSOOwnerBinding{Provider: u.SSOProvider, Subject: u.SSOSubject, ExternalID: u.ExternalID}
	to := storage.SSOOwnerBinding{ExternalID: u.ExternalID}
	if legacy {
		// Never "": an empty external_id is a local account to the local-login and
		// reissue-one-time-password refusals, so an unlink would hand the account
		// back to its pre-bind password or to an administrator's reissue. The
		// marker keeps it SSO-managed until an SSO login binds it again.
		to.ExternalID = ssoUnlinkedExternalID(userID)
	}
	provider := u.SSOProvider
	if provider == "" {
		provider = "(recorded only in its external id)"
	}
	aid := adminID
	return c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		matched, werr := tx.SetUserSSOOwnerIfMatches(ctx, userID, from, to, c.now())
		if werr != nil {
			return werr
		}
		if !matched {
			return errSSOUnlinkRaced
		}
		// Names the account, the provider and the admin; never the subject.
		c.writeAuditEventFullOn(ctx, tgt, EventSSOUnlinked, &aid, nil, nil, "",
			fmt.Sprintf("SSO identity of provider %s unlinked from user %d by admin %d", provider, userID, adminID))
		return nil
	})
}
