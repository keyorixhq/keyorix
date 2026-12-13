package core

// sso_local_login.go — JIT-OFFB-LOCAL-LOGIN-1, design note
// docs/design/jit-offboarding.md §4(d) d3, NA-3 answered "b" on 2026-12-08.
//
// An SSO sign-in that claims a native account by verified email writes only
// external_id = sso:<provider>:<sub> (resolveSSOUser), so the account kept its
// local password; and any account in that scheme, JIT-created ones included,
// can enrol a passkey while signed in through SSO. Either was a way back in
// after the IdP disabled the user (threat model SCIM-7). Every local login path
// (password, TOTP/recovery code, WebAuthn second factor, passwordless WebAuthn)
// now refuses an sso: account, unless it holds a global admin-tier role: those
// keep a local path as the break-glass for an IdP outage (SSO-4), and the
// startup notice and `admin validate --posture` name them
// (ListSSOAdminsWithLocalLogin).

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ErrLocalLoginSSOManaged marks a local login refused because the account is
// in the sso: external-id scheme and is not a global administrator. It is for
// server-side classification only: the error a caller gets reads exactly like
// a wrong credential (localLoginSSOManagedError), so the refusal confirms
// neither the password nor that the account is IdP-linked.
var ErrLocalLoginSSOManaged = errors.New("local login refused: the account is managed by an SSO identity provider")

// localLoginSSOManagedError is ErrLocalLoginSSOManaged with the wrong-password
// text, like loginNotEvaluatedError.
type localLoginSSOManagedError struct{}

func (*localLoginSSOManagedError) Error() string        { return "invalid credentials" }
func (*localLoginSSOManagedError) Is(target error) bool { return target == ErrLocalLoginSSOManaged }

// isSSOExternalID reports whether externalID is in the scheme the SSO sign-in
// path writes (ssoExternalID), the same test scimOwned negates.
func isSSOExternalID(externalID string) bool {
	return strings.HasPrefix(externalID, ssoExternalIDScheme)
}

// ssoLocalLoginRefused reports whether user may not complete a local login:
// true for an sso: account without a global admin-tier role (direct or through
// a group, targetHasGlobalAdminRole). A native or SCIM account is never
// refused here and costs no storage read. An error means "cannot tell"; every
// caller fails closed on it and the returned bool is then true.
func (c *KeyorixCore) ssoLocalLoginRefused(ctx context.Context, user *models.User) (bool, error) {
	if !isSSOExternalID(user.ExternalID) {
		return false, nil
	}
	admin, err := c.targetHasGlobalAdminRole(ctx, user.ID)
	if err != nil {
		return true, fmt.Errorf("resolving whether an SSO-linked account is a global administrator: %w", err)
	}
	return !admin, nil
}

// ListSSOAdminsWithLocalLogin returns every active global admin-tier holder
// (ListGlobalAdminHolders) whose account is in the sso: scheme, in ascending
// ID order: the accounts NA-3 lets keep a local login after the IdP disables
// them. Backs the startup notice and the `admin validate --posture` warning.
func (c *KeyorixCore) ListSSOAdminsWithLocalLogin(ctx context.Context) ([]*models.User, error) {
	admins, err := c.ListGlobalAdminHolders(ctx)
	if err != nil {
		return nil, err
	}
	var out []*models.User
	for _, u := range admins {
		if isSSOExternalID(u.ExternalID) {
			out = append(out, u)
		}
	}
	return out, nil
}

// SSOAdminLocalLoginWarning is the startup and `admin validate --posture` line
// for the accounts ListSSOAdminsWithLocalLogin returns; empty for none.
func SSOAdminLocalLoginWarning(admins []*models.User) string {
	if len(admins) == 0 {
		return ""
	}
	names := make([]string, 0, len(admins))
	for _, u := range admins {
		names = append(names, fmt.Sprintf("%s (id %d)", u.Username, u.ID))
	}
	return fmt.Sprintf("SECURITY: %d SSO-linked administrator(s) keep local sign-in (password, TOTP, passkey) "+
		"as the break-glass for an identity-provider outage: %s. Disabling them at the IdP does not end that "+
		"sign-in; suspend them in Keyorix when they leave (keyorix user suspend --id <id>). Every other SSO-linked "+
		"account is refused local sign-in -- see docs/security/threat-models/scim-and-sso-accounts.md (SCIM-7)",
		len(admins), strings.Join(names, ", "))
}
