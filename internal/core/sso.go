// sso.go — human single-sign-on via OIDC (authorization-code flow). A user clicks
// "Sign in with SSO", is redirected to their IdP, and on callback Keyorix verifies
// the id_token (signature via the issuer's JWKS, issuer, audience=client_id, expiry,
// and the nonce it issued), maps the identity to a Keyorix user (this provider's
// scoped externalId first, then a provider-gated email fallback), and mints the SAME
// session a password login would — so an
// IdP-provisioned (passwordless) user can actually sign in. SSO logins bypass
// Keyorix-local MFA: the IdP is the trusted authenticator.
//
// When a provider has auto_provision enabled, a first login whose verified identity
// matches no existing account JIT-creates one (active, passwordless, default_role
// baseline) instead of being refused — so an IdP that isn't wired for SCIM push can
// still onboard users on demand. Off by default: an unknown identity is refused.
package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	ssoStateTTL          = 10 * time.Minute
	EventSSOLogin        = "auth.sso_login"
	EventSSOJITProvision = "auth.sso_jit_provisioned"
	EventSSOGroupsSynced = "auth.sso_groups_synced"
	EventSSORolesSynced  = "auth.sso_roles_synced"
	// EventSSOLinked is written when an SSO login binds its IdP identity to an
	// existing account with no SSO owner (local or SCIM-provisioned) by verified
	// email (bindSSOOwner), or records the first subject of a subject-less binding,
	// in the same transaction as the binding (FIX-AUDIT-OUTAGE-SSO-GRANTS-1, G4).
	EventSSOLinked = "auth.sso_linked"
	// EventSSOReconcileRefused is written whenever a group/role reconcile did not
	// fully apply and the login is refused over it (#2903): it names every step
	// that failed (which group or role, add or remove) and what had already been
	// applied before the refusal. Class C means the applied part is NOT rolled
	// back, so this event is the only record of it.
	EventSSOReconcileRefused = "auth.sso_reconcile_refused"
	// EventSSOLoginSessionFailed is written (Success=false) when an SSO login
	// passed every gate, JIT provisioning and reconcile included, and then the
	// session could not be created (#2839). Class C: the account and its
	// reconciled groups/roles are kept, not rolled back, and the next login for
	// the same identity reuses them (no duplicate account, no extra grant). This
	// event is the record that the login itself failed after those writes.
	EventSSOLoginSessionFailed = "auth.sso_login_session_failed"
	// EventSSOReconcileLastAdminRefused replaces EventSSOReconcileRefused when one
	// of the failed steps is a removal the last-admin guard refused: the IdP
	// revoked the install's last administrator's admin-conferring group or role.
	// The login stays refused (the IdP's revocation wins -- Andrei, 2026-10-10);
	// this distinct type exists so an operator can alert on it, because the way
	// back is out of band (re-add the user at the IdP, or `keyorix-server admin
	// recover-admin`).
	EventSSOReconcileLastAdminRefused = "auth.sso_reconcile_last_admin_removal_refused"
	ssoClockSkew                      = 60 * time.Second
	ssoDefaultRole                    = "system_viewer"
	ssoDefaultGroupClaim              = "groups"
)

// ssoJITProvisionDetail is the structured payload stored in an
// auth.sso_jit_provisioned event's Diff field, carrying the role actually
// requested for the new account. ReconcileUserBaselineRoles
// (user_baseline_role_reconcile.go) reads NonDefaultRole to tell a user who
// never held system_viewer because the provider's own DefaultRole config
// gave them a different baseline apart from one simply missing it due to the
// pre-#2188 bootstrap-ordering bug — the free-text "role=%s" already in the
// event's Description is for a human reader, not a stable machine-parseable
// field.
type ssoJITProvisionDetail struct {
	Role           string `json:"role,omitempty"`
	NonDefaultRole bool   `json:"non_default_role,omitempty"`
}

// SAMLAuthn is the slice of a SAML Service Provider the SSO flow needs (satisfied by
// *saml.Provider). A type alias of ports.SAMLServiceProvider (ADR-109 step 1) — kept
// under its original name so existing callers/tests are unaffected, and so the SAML
// login path stays unit-testable without a live IdP or a signed response.
type SAMLAuthn = ports.SAMLServiceProvider

// SSOProvider is a resolved SSO provider. Type is "oidc" (the default) or "saml"; the
// type-specific fields (OAuth/JWKS for OIDC, SAML for SAML) are set accordingly, while
// the provisioning + group/role-mapping fields below are shared by both.
type SSOProvider struct {
	Name        string
	Type        string // "oidc" (default) | "saml"
	Issuer      string
	ClientID    string
	OAuth       *oauth2.Config // OIDC: ClientID/Secret + discovered Auth/Token endpoints + redirect
	CompleteURL string         // <redirect origin>/sso/complete — where the browser lands
	SAML        SAMLAuthn      // SAML: the Service Provider (nil for OIDC providers)

	// HTTPClient carries the OIDC code exchange. buildSSOProviders (server/wire_sso.go)
	// sets the guarded IdP client it also uses for discovery. Required for OIDC: with
	// none, CompleteSSO refuses rather than let x/oauth2 fall back to
	// http.DefaultClient (#4738).
	HTTPClient *http.Client

	AutoProvision bool   // JIT-create an account on first login for an unknown identity
	DefaultRole   string // baseline role for JIT-provisioned users ("" → system_viewer)

	// TrustAssertedEmail opts a SAML provider into treating its asserted email as
	// verified for resolveSSOUser's email-fallback account linking. SAML carries no
	// per-assertion equivalent of OIDC's email_verified claim — the assertion being
	// IdP-signed only proves the IdP sent it, not that the IdP itself verified
	// ownership of that address (a self-service/low-trust IdP could let a user set
	// any email). Off by default: without it, CompleteSAML's email fallback can
	// still seed a brand-new JIT account (nothing to take over) but cannot claim an
	// EXISTING one — closing a SAML-specific account-takeover path (#89) that
	// OIDC's real email_verified claim already closes. Ignored for OIDC providers.
	TrustAssertedEmail bool

	// IdPAdministersEmail says this IdP administers its users' e-mail addresses
	// (config insecure_idp_administers_email, D7 of FABLE-INFOSEC-SSO-1). Off by default:
	// a JIT account created from an assertion whose address is not verified (OIDC
	// without email_verified=true, SAML without TrustAssertedEmail) gets no e-mail
	// of record. On: the asserted address is stored. It never makes an address
	// count as verified for binding an existing account.
	IdPAdministersEmail bool

	GroupSync   bool   // reconcile native group memberships from the IdP groups claim on login
	GroupsClaim string // id_token claim carrying group names ("" → "groups")

	// GroupRoleMap maps an IdP group-claim value to a Keyorix (system) role name. When
	// non-empty, each login reconciles the user's grants of the MAPPED roles to match
	// their asserted groups — the IdP drives those role assignments. Roles outside the
	// map are never touched (so manual grants are safe).
	GroupRoleMap map[string]string
}

// errSSONoExchangeClient refuses an OIDC code exchange for a provider built
// without its guarded HTTP client (#4738). A fixed text: the handler masks it.
var errSSONoExchangeClient = errors.New("SSO provider has no token-exchange client")

// SetSSOProviders wires the configured providers (built from config + discovery at
// startup) and the JWKS resolver used to verify id_tokens. nil/empty disables SSO.
func (c *KeyorixCore) SetSSOProviders(providers map[string]*SSOProvider, jwks JWKSResolver) {
	c.ssoProviders = providers
	c.ssoJWKS = jwks
}

// SSOEnabled reports whether any SSO provider is configured.
func (c *KeyorixCore) SSOEnabled() bool { return len(c.ssoProviders) > 0 }

// SSOProviderNames returns the configured provider names, sorted — for the login page.
func (c *KeyorixCore) SSOProviderNames() []string {
	names := make([]string, 0, len(c.ssoProviders))
	for n := range c.ssoProviders {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// SSOCompleteURL returns the browser-facing completion URL for a provider.
func (c *KeyorixCore) SSOCompleteURL(provider string) (string, bool) {
	if p, ok := c.ssoProviders[provider]; ok {
		return p.CompleteURL, true
	}
	return "", false
}

// oidcProvider resolves a configured OIDC provider by name. buildSSOProviders
// (server/main.go) never sets Type for an OIDC provider — it's left as the zero
// value, "" — so "not saml" is treated as OIDC here, mirroring samlProvider's
// reciprocal check. This guards the OIDC flow (which dereferences OAuth
// unconditionally) against being invoked for a provider configured with
// Type: "saml", whose OAuth field is always nil.
func (c *KeyorixCore) oidcProvider(name string) (*SSOProvider, error) {
	p, ok := c.ssoProviders[name]
	if !ok || p.Type == "saml" || p.OAuth == nil {
		// #4059: a fixed text, never the caller's provider name (the begin route is
		// unauthenticated and takes the name from the path).
		return nil, errors.New("unknown SSO provider")
	}
	return p, nil
}

// BeginSSO creates and stores the CSRF state + nonce and returns the IdP
// authorization URL to redirect the browser to.
func (c *KeyorixCore) BeginSSO(ctx context.Context, providerName, returnTo string) (string, error) {
	p, err := c.oidcProvider(providerName)
	if err != nil {
		return "", err
	}
	state, err := randToken()
	if err != nil {
		return "", err
	}
	nonce, err := randToken()
	if err != nil {
		return "", err
	}
	// PKCE (RFC 7636): generate a code_verifier, persist it with the login state
	// (server-side only), and send just its S256 challenge to the IdP. CompleteSSO
	// replays the verifier on the token exchange, so an authorization code
	// intercepted between the IdP redirect and the callback cannot be redeemed
	// without the verifier this browser's login state holds. This is defence in
	// depth on top of the confidential-client secret and the single-use state row —
	// the OAuth 2.1 / OIDC baseline (F1, adversarial-review 2026-09-14).
	verifier := oauth2.GenerateVerifier()
	now := c.now().UTC()
	if err := c.storage.CreateSSOLoginState(ctx, &models.SSOLoginState{
		State:        state,
		Nonce:        nonce,
		Provider:     providerName,
		ReturnTo:     sanitizeReturnTo(returnTo),
		CodeVerifier: verifier,
		ExpiresAt:    now.Add(ssoStateTTL),
		CreatedAt:    now,
	}); err != nil {
		return "", err
	}
	return p.OAuth.AuthCodeURL(state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.S256ChallengeOption(verifier),
	), nil
}

// validateSSOLoginState consumes and validates the stored login state for a
// callback: checks provider match and expiry. Returns the state row on success.
func (c *KeyorixCore) validateSSOLoginState(ctx context.Context, providerName, state string) (*models.SSOLoginState, error) {
	st, err := c.storage.ConsumeSSOLoginState(ctx, state)
	if err != nil {
		return nil, fmt.Errorf("invalid or expired login state")
	}
	if st.Provider != providerName {
		return nil, fmt.Errorf("login state does not match the callback provider")
	}
	if c.now().After(st.ExpiresAt) {
		return nil, fmt.Errorf("login state expired")
	}
	return st, nil
}

// CompleteSSO consumes the state, exchanges the code, verifies the id_token, maps it
// to a user, and mints a session. Returns the session, the user, and the in-app path
// to land on (ReturnTo, may be empty).
func (c *KeyorixCore) CompleteSSO(ctx context.Context, providerName, code, state, userAgent, ip string) (*models.Session, *models.User, string, error) {
	p, err := c.oidcProvider(providerName)
	if err != nil {
		return nil, nil, "", fmt.Errorf("unknown SSO provider")
	}
	st, err := c.validateSSOLoginState(ctx, providerName, state)
	if err != nil {
		return nil, nil, "", err
	}

	// Replay the PKCE code_verifier stored at BeginSSO so the IdP binds this
	// exchange to the challenge it saw on the auth request (RFC 7636). Only sent
	// when the state row carries a verifier: a row created before PKCE was added
	// (an in-flight login across an upgrade) has none, and sending an empty
	// verifier against an auth request that carried no challenge would needlessly
	// risk rejection — omitting it preserves the pre-PKCE flow for those.
	exchangeOpts := []oauth2.AuthCodeOption{}
	if st.CodeVerifier != "" {
		exchangeOpts = append(exchangeOpts, oauth2.VerifierOption(st.CodeVerifier))
	}
	// #4738: the exchange sends the client credentials and the code to the
	// discovered token_endpoint, so it must run on the provider's guarded client.
	// x/oauth2 reads it from the context and otherwise uses http.DefaultClient.
	if p.HTTPClient == nil {
		return nil, nil, "", errSSONoExchangeClient
	}
	tok, err := p.OAuth.Exchange(context.WithValue(ctx, oauth2.HTTPClient, p.HTTPClient), code, exchangeOpts...)
	if err != nil {
		return nil, nil, "", fmt.Errorf("authorization-code exchange failed: %w", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return nil, nil, "", fmt.Errorf("the token response carried no id_token")
	}
	sub, email, name, emailVerified, err := c.verifyIDToken(ctx, p, st.Nonce, rawID)
	if err != nil {
		return nil, nil, "", err
	}

	resolved, err := c.resolveSSOUser(ctx, p.Name, sub, email, emailVerified, ip)
	if err != nil {
		return nil, nil, "", err
	}
	user, err := c.ensureSSOUser(ctx, p, resolved, sub, email, emailVerified, name, ip)
	if err != nil {
		return nil, nil, "", err
	}
	if !user.IsActive || AccountLoginBlocked(user.ID, user.AccountState) {
		return nil, nil, "", fmt.Errorf("account suspended")
	}
	// Enforce per-account brute-force lockout (distinct from deactivation/suspension)
	// BEFORE any IdP-driven state mutation below (group/role reconciliation). A locked
	// account must not receive a new session via SSO even though the IdP authenticated
	// it — the lockout signals an active attack and must be honoured on all login
	// paths, same as password/TOTP/WebAuthn (see auth.go) — and its native group/role
	// state must stay frozen while the lock is in effect, not silently resynced by a
	// login attempt that's about to be refused anyway.
	if c.loginLocked(user) {
		return nil, nil, "", fmt.Errorf("account temporarily locked due to repeated failed logins; try again later")
	}
	// TOCTOU re-check only; the clear happens after the session actually exists
	// (#2894). SSO never FEEDS this counter (an IdP-rejected assertion never
	// reaches here), so a post-mint fault simply leaves it untouched rather than
	// at 0 — there is no wrong-credential branch here for it to differ from.
	if err := c.recheckLoginLockFailClosed(ctx, user); err != nil {
		return nil, nil, "", err
	}

	// Reconcile native group memberships and/or mapped role grants from the IdP's
	// groups claim, and refuse the login if that did not fully apply -- the same
	// rule CompleteSAML follows (#2839 item 1, #2903; extended to OIDC by #2907).
	// This used to be best-effort ("a sync failure must not block an otherwise-
	// valid login"), so a failed REVOCATION -- the IdP dropped the user from its
	// admin group and the removal errored or was refused -- left the user holding
	// the privilege AND minted a session carrying it for its whole lifetime.
	// Not rolled back on refusal: class C, see CompleteSAML and
	// docs/atomicity-exempt.tsv (the JIT:(*KeyorixCore).CompleteSAML row, whose
	// reconcile conditions cover this path too since #2907).
	if p.GroupSync {
		if rerr := c.syncSSOGroups(ctx, p, user.ID, rawID, ip); rerr != nil {
			log.Printf("CompleteSSO: refusing login for user %d: %v", user.ID, rerr)
			return nil, nil, "", ssoReconcileLoginRefusal(SSOMsgGroupReconcileRefused, rerr)
		}
	}
	if len(p.GroupRoleMap) > 0 {
		if rerr := c.syncSSORoles(ctx, p, user.ID, rawID, ip); rerr != nil {
			log.Printf("CompleteSSO: refusing login for user %d: %v", user.ID, rerr)
			return nil, nil, "", ssoReconcileLoginRefusal(SSOMsgRoleReconcileRefused, rerr)
		}
	}

	if err := c.enforceIdPLoginPasswordExpiryGate(ctx, user); err != nil {
		return nil, nil, "", err
	}
	if err := c.completeIdPFirstLogin(ctx, user, ip); err != nil {
		return nil, nil, "", err
	}
	// The session and its sso.login row commit together (#4718,
	// AUDIT-FAILCLOSED-LOGIN-1): a row the audit log refuses leaves no session and
	// the call returns ErrMutationAuditUnavailable.
	session, err := c.mintAuditedLoginSession(ctx, user.ID, userAgent, ip, func(tgt auditTarget) {
		// The login event names the same client address the session records (ip
		// is the handler's clientIP(r), trusted-proxy aware), as auth.login does
		// (#2934).
		c.writeAuditEventFullOn(ctx, tgt, EventSSOLogin, actorPtr(user.ID), nil, nil, ip,
			fmt.Sprintf("SSO login via %s (subject=%s)", providerName, sub))
	})
	if err != nil {
		c.auditSSOLoginSessionFailed(ctx, "SSO", providerName, user.ID, ip, err)
		return nil, nil, "", err
	}
	// Lockout clear AFTER mintSession (#2894), and panic-safe for the same
	// reason as the last-login stamp below (#2920): it runs after the session
	// is committed, so a panic must not turn a completed login into a failure.
	besteffort.Run(ctx, "sso.CompleteSSO.clearLoginFailures", func() error { c.clearLoginFailures(ctx, user); return nil })
	// Best-effort last-login stamp, panic-safe (#2910 fault sweep): it runs
	// AFTER the session is minted, so a panic here used to unwind past a
	// committed session and turn a completed login into a reported failure
	// with an orphan session. Every other login path already runs it
	// panic-safe (goSafe in the handlers).
	besteffort.Run(ctx, "sso.CompleteSSO.RecordLogin", func() error { return c.RecordLogin(ctx, user.ID) })
	return session, user, st.ReturnTo, nil
}

// samlProvider resolves a configured SAML provider by name.
func (c *KeyorixCore) samlProvider(name string) (*SSOProvider, error) {
	p, ok := c.ssoProviders[name]
	if !ok || p.Type != "saml" || p.SAML == nil {
		return nil, fmt.Errorf("unknown SAML provider")
	}
	return p, nil
}

// SAMLMetadata returns the SP metadata XML for a provider (served at the metadata route).
func (c *KeyorixCore) SAMLMetadata(name string) ([]byte, error) {
	p, err := c.samlProvider(name)
	if err != nil {
		return nil, err
	}
	return p.SAML.Metadata()
}

// BeginSAML starts an SP-initiated login: it builds a signed-or-unsigned AuthnRequest,
// stores the login state (RelayState key + the request ID for InResponseTo matching),
// and returns the IdP redirect URL. Mirrors BeginSSO for OIDC.
func (c *KeyorixCore) BeginSAML(ctx context.Context, name, returnTo string) (string, error) {
	p, err := c.samlProvider(name)
	if err != nil {
		return "", err
	}
	relayState, err := randToken()
	if err != nil {
		return "", err
	}
	redirectURL, requestID, err := p.SAML.AuthnRequest(relayState)
	if err != nil {
		return "", fmt.Errorf("build SAML request: %w", err)
	}
	// Reuse the SSO login-state row: State is the RelayState lookup key, Nonce carries
	// the AuthnRequest ID (matched against InResponseTo at the ACS).
	now := c.now().UTC()
	if err := c.storage.CreateSSOLoginState(ctx, &models.SSOLoginState{
		State:     relayState,
		Nonce:     requestID,
		Provider:  name,
		ReturnTo:  sanitizeReturnTo(returnTo),
		ExpiresAt: now.Add(ssoStateTTL),
		CreatedAt: now,
	}); err != nil {
		return "", err
	}
	return redirectURL, nil
}

// CompleteSAML consumes the RelayState, validates the SAMLResponse on r (signature,
// audience, recipient, time, InResponseTo — via the vetted library), maps the assertion
// to a user, reconciles groups/roles, and mints a session. Mirrors CompleteSSO.
func (c *KeyorixCore) CompleteSAML(ctx context.Context, name string, r *http.Request, relayState, userAgent, ip string) (*models.Session, *models.User, string, error) { // NOSONAR -- cognitive complexity 20, suppress go:S3776
	p, err := c.samlProvider(name)
	if err != nil {
		return nil, nil, "", err
	}
	st, err := c.storage.ConsumeSSOLoginState(ctx, relayState)
	if err != nil {
		return nil, nil, "", fmt.Errorf("invalid or expired login state")
	}
	if st.Provider != name {
		return nil, nil, "", fmt.Errorf("login state does not match the callback provider")
	}
	if c.now().After(st.ExpiresAt) {
		return nil, nil, "", fmt.Errorf("login state expired")
	}

	info, err := p.SAML.ParseResponse(r, []string{st.Nonce})
	if err != nil {
		return nil, nil, "", err
	}
	if strings.TrimSpace(info.Subject) == "" && strings.TrimSpace(info.Email) == "" {
		return nil, nil, "", fmt.Errorf("the assertion carried no subject or email")
	}

	// The assertion being IdP-signed proves the IdP sent this email, not that the
	// IdP verified the user OWNS it — SAML has no per-assertion equivalent of
	// OIDC's email_verified claim. Trusting it unconditionally let a self-service/
	// low-trust SAML IdP claim an EXISTING account (up to a native admin) merely
	// by asserting its address (#89). Gate on the provider's explicit opt-in
	// instead; see SSOProvider.TrustAssertedEmail.
	user, err := c.resolveSSOUser(ctx, p.Name, info.Subject, info.Email, p.TrustAssertedEmail, ip)
	if err != nil {
		return nil, nil, "", err
	}
	if user == nil {
		if !p.AutoProvision {
			return nil, nil, "", errors.New(SSOMsgNoAccountMatches)
		}
		// p.TrustAssertedEmail, not a hardcoded true — provisionSSOUser's own
		// race-guard re-runs resolveSSOUser with this exact value to decide
		// whether a just-materialised existing account may be claimed by email
		// match. Hardcoding true here let that internal re-check treat the
		// SAML-asserted email as verified regardless of the provider's own
		// TrustAssertedEmail setting, reopening the #89 SAML account-takeover
		// through the resolve-then-provision race window specifically.
		if user, err = c.provisionSSOUser(ctx, p, info.Subject, info.Email, p.TrustAssertedEmail, info.Name, ip); err != nil {
			return nil, nil, "", err
		}
	}
	if !user.IsActive || AccountLoginBlocked(user.ID, user.AccountState) {
		return nil, nil, "", fmt.Errorf("account suspended")
	}
	// Enforce per-account brute-force lockout BEFORE any IdP-driven state mutation
	// below (group/role reconciliation) — see the identical guard in CompleteSSO for
	// the full rationale. A locked account's native group/role state must stay frozen
	// while the lock is in effect, not silently resynced by a login attempt that's
	// about to be refused anyway.
	if c.loginLocked(user) {
		return nil, nil, "", fmt.Errorf("account temporarily locked due to repeated failed logins; try again later")
	}
	// TOCTOU re-check only; the clear happens after the session actually exists
	// (#2894). SSO never FEEDS this counter (an IdP-rejected assertion never
	// reaches here), so a post-mint fault simply leaves it untouched rather than
	// at 0 — there is no wrong-credential branch here for it to differ from.
	if err := c.recheckLoginLockFailClosed(ctx, user); err != nil {
		return nil, nil, "", err
	}

	// Reconcile whenever the assertion carried the groups attribute, EVEN WITH NO
	// VALUES (#2903 finding 2). An IdP asserting an empty group set is saying the
	// user is in no groups, and must reconcile to zero -- removing every stale
	// membership and managed role. This used to gate on len(info.Groups) > 0,
	// which read "present but empty" as "absent": a user the IdP had removed from
	// every group (admin group included) kept them all and got a session.
	//
	// An ABSENT attribute is a no-op, by decision: it means "this assertion
	// carries no group information" (many IdPs release the groups attribute only
	// when configured to), not "no groups". Treating it as empty would strip
	// every membership on every login from such an IdP. That is acceptable only
	// because Keyorix has no setting that REQUIRES the attribute when group sync
	// is on; if one is added, absence under it must refuse the login instead.
	// Matches the OIDC path's absent-claim no-op (extractTokenStringList's
	// `present`).
	//
	// #2839 item 1, Andrei's condition 1: mintSession runs ONLY if reconciliation
	// fully applied. Both calls used to discard their result (they returned
	// nothing), so a failed REVOCATION — the IdP dropped a user from its admin
	// group, the removal errored or was refused — left the user holding the group
	// or role and still handed them a session, for the session's whole lifetime.
	// Refusing the login is the only outcome that does not do that.
	//
	// The reconciled state is derived solely from info.Groups, which came out of
	// p.SAML.ParseResponse — i.e. the signed, audience- and time-validated
	// assertion. Nothing here reads request parameters or any prior stored group
	// state as a source of desired state (condition 2).
	//
	// Not rolled back on refusal, by design: this is a class-C step set (#2839,
	// docs/atomicity-exempt.tsv). Each reconciliation is idempotent and converges
	// on the next successful login, and a half-applied reconcile only ever leaves
	// the user with FEWER or equal privileges than the assertion grants plus the
	// ones its removal failed to take away — which is precisely why the login must
	// be refused rather than compensated. The refusal's audit event records what
	// had already applied (finishSSOReconcile).
	if info.GroupsPresent || len(info.Groups) > 0 {
		if p.GroupSync {
			if rerr := c.reconcileSSOGroups(ctx, p, user.ID, info.Groups, ip); rerr != nil {
				log.Printf("CompleteSAML: refusing login for user %d: %v", user.ID, rerr)
				return nil, nil, "", ssoReconcileLoginRefusal(SSOMsgGroupReconcileRefused, rerr)
			}
		}
		if len(p.GroupRoleMap) > 0 {
			if rerr := c.reconcileSSORoles(ctx, p, user.ID, info.Groups, ip); rerr != nil {
				log.Printf("CompleteSAML: refusing login for user %d: %v", user.ID, rerr)
				return nil, nil, "", ssoReconcileLoginRefusal(SSOMsgRoleReconcileRefused, rerr)
			}
		}
	}

	if err := c.enforceIdPLoginPasswordExpiryGate(ctx, user); err != nil {
		return nil, nil, "", err
	}
	if err := c.completeIdPFirstLogin(ctx, user, ip); err != nil {
		return nil, nil, "", err
	}
	// The session and its sso.login row commit together (#4718), as in CompleteSSO.
	session, err := c.mintAuditedLoginSession(ctx, user.ID, userAgent, ip, func(tgt auditTarget) {
		c.writeAuditEventFullOn(ctx, tgt, EventSSOLogin, actorPtr(user.ID), nil, nil, ip,
			fmt.Sprintf("SAML login via %s (subject=%s)", name, info.Subject))
	})
	if err != nil {
		c.auditSSOLoginSessionFailed(ctx, "SAML", name, user.ID, ip, err)
		return nil, nil, "", err
	}
	// Lockout clear after mint (#2894); both steps best-effort and panic-safe
	// -- see the identical steps in CompleteSSO.
	besteffort.Run(ctx, "sso.CompleteSAML.clearLoginFailures", func() error { c.clearLoginFailures(ctx, user); return nil })
	besteffort.Run(ctx, "sso.CompleteSAML.RecordLogin", func() error { return c.RecordLogin(ctx, user.ID) })
	return session, user, st.ReturnTo, nil
}

// auditSSOLoginSessionFailed records an SSO login refused because its session
// could not be created after provisioning and reconcile had applied (#2839,
// EventSSOLoginSessionFailed). The storage error goes to the log only; the
// event says what was kept. writeAuditEventFailed recovers its own panic, so
// the login's error answer stands whatever happens here.
func (c *KeyorixCore) auditSSOLoginSessionFailed(ctx context.Context, kind, provider string, userID uint, ip string, err error) {
	log.Printf("%s login via %s: session for user %d could not be created: %v", kind, provider, userID, err)
	c.writeAuditEventFailed(ctx, EventSSOLoginSessionFailed, actorPtr(userID), nil, ip,
		fmt.Sprintf("%s login via %s for user %d refused: the session could not be created; "+
			"the account and its reconciled groups/roles are kept and the next login reuses them", kind, provider, userID))
}

// ssoExternalIDScheme namespaces an SSO-provider-managed identity inside the shared
// external_id column. The SSO owner of an account lives in users.sso_provider and
// users.sso_subject (INFOSEC-SSO-BINDING-1); a scoped value "sso:<provider>:<subject>"
// is still written next to them for a JIT account and for a local account bound by
// email, and is read as the owner of an account bound before those columns existed
// (ssoOwnerOf). Bare external_ids (SCIM externalId, RFC 7644) are never rewritten: a
// SCIM account's owner lives only in the columns.
const ssoExternalIDScheme = "sso:"

// ssoExternalID builds the provider-scoped external_id for an SSO identity. Provider
// names never contain ':' (refused at boot by config validateSSOProviderNames and
// skipped by the server's buildSSOProviders), so the scheme + provider form a stable
// prefix.
func ssoExternalID(provider, subject string) string {
	return ssoExternalIDScheme + provider + ":" + subject
}

// ssoUnlinkedExternalIDPrefix starts the external_id UnlinkUserSSO leaves on an
// account that was bound in the sso: scheme. It is in that scheme, so the account
// stays SSO-managed (no local login, no reissue-one-time-password), and it names
// the empty provider, which no configured provider can be, so it never matches an
// asserted identity. ssoOwnerOf reads it as no owner.
const ssoUnlinkedExternalIDPrefix = ssoExternalIDScheme + ":unlinked:"

// ssoUnlinkedExternalID is the marker for account userID; unique per row, so the
// external_id unique index holds.
func ssoUnlinkedExternalID(userID uint) string {
	return fmt.Sprintf("%s%d", ssoUnlinkedExternalIDPrefix, userID)
}

func isSSOUnlinkedExternalID(externalID string) bool {
	return strings.HasPrefix(externalID, ssoUnlinkedExternalIDPrefix)
}

// ssoOwnerRelation is how the SSO owner of an account relates to an asserted
// identity (provider, subject).
type ssoOwnerRelation int

const (
	// ssoOwnerNone: the account has no SSO owner (a local or SCIM account never
	// bound). The verified e-mail may bind it once.
	ssoOwnerNone ssoOwnerRelation = iota
	// ssoOwnerSame: the account is owned by exactly this provider and subject
	// (both subjects empty included: a subject-less SAML binding).
	ssoOwnerSame
	// ssoOwnerSameProviderNoSubject: this provider owns the account through a
	// subject-less binding and the assertion now carries a subject.
	ssoOwnerSameProviderNoSubject
	// ssoOwnerOtherProvider: another provider owns the account.
	ssoOwnerOtherProvider
	// ssoOwnerOtherSubject: this provider owns the account under another subject.
	ssoOwnerOtherSubject
)

// ssoOwnerOf relates the SSO owner of u to (provider, subject)
// (INFOSEC-SSO-BINDING-1). The owner is the recorded sso_provider/sso_subject
// columns; on a row without them (bound before schema epoch 19, or restored from
// an older archive) it is the legacy external_id sso:<provider>:<subject>. A bare
// SCIM externalId names no SSO owner.
func ssoOwnerOf(u *models.User, provider, subject string) ssoOwnerRelation {
	ownerProvider, ownerSubject := u.SSOProvider, u.SSOSubject
	if ownerProvider == "" {
		if !strings.HasPrefix(u.ExternalID, ssoExternalIDScheme) || isSSOUnlinkedExternalID(u.ExternalID) {
			return ssoOwnerNone
		}
		prefix := ssoExternalID(provider, "")
		if !strings.HasPrefix(u.ExternalID, prefix) {
			return ssoOwnerOtherProvider
		}
		ownerProvider, ownerSubject = provider, strings.TrimPrefix(u.ExternalID, prefix)
	}
	switch {
	case ownerProvider != provider:
		return ssoOwnerOtherProvider
	case ownerSubject == subject:
		return ssoOwnerSame
	case ownerSubject == "":
		return ssoOwnerSameProviderNoSubject
	default:
		return ssoOwnerOtherSubject
	}
}

// resolveSSOUser maps a verified IdP identity from `provider` to a Keyorix user.
// Returns (nil, nil) when nothing matches; the caller decides whether to refuse
// the login or JIT-provision the account.
//
// The SSO subject is the identity (INFOSEC-SSO-BINDING-1, decision D1 of
// FABLE-INFOSEC-SSO-1):
//
//   - The account owned by (provider, subject) is found first: the recorded
//     owner columns, then a legacy sso:<provider>:<subject> external_id.
//   - Otherwise an EXPLICITLY verified e-mail (OIDC email_verified true, SAML
//     TrustAssertedEmail) may bind an account that has no SSO owner yet, local or
//     SCIM-provisioned, once: the owner is written in the same transaction as its
//     auth.sso_linked row. An administrator-tier account is never bound by e-mail
//     (refuseSSOEmailLinkOfAdmin).
//   - An account that already has an owner is entered only by that owner. A
//     different provider, or the same provider with a different subject, is
//     refused with SSOMsgNoAccountMatches (the browser learns nothing about the
//     account) and an auth.sso_bound_elsewhere_refused row
//     (refuseSSOAccountBoundElsewhere). Only an administrator's unlink
//     (UnlinkUserSSO) lets another identity bind it.
//   - A subject-less SAML binding (the IdP sent no Subject) is entered by the
//     same provider's subject-less assertions; the first assertion of that
//     provider that carries a subject binds the subject, once.
func (c *KeyorixCore) resolveSSOUser(ctx context.Context, provider, sub, email string, emailVerified bool, ip string) (*models.User, error) {
	if sub != "" {
		if u, err := c.storage.GetUserBySSOOwner(ctx, provider, sub); err == nil {
			return u, nil
		} else if !storage.IsUserNotFound(err) {
			return nil, err
		}
		if u, err := c.storage.GetUserByExternalID(ctx, ssoExternalID(provider, sub)); err == nil {
			// The external_id names this identity. A row with no recorded owner is a
			// legacy binding to it; a recorded owner that is another identity wins.
			if u.SSOProvider != "" {
				if rel := ssoOwnerOf(u, provider, sub); rel != ssoOwnerSame {
					return nil, c.refuseSSOAccountBoundElsewhere(ctx, provider, u.ID, rel, ip)
				}
			}
			return u, nil
		} else if !storage.IsUserNotFound(err) {
			return nil, err
		}
	}
	if email == "" || !emailVerified {
		return nil, nil
	}
	u, err := c.storage.GetUserByEmail(ctx, email)
	if err != nil {
		if storage.IsUserNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	switch rel := ssoOwnerOf(u, provider, sub); rel {
	case ssoOwnerSame:
		return u, nil
	case ssoOwnerSameProviderNoSubject:
		// This provider already owns the account, so the caller's own refusal of
		// an inactive account stands; only the subject write is skipped.
		if !ssoAccountMaySignIn(u) {
			return nil, errSSOAccountSuspended
		}
		fresh, err := c.bindSSOOwner(ctx, u, provider, sub, ip)
		if errors.Is(err, errSSOLinkAccountNotActive) {
			return nil, errSSOAccountSuspended
		}
		return fresh, err
	case ssoOwnerOtherProvider, ssoOwnerOtherSubject:
		return nil, c.refuseSSOAccountBoundElsewhere(ctx, provider, u.ID, rel, ip)
	}
	// SSO-SUSPENDED-LINK-1: an account that may not sign in is never bound by
	// e-mail. See refuseSSOEmailLinkOfInactive.
	if !ssoAccountMaySignIn(u) {
		return nil, c.refuseSSOEmailLinkOfInactive(ctx, provider, u.ID, ip)
	}
	// INFOSEC-SSO-ADMIN-LINK-1 (decision D-1): an administrator-tier account is
	// never bound by e-mail, local or SCIM-provisioned. See
	// refuseSSOEmailLinkOfAdmin.
	if err := c.refuseSSOEmailLinkOfAdmin(ctx, provider, u.ID, ip); err != nil {
		return nil, err
	}
	fresh, err := c.bindSSOOwner(ctx, u, provider, sub, ip)
	if errors.Is(err, errSSOLinkAccountNotActive) {
		return nil, c.refuseSSOEmailLinkOfInactive(ctx, provider, u.ID, ip)
	}
	return fresh, err
}

// ssoAccountMaySignIn is the account gate CompleteSSO and CompleteSAML apply
// after resolveSSOUser (!IsActive || AccountLoginBlocked refuses), evaluated
// before resolveSSOUser writes a binding.
func ssoAccountMaySignIn(u *models.User) bool {
	return u.IsActive && !AccountLoginBlocked(u.ID, u.AccountState)
}

// errSSOAccountSuspended is the refusal of an account its SSO owner may not
// sign in to: the same text the callers' own gate returns.
var errSSOAccountSuspended = errors.New("account suspended")

// errSSOLinkAccountNotActive ends bindSSOOwner's transaction without a write
// when the row, re-read after the conditional bind on the transaction handle,
// may not sign in (a suspension that committed after resolveSSOUser read it).
var errSSOLinkAccountNotActive = errors.New("sso link: account may not sign in")

// ErrSSOEmailLinkInactiveRefused is the cause (errors.Is) of a login refused by
// refuseSSOEmailLinkOfInactive. Error() of the returned error is
// SSOMsgNoAccountMatches only.
var ErrSSOEmailLinkInactiveRefused = errors.New("SSO email link refused: the matched account may not sign in")

// EventSSOLoginRefused is written (Success=false) when an SSO login was refused
// before any session or binding, with the reason in its description.
const EventSSOLoginRefused = "auth.sso_login_refused"

// ssoLoginRefusedNotActive is the reason EventSSOLoginRefused names for an
// e-mail match to an account that may not sign in.
const ssoLoginRefusedNotActive = "account_not_active"

// refuseSSOEmailLinkOfInactive refuses the email binding of an account with no
// SSO owner that may not sign in: is_active false, or an account state
// AccountLoginBlocked refuses (suspended, SCIM-deactivated, unknown)
// (SSO-SUSPENDED-LINK-1). The binding used to be written first (auth.sso_linked)
// and the login refused after it with "account suspended", which the callback
// answers with a text different from an unknown identity's: whoever controls a
// verified IdP address learned that an inactive account holds it, and the
// identity stayed bound to the account.
//
// The person at the login page gets SSOMsgNoAccountMatches, the text of an
// unknown identity; the login does not fall through to auto-provisioning. The
// operator sees one failed auth.sso_login_refused row (reason
// account_not_active) and a SECURITY: log line naming the account id and the
// provider only, never the email or the IdP subject.
func (c *KeyorixCore) refuseSSOEmailLinkOfInactive(ctx context.Context, provider string, userID uint, ip string) error {
	msg := fmt.Sprintf("SSO login via provider %s refused for existing user %d: %s; the identity was not linked "+
		"by its verified email because the account may not sign in (suspended, deactivated or login-blocked)",
		provider, userID, ssoLoginRefusedNotActive)
	log.Printf("SECURITY: %s", msg)
	c.writeAuditEventFailed(ctx, EventSSOLoginRefused, actorPtr(userID), nil, ip, msg)
	return &ssoLoginRefusedError{msg: SSOMsgNoAccountMatches, cause: ErrSSOEmailLinkInactiveRefused}
}

// bindSSOOwner records (provider, sub) as the SSO owner of u, which resolveSSOUser
// read with no owner (or with this provider's subject-less owner), and returns
// the committed row.
//
// The owner columns are written; external_id becomes sso:<provider>:<sub> when it
// was empty or a legacy sso: value, and a SCIM account keeps its bare externalId
// (SCIM goes on managing it).
//
// #2699: a column-scoped compare-and-set onto a row that is still live and still
// holds what was read, never a full-row save: the old full-row UpdateUser
// RESURRECTED an account an admin had deleted after the read, and reverted a
// concurrent suspension, password change, MFA enable or lockout. The user
// controls the timing (they fire the first SSO login, several in parallel).
//
// FIX-AUDIT-OUTAGE-SSO-GRANTS-1 (G4): binding an IdP identity to an account is a
// new way to authenticate as it, so the write commits with its auth.sso_linked
// row or not at all (ADR-112 Amendment 9 rule 1). A refused row rolls the bind
// back and refuses the login with ErrMutationAuditUnavailable. A no-match writes
// no row: the closure returns errSSOLinkNotClaimed. A row that may not sign in
// when re-read on the transaction after the write rolls the bind back with
// errSSOLinkAccountNotActive (SSO-SUSPENDED-LINK-1).
func (c *KeyorixCore) bindSSOOwner(ctx context.Context, u *models.User, provider, sub, ip string) (*models.User, error) {
	from := storage.SSOOwnerBinding{Provider: u.SSOProvider, Subject: u.SSOSubject, ExternalID: u.ExternalID}
	to := storage.SSOOwnerBinding{Provider: provider, Subject: sub, ExternalID: u.ExternalID}
	if u.ExternalID == "" || strings.HasPrefix(u.ExternalID, ssoExternalIDScheme) {
		to.ExternalID = ssoExternalID(provider, sub)
	}
	how := "by its verified email (first federation)"
	if u.SSOProvider != "" || (strings.HasPrefix(u.ExternalID, ssoExternalIDScheme) && !isSSOUnlinkedExternalID(u.ExternalID)) {
		how = "by the first subject its subject-less binding saw"
	}
	err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		matched, cerr := tx.SetUserSSOOwnerIfMatches(ctx, u.ID, from, to, c.now())
		if cerr != nil {
			return cerr
		}
		if !matched {
			return errSSOLinkNotClaimed
		}
		// SSO-SUSPENDED-LINK-1: re-read on the transaction after the write, which
		// holds the row, so a suspension committed since resolveSSOUser read it is
		// seen and rolls the binding back; a later one is ordered after the link.
		cur, gerr := tx.GetUser(ctx, u.ID)
		if gerr != nil {
			return gerr
		}
		if !ssoAccountMaySignIn(cur) {
			return errSSOLinkAccountNotActive
		}
		// The row names the account and the provider only: never the email it
		// was matched on, nor the subject (a SAML NameID is often the email
		// address).
		c.writeAuditEventFullOn(ctx, tgt, EventSSOLinked, actorPtr(u.ID), nil, nil, ip,
			fmt.Sprintf("SSO identity of provider %s linked to existing user %d %s", provider, u.ID, how))
		return nil
	})
	if err != nil && !errors.Is(err, errSSOLinkNotClaimed) {
		return nil, err
	}
	// Re-read regardless of whether the bind landed, and return the COMMITTED row
	// rather than the snapshot read before it: the caller's login gate
	// (!user.IsActive || AccountLoginBlocked) evaluates what this returns, so the
	// stale struct would mint a session for a deleted or suspended account (the
	// other half of #2699). A failed re-read means the account is gone or
	// unreadable: fail closed, and do NOT fall through to the caller's
	// auto-provision branch, which would mint a new account for its email.
	fresh, gerr := c.storage.GetUser(ctx, u.ID)
	if gerr != nil {
		return nil, fmt.Errorf("the account for this SSO identity is no longer available")
	}
	// The bind is conditional on the row still holding what was read. If another
	// login bound it first, the re-read shows that owner: refuse rather than sign
	// this identity in to an account owned by another.
	if ssoOwnerOf(fresh, provider, sub) != ssoOwnerSame {
		return nil, &ssoLoginRefusedError{msg: SSOMsgNoAccountMatches, cause: ErrSSOAccountBoundElsewhere}
	}
	return fresh, nil
}

// ErrSSOAccountBoundElsewhere is the cause (errors.Is) of a login refused because
// the account its identity resolved to is owned by another SSO identity (another
// provider, or the same provider's other subject). Error() of the returned error
// is SSOMsgNoAccountMatches only.
var ErrSSOAccountBoundElsewhere = errors.New("SSO login refused: the matched account is bound to another SSO identity")

// EventSSOBoundElsewhereRefused is written (Success=false) when an SSO login's
// identity resolved to an account owned by another SSO identity and the login
// was refused.
const EventSSOBoundElsewhereRefused = "auth.sso_bound_elsewhere_refused"

// refuseSSOAccountBoundElsewhere refuses a login whose identity resolved to user
// userID, which another SSO identity owns (INFOSEC-SSO-BINDING-1, F1/F2 of
// FABLE-INFOSEC-SSO-1). The browser gets SSOMsgNoAccountMatches, the text of an
// unknown identity, so the refusal does not say an account holds the address.
// The audit row and the SECURITY log line name the account id, the provider and
// the reason (another provider, or another subject of this provider), never the
// email or a subject, like auth.sso_linked.
func (c *KeyorixCore) refuseSSOAccountBoundElsewhere(ctx context.Context, provider string, userID uint, rel ssoOwnerRelation, ip string) error {
	reason := "the account is bound to another SSO provider"
	if rel == ssoOwnerOtherSubject {
		reason = "the account is bound to another subject of this provider"
	}
	msg := fmt.Sprintf("SSO login via provider %s refused for existing user %d: %s; an administrator unlink "+
		"(POST /api/v1/users/%d/unlink-sso) is required before another identity can bind it", provider, userID, reason, userID)
	log.Printf("SECURITY: %s", msg)
	c.writeAuditEventFailed(ctx, EventSSOBoundElsewhereRefused, actorPtr(userID), nil, ip, msg)
	return &ssoLoginRefusedError{msg: SSOMsgNoAccountMatches, cause: ErrSSOAccountBoundElsewhere}
}

// errSSOLinkNotClaimed ends bindSSOOwner's transaction without a row when the
// conditional bind matched nothing; the re-read decides what that means.
var errSSOLinkNotClaimed = errors.New("sso link: account already bound or gone")

// SSOMsgNoAccountMatches is the refusal an SSO login gets when no account may
// be used for its identity. server/http/handlers lists it in safeSSOErrors.
const SSOMsgNoAccountMatches = "no Keyorix account matches this SSO identity"

// ErrSSOEmailLinkAdminRefused is the cause (errors.Is) of a login refused by
// refuseSSOEmailLinkOfAdmin. Error() of the returned error is
// SSOMsgNoAccountMatches only.
var ErrSSOEmailLinkAdminRefused = errors.New("SSO email link refused: the matched local account holds an administrator-tier role")

// EventSSOLinkAdminRefused is written (Success=false) when an SSO login's
// verified email matched an account with no SSO owner (local or
// SCIM-provisioned) that holds an administrator-tier role, and the link was
// refused.
const EventSSOLinkAdminRefused = "auth.sso_link_admin_refused"

// refuseSSOEmailLinkOfAdmin refuses the email binding of an account with no SSO
// owner (local or SCIM-provisioned) that holds an administrator-tier role at the global scope, directly or
// through a group (INFOSEC-SSO-ADMIN-LINK-1, decision D-1, chain C-1 of
// FABLE-INFOSEC-REDTEAM-1). Without it, anyone who can create or edit a user at a
// trusted IdP (OIDC email_verified, SAML TrustAssertedEmail) could set a local
// administrator's address and sign in as that administrator, with no IdP signing
// key and without the account's local MFA (SSO logins skip it).
//
// "Administrator-tier" is the predicate the IdP-driven grant refusals already
// share, idpAutoGrantEscalationVerdict (SSO GroupRoleMap reconcile, SSO group
// membership and SCIM group membership): an admin-bypass role, a canonical admin
// role name, or a role carrying roles.assign. An IdP may not grant such a role,
// so it may not take over an account that already holds one either.
//
// There is no flow that links an SSO identity from a signed-in local session, so
// such an account is not linked by SSO at all. An account an earlier login
// already bound keeps signing in through its SSO owner (this check runs only for
// an account with no owner).
//
// The person at the login page gets SSOMsgNoAccountMatches, the same text as an
// unknown identity on a provider without auto-provisioning, so the refusal does
// not say that an administrator holds the address. The audit row and the server
// log name the account id and the provider only, like auth.sso_linked: never the
// email or the IdP subject. A lookup failure refuses the login too (fail closed),
// with a retrieval error, and never falls through to auto-provisioning.
func (c *KeyorixCore) refuseSSOEmailLinkOfAdmin(ctx context.Context, provider string, userID uint, ip string) error {
	admin, err := c.holdsIdPEscalationRole(ctx, userID)
	if err != nil {
		log.Printf("SSO login via provider %s: could not check whether user %d holds an administrator-tier role; refusing the email link: %v", provider, userID, err)
		return fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	if !admin {
		return nil
	}
	msg := fmt.Sprintf("SSO identity of provider %s was not linked to existing user %d by its verified email: "+
		"the account holds an administrator-tier role, and an identity provider may not claim such an account", provider, userID)
	log.Printf("SECURITY: %s", msg)
	c.writeAuditEventFailed(ctx, EventSSOLinkAdminRefused, actorPtr(userID), nil, ip, msg)
	return &ssoLoginRefusedError{msg: SSOMsgNoAccountMatches, cause: ErrSSOEmailLinkAdminRefused}
}

// holdsIdPEscalationRole reports whether any role userID holds at the global
// scope (direct or group-inherited, as targetHasGlobalAdminRole resolves it) is
// one idpAutoGrantEscalationVerdict calls an escalation. err != nil: nothing
// decided.
func (c *KeyorixCore) holdsIdPEscalationRole(ctx context.Context, userID uint) (bool, error) {
	roleIDs, err := c.scopedRoleIDs(ctx, userID, Scope{})
	if err != nil {
		return false, err
	}
	for _, id := range roleIDs {
		r, err := c.storage.GetRole(ctx, id)
		if err != nil {
			return false, fmt.Errorf("resolving role %d: %w", id, err)
		}
		escalation, err := c.idpAutoGrantEscalationVerdict(ctx, r.ID, r.Name)
		if err != nil {
			return false, err
		}
		if escalation {
			return true, nil
		}
	}
	return false, nil
}

// SSODefaultRoleIsAdminTier reports whether JIT provisioning with roleName as a
// provider's default_role would grant a role idpAutoGrantEscalationVerdict calls
// an escalation: the same verdict under which the GroupRoleMap reconcile refuses
// a grant at login (applySSOManagedRole). The start-up check (server
// wireSSODefaultRoleRefusal, #6526) calls it, so login and start-up share one
// test. The role resolves as provisionSSOUser resolves it: trimmed, system_viewer
// when empty, exact GetRoleByName. A role that does not exist is not admin-tier:
// provisioning refuses it at login and grants nothing. err != nil: nothing was
// decided.
func (c *KeyorixCore) SSODefaultRoleIsAdminTier(ctx context.Context, roleName string) (bool, error) {
	name := strings.TrimSpace(roleName)
	if name == "" {
		name = ssoDefaultRole
	}
	r, err := c.storage.GetRoleByName(ctx, name)
	if errors.Is(err, storage.ErrRoleNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("resolving role %q: %w", name, err)
	}
	return c.idpAutoGrantEscalationVerdict(ctx, r.ID, r.Name)
}

// ensureSSOUser returns the resolved user if one exists; otherwise JIT-provisions one
// via provisionSSOUser when p.AutoProvision is enabled. Extracted from CompleteSSO to
// reduce its cognitive complexity.
func (c *KeyorixCore) ensureSSOUser(ctx context.Context, p *SSOProvider, existing *models.User, sub, email string, emailVerified bool, name, ip string) (*models.User, error) {
	if existing != nil {
		return existing, nil
	}
	if !p.AutoProvision {
		return nil, errors.New(SSOMsgNoAccountMatches)
	}
	return c.provisionSSOUser(ctx, p, sub, email, emailVerified, name, ip)
}

// idpCredentialed reports whether the account's sign-in credential lives at the
// IdP rather than in a local password: a non-empty external_id, either a bare SCIM
// externalId (scimOwned: provisioned with a random, discarded password) or the
// "sso:" scheme (a JIT account, likewise with a discarded password, or a local
// account an SSO login claimed by email, which INV-CORE-sso-account-no-local-login
// takes off every local login path). The email binding never takes an account that
// holds an administrator-tier role (refuseSSOEmailLinkOfAdmin); an "sso:" account
// that is a global administrator got the role after it was linked or created, and
// keeps local sign-in as the break-glass. The row cannot tell a JIT account from a
// claimed one, so both count.
func idpCredentialed(user *models.User) bool {
	return user.ExternalID != ""
}

// enforceIdPLoginPasswordExpiryGate is the SSO/SAML login's password max-age gate
// (#5325). The local password's age says nothing about an IdP sign-in, and for an
// idpCredentialed account the gate would move it to password_reset_required: a
// change-password-only session for a password nobody knows (SCIM, JIT). Only the
// IdP login paths skip it; every local path (password, MFA, WebAuthn) still calls
// enforcePasswordExpiryGate, so a break-glass administrator's local password still
// expires there. An account with no external_id still meets the gate here as well
// (resolveSSOUser stamps every account it returns today, so that is defence in
// depth, not a live path).
func (c *KeyorixCore) enforceIdPLoginPasswordExpiryGate(ctx context.Context, user *models.User) error {
	if idpCredentialed(user) {
		return nil
	}
	return c.enforcePasswordExpiryGate(ctx, user)
}

// completeIdPFirstLogin moves a SCIM-provisioned account out of pending_first_login
// on its first successful IdP sign-in (#3655). ProvisionSCIMUser creates the account
// there with a random, discarded password, so a restricted change-password-only
// session could never be cleared: the change needs a current password nobody knows.
// The IdP is the account's credential, and it just authenticated the user.
//
// Scoped to scimOwned accounts. A local-password account keeps the restriction even
// after an SSO login bound it by email, because that binding writes the "sso:" scheme
// into external_id, which scimOwned refuses; no SSO flow can therefore skip a local
// first login.
//
// Callers run it after every login gate (suspended/deprovisioned, lockout, group and
// role reconcile, the IdP-login password-expiry gate) and before mintSession. The write is conditional on
// the state still being pending_first_login (INV-STORE-21): if it moved meanwhile, the
// fresh row decides, and a blocked account is refused. A failure refuses the login,
// so the account is never left half-way. Session and MFA rules are unchanged.
//
// ip is the login's client address (the same one its session and auth.sso_login row
// get), recorded on the scim.first_login_completed row (#5294).
func (c *KeyorixCore) completeIdPFirstLogin(ctx context.Context, user *models.User, ip string) error {
	if NormalizeAccountState(user.AccountState) != AccountPendingFirstLogin || !scimOwned(user) {
		return nil
	}
	err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		matched, serr := tx.SetAccountStateIfMatches(ctx, user.ID, AccountPendingFirstLogin, AccountActive, c.now())
		if serr != nil {
			return serr
		}
		if !matched {
			return ErrUserAccountStateConflict
		}
		// Granting access (restricted -> active), so the row commits with the change.
		c.writeAuditEventFullOn(ctx, tgt, EventSCIMFirstLoginCompleted, actorPtr(user.ID), nil, nil, ip,
			fmt.Sprintf("SCIM-provisioned user %d completed first login via the IdP; account state pending_first_login -> active", user.ID))
		return nil
	})
	if errors.Is(err, ErrUserAccountStateConflict) {
		fresh, gerr := c.storage.GetUser(ctx, user.ID)
		if gerr != nil || fresh == nil {
			return fmt.Errorf("account state changed during sign-in; try again")
		}
		if !fresh.IsActive || AccountLoginBlocked(fresh.ID, fresh.AccountState) {
			return fmt.Errorf("account suspended")
		}
		user.AccountState = fresh.AccountState
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	user.AccountState = AccountActive
	return nil
}

// provisionSSOUser JIT-creates a Keyorix account for a verified SSO identity that
// matches no existing user (auto_provision must be enabled — the caller gates this).
// The identity has already passed full id_token verification (signature, issuer,
// audience, expiry, nonce), so the IdP subject is trusted as the externalId. The
// account is created ACTIVE — the IdP has authenticated it and the user signs in via
// SSO — with an unusable local password; it deliberately does NOT start in
// pending_first_login (which would trap an SSO user in a password-change-only
// restricted session they can never clear). The baseline role is the provider's
// default_role (system_viewer when unset); an unknown role grants nothing.
// ip is the login's client address (the handler's clientIP(r)), written on the
// auth.sso_jit_provisioned event like the login event's own.
func (c *KeyorixCore) provisionSSOUser(ctx context.Context, p *SSOProvider, sub, email string, emailVerified bool, name, ip string) (*models.User, error) {
	if strings.TrimSpace(email) == "" {
		return nil, fmt.Errorf("the IdP returned no email; cannot auto-provision an account")
	}
	// ADR-022: the domain allowlist is an install-wide boundary on who may hold an
	// account at all, not just an invite-flow check — an SSO login from an
	// unapproved domain (e.g. a misconfigured/multi-tenant IdP) must not silently
	// JIT-provision an account either.
	if !c.domainAllowed(email) {
		return nil, fmt.Errorf("email domain is not on the allowlist")
	}
	// Guard against a race / case where a user materialised between the resolve and here:
	// reuse it rather than create a duplicate. This MUST go through resolveSSOUser (not a
	// raw email lookup), so the same guards apply — an EXISTING account is reused via an
	// email match ONLY when the email is verified, and never when it is bound to a
	// different provider's federated identity. Re-running the SAME gated resolution
	// means the race path cannot bypass either check.
	if existing, ferr := c.resolveSSOUser(ctx, p.Name, sub, email, emailVerified, ip); ferr != nil {
		return nil, ferr
	} else if existing != nil {
		return existing, nil
	}
	username, err := c.deriveSCIMUsername(ctx, email)
	if err != nil {
		return nil, err
	}
	hash, err := randomPasswordHash()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	displayName := strings.TrimSpace(name)
	if displayName == "" {
		displayName = email
	}
	now := c.now()
	// #1642: SSO JIT-provisioned usernames/emails come from the IdP's own
	// claims and bypass buildUserForCreate entirely -- fold here, mirroring
	// ProvisionSCIMUser's identical treatment (scim.go).
	foldedUsername, ferr := identity.NewFoldedName(username)
	if ferr != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorValidation", nil), ferr)
	}
	foldedEmail, ferr := identity.NewFoldedName(email)
	if ferr != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorValidation", nil), ferr)
	}
	// D7 of FABLE-INFOSEC-SSO-1 (F6): an address the IdP did not verify (OIDC
	// email_verified absent, SAML without insecure_trust_saml_asserted_email) is
	// not stored as the account's e-mail unless the operator says this IdP
	// administers its addresses (insecure_idp_administers_email). Stored, it would squat the
	// address: the real owner's verified login could neither JIT an account nor
	// bind one, and the address would reach invitations and notifications. The
	// asserted address still drove the domain allowlist and the username above.
	storedEmail, storedEmailFolded := email, foldedEmail.Folded()
	if !emailVerified && !p.IdPAdministersEmail {
		storedEmail, storedEmailFolded = "", ""
		if displayName == email {
			displayName = username
		}
	}
	roleName := strings.TrimSpace(p.DefaultRole)
	if roleName == "" {
		roleName = ssoDefaultRole
	}
	// The user row and its baseline role grant run in one transaction — identical
	// bootstrap shape to ProvisionSCIMUser (scim.go) and #2295's first-boot fix: a
	// role-assign failure after a best-effort create used to leave a JIT-provisioned
	// SSO user with zero roles, unable to do anything until an admin noticed.
	//
	// The auth.sso_jit_provisioned row commits in the same transaction, last (#4718,
	// AUDIT-FAILCLOSED-LOGIN-1): an account created with a global role grant is
	// security state, so a row the audit log refuses rolls the account back and the
	// login is refused with ErrMutationAuditUnavailable.
	role := roleName
	detail, _ := json.Marshal(ssoJITProvisionDetail{Role: role, NonDefaultRole: role != ssoDefaultRole})
	var created *models.User
	err = c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		// #3546: the default role is granted at the global scope, so a
		// default_role that may not be held install-wide (a project role, a new
		// custom role) would make every JIT user a member of every project.
		// The role is resolved and scope-checked on the transaction's own read,
		// before any write and on the same row the grant uses: a failed read
		// refuses the provision (fail closed, never "skip the check"), and a
		// role narrowed since an earlier read is checked as it is now.
		r, rerr := tx.GetRoleByName(ctx, roleName)
		if rerr != nil {
			return fmt.Errorf("failed to resolve default role %q: %w", roleName, rerr)
		}
		if serr := validateRoleScope(r, Scope{}); serr != nil {
			return fmt.Errorf("SSO provider %q default_role: %w", p.Name, serr)
		}
		var cerr error
		created, cerr = tx.CreateUser(ctx, &models.User{
			Username: username, UsernameFolded: foldedUsername.Folded(),
			Email: storedEmail, EmailFolded: storedEmailFolded, DisplayName: displayName,
			PasswordHash: hash, IsActive: true, AccountState: AccountActive, ExternalID: ssoExternalID(p.Name, sub),
			SSOProvider: p.Name, SSOSubject: sub,
			PasswordChangedAt: &now, CreatedAt: now, UpdatedAt: now,
		})
		if cerr != nil {
			return cerr
		}
		if aerr := tx.AssignRole(ctx, created.ID, r.ID, Scope{}); aerr != nil {
			return aerr
		}
		c.writeAuditEventDiffOn(ctx, tgt, EventSSOJITProvision, actorPtr(created.ID), nil, nil, ip,
			fmt.Sprintf("SSO JIT-provisioned user %d via %s (externalId=%q, role=%s)", created.ID, p.Name, sub, role),
			string(detail))
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrRoleScopeInvalid) {
			return nil, err
		}
		// #117: the FindSCIMUser reuse-check above races with a concurrent JIT-provision
		// (or any other create) for the identical email — both can pass it before either
		// commits. The DB-level partial unique index catches the loser here and CreateUser
		// wraps it in ErrDuplicateEmail; surface a clean error instead of a raw
		// constraint-violation message.
		if errors.Is(err, storage.ErrDuplicateEmail) {
			return nil, fmt.Errorf("a user with this email already exists")
		}
		// Same race on the derived username (deriveSCIMUsername vs the username index).
		if errors.Is(err, storage.ErrDuplicateUsername) {
			return nil, fmt.Errorf("a user with this username already exists")
		}
		// #3225: the account, its default role and its auth.sso_jit_provisioned row
		// commit together, so a lost acknowledgement leaves a complete, audited
		// account the next login reuses by its sso: external id. Read it back: a
		// landed row continues to the login (userCreateLanded forwards its row).
		if landed, answer := c.userCreateLanded(ctx, "sso.provisionSSOUser", created, err); !landed {
			return nil, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), answer)
		}
	}
	return created, nil
}

// syncSSOGroups reconciles the user's NATIVE group memberships to the groups the IdP
// asserts in the (already-verified) id_token's configured groups claim. The IdP is
// the source of truth: the user is added to native groups whose name matches an
// asserted group and removed from native groups it didn't assert — so revoking a
// group at the IdP deprovisions the corresponding Keyorix access on next login. It
// only ever touches MEMBERSHIPS of groups that already exist natively (provisioned by
// SCIM or an admin); it never creates or deletes groups, and an asserted group with
// no native counterpart is ignored.
//
// Crucially, if the groups claim is ABSENT from the token (vs present-but-empty), the
// sync is a no-op: many IdPs only emit groups in the userinfo endpoint or under a
// specific scope, and treating "absent" as "assert no groups" would strip every
// membership on login. A present-but-EMPTY claim is the IdP asserting no groups and
// reconciles to zero.
//
// Returns reconcileSSOGroups' error (wrapping ErrSSOReconcileIncomplete), and
// CompleteSSO refuses the login on it (#2907). It used to swallow every error so
// the login always proceeded -- see CompleteSSO for why that was the bug.
func (c *KeyorixCore) syncSSOGroups(ctx context.Context, p *SSOProvider, userID uint, rawID, ip string) error {
	claim := strings.TrimSpace(p.GroupsClaim)
	if claim == "" {
		claim = ssoDefaultGroupClaim
	}
	asserted, present := extractTokenStringList(rawID, claim)
	if !present {
		return nil // IdP did not assert groups in the id_token — leave memberships untouched.
	}
	return c.reconcileSSOGroups(ctx, p, userID, asserted, ip)
}

// ErrSSOReconcileIncomplete marks a group/role reconciliation that did not fully
// apply the IdP's assertion. CompleteSAML and CompleteSSO refuse the login on it (#2839 item 1,
// Andrei's condition 1): the dangerous direction is a REMOVAL that did not happen,
// which leaves the user holding a group or role the IdP has revoked, and minting a
// session then hands them that stale privilege for the whole session lifetime.
//
// Wrapped, not returned bare, so the underlying cause stays inspectable; the
// caller only needs errors.Is to decide.
var ErrSSOReconcileIncomplete = errors.New("SSO group/role reconciliation did not fully apply the asserted state")

// Client-safe texts of the login refusals a failed reconcile produces. They are
// the WHOLE of ssoLoginRefusedError.Error(), with no wrapped detail appended,
// which is what lets server/http/handlers' isSafeSSOError (a substring match)
// reflect them to the browser without also reflecting a storage error.
const (
	SSOMsgGroupReconcileRefused = "could not apply the identity provider's group assertion; login refused"
	SSOMsgRoleReconcileRefused  = "could not apply the identity provider's role mapping; login refused"
	// SSOMsgLastAdminRemovalRefused tells the person at the browser, who has just
	// authenticated at the IdP as this account, why the login failed and that it
	// needs an operator. It reveals that the account is the last administrator,
	// which its own owner may know.
	SSOMsgLastAdminRemovalRefused = "the identity provider no longer grants this account administrator access, " +
		"but it is the install's last administrator, so the access cannot be removed; login refused -- " +
		"ask an operator to restore the group at the identity provider or run keyorix-server admin recover-admin"
)

// ssoLoginRefusedError is a reconcile refusal as CompleteSAML/CompleteSSO return
// it: Error() is exactly one of the SSOMsg* texts above (safe to show), and
// Unwrap() keeps the full cause chain -- ErrSSOReconcileIncomplete and, for a
// last-admin refusal, storage.ErrWouldStrandLastAdmin -- for errors.Is.
type ssoLoginRefusedError struct {
	msg   string
	cause error
}

func (e *ssoLoginRefusedError) Error() string { return e.msg }
func (e *ssoLoginRefusedError) Unwrap() error { return e.cause }

// ssoReconcileLoginRefusal builds the error a login refused over a failed
// reconcile returns: msg, or SSOMsgLastAdminRemovalRefused when the cause is the
// install's last-admin guard, so the person at the browser learns that an
// operator is needed rather than retrying.
func ssoReconcileLoginRefusal(msg string, cause error) error {
	if errors.Is(cause, storage.ErrWouldStrandLastAdmin) {
		msg = SSOMsgLastAdminRemovalRefused
	}
	return &ssoLoginRefusedError{msg: msg, cause: cause}
}

// ssoReconcileReport accumulates what one reconcile pass applied and what it
// failed to apply. finishSSOReconcile turns it into exactly one audit event --
// a success event when everything applied, a refusal event naming every failed
// step AND the already-applied counts when anything did not (#2903 finding 1:
// the old code wrote the event only when something changed, so a lone failed
// removal left no record, and wrote a partial change as a plain success).
type ssoReconcileReport struct {
	added, removed, blocked int
	// scopeBlocked counts mapped grants refused because the role is project-tier
	// and the mapping grants at the global scope (#3546).
	scopeBlocked int
	// failures names every step that did not apply, e.g. `remove group 42
	// "idp-admins"`: the step only, its cause goes to the server log (fail).
	failures []string
	// lastAdmin: one of the failed steps was a removal the install's last-admin
	// guard refused (storage.ErrWouldStrandLastAdmin).
	lastAdmin bool
	// The error to return, by precedence: a last-admin refusal (so the caller can
	// tell the user why), then any other removal (the privilege-RETAINING
	// direction), then anything else.
	lastAdminErr, removalErr, otherErr error
}

func (r *ssoReconcileReport) fail(step string, removal bool, cause error) {
	// the step only: its cause can be a storage error quoting row data, and the list is
	// written to the refusal's audit row (INV-CORE-audit-description-no-external-error-text)
	r.failures = append(r.failures, step)
	log.Printf("SECURITY: SSO reconcile step %q failed: %v", step, cause)
	err := fmt.Errorf("%w: %s: %w", ErrSSOReconcileIncomplete, step, cause)
	switch {
	case errors.Is(cause, storage.ErrWouldStrandLastAdmin):
		r.lastAdmin = true
		if r.lastAdminErr == nil {
			r.lastAdminErr = err
		}
	case removal:
		if r.removalErr == nil {
			r.removalErr = err
		}
	default:
		if r.otherErr == nil {
			r.otherErr = err
		}
	}
}

func (r *ssoReconcileReport) err() error {
	switch {
	case r.lastAdminErr != nil:
		return r.lastAdminErr
	case r.removalErr != nil:
		return r.removalErr
	default:
		return r.otherErr
	}
}

// ssoLastAdminWayBack is appended to the last-admin refusal's audit event and log
// line: the operator reading it needs the way back, not just the fact.
const ssoLastAdminWayBack = "the identity provider revoked admin access from the install's last administrator " +
	"and the last-admin guard refused the removal, so this user's SSO login will keep being refused " +
	"(the IdP's revocation wins). Two ways back: re-add the user to the admin group at the identity provider, " +
	"or run `keyorix-server admin recover-admin <user>` with the recovery key on the server host " +
	"(then create a second administrator, so the IdP's revocation can apply)"

// finishSSOReconcile writes the one audit event a reconcile pass produces and
// returns its error. kind names the pass ("group sync", "role mapping"),
// counts/blockedNote describe what applied.
//
// A refusal is written as a FAILED event (Success=false) of type
// EventSSOReconcileRefused, or EventSSOReconcileLastAdminRefused when the last-
// admin guard was one of the reasons, and the applied counts are stated as
// applied-and-not-rolled-back, because class C does not roll them back.
func (c *KeyorixCore) finishSSOReconcile(ctx context.Context, p *SSOProvider, userID uint, kind, okEvent, counts, blockedNote string, r *ssoReconcileReport, ip string) error {
	err := r.err()
	if err == nil {
		if r.added > 0 || r.removed > 0 || r.blocked > 0 || r.scopeBlocked > 0 {
			// audit-best-effort: reconcile summary; each grant is audited in its own transaction
			c.writeAuditEventFull(ctx, okEvent, actorPtr(userID), nil, nil, ip,
				fmt.Sprintf("SSO %s via %s: user %d (%s)%s", kind, p.Name, userID, counts, blockedNote))
		}
		return nil
	}
	event := EventSSOReconcileRefused
	msg := fmt.Sprintf("SSO %s via %s refused the login for user %d. Failed: %s. Already applied before the refusal (not rolled back): %s%s",
		kind, p.Name, userID, strings.Join(r.failures, "; "), counts, blockedNote)
	if r.lastAdmin {
		event = EventSSOReconcileLastAdminRefused
		msg += ". " + ssoLastAdminWayBack
		log.Printf("SECURITY: %s", msg)
	}
	c.writeAuditEventFailed(ctx, event, actorPtr(userID), nil, ip, msg)
	return err
}

// reconcileSSOGroups reconciles native group memberships to match the asserted group
// names — shared by the OIDC (id_token claim) and SAML (assertion attribute) paths.
//
// Returns ErrSSOReconcileIncomplete (wrapped) when any step did not apply. It used
// to return nothing and swallow every error, which is the bug #2839 item 1 names:
// a user removed from an IdP admin group whose removal then failed kept the group
// AND got a session. Whether the caller refuses the login on that is the caller's
// decision; both login paths refuse (CompleteSAML, and CompleteSSO via
// syncSSOGroups since #2907).
//
// Every step is attempted even after one fails, and the audit event written at
// the end (finishSSOReconcile) records both what failed and what applied.
func (c *KeyorixCore) reconcileSSOGroups(ctx context.Context, p *SSOProvider, userID uint, asserted []string, ip string) error {
	r := &ssoReconcileReport{}
	c.applySSOGroupReconcile(ctx, userID, asserted, r)
	blockedNote := ""
	if r.blocked > 0 {
		blockedNote = fmt.Sprintf("; %d admin-conferring group(s) refused (IdP assertion cannot grant admin)", r.blocked)
	}
	return c.finishSSOReconcile(ctx, p, userID, "group sync", EventSSOGroupsSynced,
		fmt.Sprintf("+%d/-%d native group memberships", r.added, r.removed), blockedNote, r, ip)
}

func (c *KeyorixCore) applySSOGroupReconcile(ctx context.Context, userID uint, asserted []string, r *ssoReconcileReport) {
	assertedSet := make(map[string]bool, len(asserted))
	for _, g := range asserted {
		if g = strings.TrimSpace(g); g != "" {
			assertedSet[g] = true
		}
	}

	nativeGroups, err := c.storage.ListGroups(ctx)
	if err != nil {
		// Nothing was changed, but nothing was VERIFIED either: without the native
		// group list the desired set is unknown, so a revoked membership may still
		// be in place. Unknown is not the same as reconciled.
		r.fail("list native groups", false, err)
		return
	}
	// Desired native group IDs = native groups whose name the IdP asserted.
	desired := make(map[uint]bool)
	names := make(map[uint]string, len(nativeGroups))
	for _, g := range nativeGroups {
		names[g.ID] = g.Name
		if assertedSet[g.Name] {
			desired[g.ID] = true
		}
	}
	current, err := c.storage.GetUserGroups(ctx, userID)
	if err != nil {
		r.fail("read current group memberships", false, err)
		return
	}
	currentSet := make(map[uint]bool, len(current))
	for _, g := range current {
		currentSet[g.ID] = true
		if _, ok := names[g.ID]; !ok {
			names[g.ID] = g.Name
		}
	}

	c.reconcileSSOGroupAdditions(ctx, userID, desired, currentSet, names, r)
	c.reconcileSSOGroupRemovals(ctx, userID, desired, currentSet, names, r)
}

// reconcileSSOGroupAdditions records every ADD failure in r.
// A blocked escalation is NOT an error: refusing to add an admin-conferring group
// is the fail-closed direction and the privilege is not granted, so the login can
// proceed -- the refusal is recorded in the aggregate audit event instead.
//
// A guard that could not DECIDE is an error, though (#2910 fault sweep). When
// the escalation lookup fails, the group is still not added, but the failure is
// recorded as a failed step and the login is refused. It used to be counted as
// a blocked escalation: the session was minted short of a group the IdP
// asserted, and the audit claimed a refusal nobody had decided.
func (c *KeyorixCore) reconcileSSOGroupAdditions(ctx context.Context, userID uint, desired, currentSet map[uint]bool, names map[uint]string, r *ssoReconcileReport) {
	for _, id := range slices.Sorted(maps.Keys(desired)) { // sorted: a stable order, so a fault schedule (Nth call) names the same write on every run
		if currentSet[id] {
			continue
		}
		// Refuse to ESCALATE into an admin-conferring group via an IdP group assertion —
		// the same guard SCIM applies (scimGroupConfersAdmin; the predicate is not
		// SCIM-specific). scimGroupConfersAdmin fails CLOSED on a lookup error.
		confers, gerr := c.idpGroupConfersAdminVerdict(ctx, id)
		if gerr != nil {
			r.fail(fmt.Sprintf("check whether group %d %q confers admin", id, names[id]), false, gerr)
			continue
		}
		if confers {
			r.blocked++
			continue
		}
		inserted, aerr := c.addUserToGroupSSOGrant(ctx, userID, id)
		if aerr != nil {
			r.fail(fmt.Sprintf("add group %d %q", id, names[id]), false, aerr)
			continue
		}
		if inserted { // false: a concurrent login of this user added it after the snapshot
			r.added++
		}
	}
}

// FIX-2: this used to call c.storage.RemoveUserFromGroup directly, bypassing
// the core-layer RemoveUserFromGroup's last-admin guards entirely
// (guardLastGlobalAdminMembership, guardLastProjectAdminGroupMembership) — an
// IdP that stopped asserting a user's admin-conferring group membership (a
// misconfigured claim, a stale IdP-side group, or a malicious IdP) could
// silently strand the install or a project with no admin on the user's very
// next login, with no refusal and no error surfaced anywhere. Routed through
// RemoveUserFromGroupGlobal — the guarded wrapper this file's own doc comment
// already names as the one JIT/SSO de-provisioning callers should use — so
// this is exactly as safe as any other de-provisioning path.
// reconcileSSOGroupRemovals records every REMOVAL failure in r.
//
// Every removal failure is reported, including a refusal by
// RemoveUserFromGroupGlobal's last-admin guards. That is deliberate and is the
// case #2839 item 1 describes in so many words: the IdP has revoked an
// admin-conferring group and the removal did not happen, so minting a session
// hands the user the stale admin privilege for its whole lifetime. Refusing the
// login is the only outcome that does not do that.
//
// The trade-off is real, and Andrei decided it on 2026-10-10 (#2903): if the
// user is the install's LAST administrator and holds that admin role through
// this group, the guard keeps refusing and their SSO login keeps failing until
// either the IdP re-asserts the group or a second admin exists -- the IdP's
// revocation wins. That is recoverable out of band (`keyorix-server admin
// recover-admin`, proven for an SSO-only admin by
// TestPerformRecoverAdmin_SSOOnlyLastAdminWithNoPassword), whereas a session
// minted with revoked admin is not recoverable at all once issued. The refusal
// is written as EventSSOReconcileLastAdminRefused, naming both ways back.
func (c *KeyorixCore) reconcileSSOGroupRemovals(ctx context.Context, userID uint, desired, currentSet map[uint]bool, names map[uint]string, r *ssoReconcileReport) {
	// De-escalating removals are unconditional (dropping a group only reduces
	// privilege) EXCEPT when doing so would strand the install or a project
	// with no remaining admin — RemoveUserFromGroupGlobal refuses those. The
	// acting principal is the logging-in user themself, matching this file's
	// audit-logging convention (actorPtr(userID), reconcileSSOGroups above).
	for _, id := range slices.Sorted(maps.Keys(currentSet)) { // sorted, see reconcileSSOGroupAdditions
		if desired[id] {
			continue
		}
		if rerr := c.RemoveUserFromGroupGlobal(ctx, userID, userID, id); rerr != nil {
			r.fail(fmt.Sprintf("remove group %d %q", id, names[id]), true, rerr)
			continue
		}
		r.removed++
	}
}

// syncSSORoles reconciles the user's grants of the MAPPED (system) roles to match the
// roles their asserted IdP groups map to via GroupRoleMap — so the IdP drives those
// role assignments. It is authoritative ONLY over the set of roles named in the map
// (the "managed" roles): a managed role is granted when an asserted group maps to it
// and removed when none do; a role NOT in the map is never touched, so manual grants
// survive. Like group sync, an ABSENT groups claim is a no-op (so an IdP that omits
// groups can't strip a user's roles). Its error refuses the login in CompleteSSO
// (#2907), exactly as syncSSOGroups'.
// Roles are bound at global scope (system roles); an unknown mapped role is skipped.
func (c *KeyorixCore) syncSSORoles(ctx context.Context, p *SSOProvider, userID uint, rawID, ip string) error {
	claim := strings.TrimSpace(p.GroupsClaim)
	if claim == "" {
		claim = ssoDefaultGroupClaim
	}
	asserted, present := extractTokenStringList(rawID, claim)
	if !present {
		return nil // IdP did not assert groups in the id_token — leave roles untouched.
	}
	return c.reconcileSSORoles(ctx, p, userID, asserted, ip)
}

// reconcileSSORoles reconciles the user's grants of the MAPPED roles to match the roles
// their asserted groups map to — shared by the OIDC and SAML paths. Authoritative only
// over roles named in GroupRoleMap (manual grants survive).
// Returns ErrSSOReconcileIncomplete (wrapped) when any grant or revocation did
// not apply -- see reconcileSSOGroups' doc for why the caller may want to refuse
// the login on it.
func (c *KeyorixCore) reconcileSSORoles(ctx context.Context, p *SSOProvider, userID uint, asserted []string, ip string) error {
	rep := &ssoReconcileReport{}
	c.applySSORoleReconcile(ctx, p, userID, asserted, rep)
	blockedNote := ""
	if rep.blocked > 0 {
		blockedNote = fmt.Sprintf("; %d admin-tier role grant(s) refused (IdP group mapping cannot grant admin)", rep.blocked)
	}
	if rep.scopeBlocked > 0 {
		blockedNote += fmt.Sprintf("; %d project-tier role grant(s) refused (group_role_map grants at the global scope; "+
			"map project roles through a Keyorix group with a project-scoped grant instead)", rep.scopeBlocked)
	}
	return c.finishSSOReconcile(ctx, p, userID, "role mapping", EventSSORolesSynced,
		fmt.Sprintf("+%d/-%d mapped role grants", rep.added, rep.removed), blockedNote, rep, ip)
}

func (c *KeyorixCore) applySSORoleReconcile(ctx context.Context, p *SSOProvider, userID uint, asserted []string, rep *ssoReconcileReport) {
	assertedSet := make(map[string]bool, len(asserted))
	for _, g := range asserted {
		if g = strings.TrimSpace(g); g != "" {
			assertedSet[g] = true
		}
	}

	// desiredRoles = role names an asserted group maps to; managedRoles = every role
	// name the map can grant (the authoritative scope).
	desiredRoles, managedRoles := buildSSORoleMaps(p, assertedSet)

	// The user's current global-scope role names.
	current, err := c.storage.GetUserRoles(ctx, userID)
	if err != nil {
		// Same reasoning as reconcileSSOGroups' read failures: without the
		// current set, a role the IdP has revoked may still be held.
		rep.fail("read current role grants", false, err)
		return
	}
	currentSet := make(map[string]bool, len(current))
	for _, r := range current {
		currentSet[r.Name] = true
	}

	// Route through the audited RBAC choke point (assignUserRoleSystemGrant/
	// RemoveUserRole) so each individual role change lands in the RBAC audit trail
	// with a structured RoleID, not just the coarse aggregate-count event below
	// (#297). The acting principal is the logging-in user themself — the same
	// attribution the aggregate auth.sso_roles_synced event below already used —
	// since the grant is driven by their own IdP-asserted groups against the
	// admin-configured map. The grant deliberately uses assignUserRoleSystemGrant,
	// not AssignUserRole: the #93/#107/#141 grant-ceiling check would require the
	// logging-in user to already hold every permission of the role they're being
	// auto-provisioned — impossible for their FIRST SSO-driven grant, and beside
	// the point, since authorization here is rooted in the admin-configured
	// GroupRoleMap and the verified IdP assertion, not in the user's own
	// roles.assign-derived authority.
	for _, role := range slices.Sorted(maps.Keys(managedRoles)) { // sorted, see reconcileSSOGroupAdditions
		r, rerr := c.storage.GetRoleByName(ctx, role)
		if rerr != nil {
			// A role NAME that does not exist is a configuration fact about
			// GroupRoleMap, not a failure: skip it, exactly as before. Any OTHER
			// error means the lookup itself failed, so whether this managed role
			// should be granted or revoked is UNKNOWN -- and "unknown" on a
			// revocation is the dangerous direction. Distinguished by sentinel
			// (storage.ErrRoleNotFound, which GetRoleByName now wraps) rather than
			// by matching a translatable message.
			if storage.IsRoleNotFound(rerr) {
				continue
			}
			rep.fail(fmt.Sprintf("resolve managed role %q", role), currentSet[role] && !desiredRoles[role], rerr)
			continue
		}
		c.applySSOManagedRole(ctx, userID, r, role, desiredRoles, currentSet, rep)
	}
}

func buildSSORoleMaps(p *SSOProvider, assertedSet map[string]bool) (desiredRoles, managedRoles map[string]bool) {
	desiredRoles = make(map[string]bool)
	managedRoles = make(map[string]bool)
	for group, role := range p.GroupRoleMap {
		role = strings.TrimSpace(role)
		if role == "" {
			continue
		}
		managedRoles[role] = true
		if assertedSet[group] {
			desiredRoles[role] = true
		}
	}
	return desiredRoles, managedRoles
}

// applySSOManagedRole records in rep a grant or revocation that did not apply.
// A blocked escalation is not an error -- see reconcileSSOGroupAdditions for the
// same reasoning (the privilege is not granted, so the fail-closed direction).
func (c *KeyorixCore) applySSOManagedRole(ctx context.Context, userID uint, r *models.Role, role string, desired, current map[string]bool, rep *ssoReconcileReport) {
	switch {
	case desired[role] && !current[role]:
		// Refuse to auto-grant an escalation-conferring role from an IdP group mapping
		// (#96) — GroupRoleMap is configured once by an admin, but IdP group membership is
		// frequently self-service, so a mapping intended for a routine role must not double
		// as a path to admin (or to the role-granting primitive) for anyone who can join the
		// group. The predicate blocks the canonical admin roles, any admin-bypass role, AND
		// any role carrying roles.assign (a self-propagating privilege pump); it deliberately
		// permits ordinary privileged roles, which are the admin's legitimate intent. This is
		// the SAME backstop the SCIM group-membership path uses (scimGroupConfersAdmin) — the
		// two were inconsistent before (name vs bypass-flag) and both missed the roles.assign
		// case. See idpAutoGrantOfRoleIsEscalation (authz.go).
		// A lookup failure in the guard is a failed step, not a block -- see
		// reconcileSSOGroupAdditions (#2910).
		escalation, eerr := c.idpAutoGrantEscalationVerdict(ctx, r.ID, role)
		if eerr != nil {
			rep.fail(fmt.Sprintf("check whether role %q is an admin-tier grant", role), false, eerr)
			return
		}
		if escalation {
			rep.blocked++
			return
		}
		// #3546: the mapping grants at the global scope, where a
		// project-assignable role would apply in every project. Not granted (the
		// fail-closed direction) and not an error: like the escalation block
		// above, a mapping the grant guard refuses must not refuse the user's login.
		if validateRoleScope(r, Scope{}) != nil {
			rep.scopeBlocked++
			return
		}
		if err := c.assignUserRoleSystemGrant(ctx, userID, userID, r.ID, Scope{}); err != nil {
			rep.fail(fmt.Sprintf("grant role %q", role), false, err)
			return
		}
		rep.added++
	case !desired[role] && current[role]:
		// The privilege-RETAINING direction: the IdP no longer maps this user to
		// this role, so failing here leaves them holding it.
		// A last-admin-guard refusal lands here too (RemoveGlobalAdminRoleGuarded's
		// storage.ErrWouldStrandLastAdmin) and is reported as such -- see
		// reconcileSSOGroupRemovals for why the login stays refused.
		if err := c.RemoveUserRole(ctx, userID, userID, r.ID, Scope{}); err != nil {
			rep.fail(fmt.Sprintf("revoke role %q", role), true, err)
			return
		}
		rep.removed++
	}
}

// extractTokenStringList pulls a string-list claim from an ALREADY-VERIFIED id_token
// (verifyIDToken ran on the same raw token immediately before). The claim name is
// configurable, so it can't be a static struct tag; the verified payload is decoded
// into a map and the claim coerced from []string, []any (of strings), or a single
// string. Returns (values, present) — present distinguishes an absent claim from an
// empty list.
func extractTokenStringList(raw, claim string) ([]string, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, false
	}
	raw2, ok := claims[claim]
	if !ok {
		return nil, false
	}
	// Try []string, then []any (coerce string elements), then a single string.
	var list []string
	if err := json.Unmarshal(raw2, &list); err == nil {
		return list, true
	}
	var anyList []any
	if err := json.Unmarshal(raw2, &anyList); err == nil {
		out := make([]string, 0, len(anyList))
		for _, v := range anyList {
			if s, isStr := v.(string); isStr {
				out = append(out, s)
			}
		}
		return out, true
	}
	var single string
	if err := json.Unmarshal(raw2, &single); err == nil {
		return []string{single}, true
	}
	return nil, true // claim present but an unrecognised shape — treat as empty assertion
}

// ssoBool unmarshals a JSON boolean OR the strings "true"/"false" — some IdPs send
// email_verified as a string rather than a bool, and a strict bool field would fail
// the whole token parse. A pointer to it distinguishes "absent" (nil) from "false".
type ssoBool bool

func (b *ssoBool) UnmarshalJSON(data []byte) error {
	*b = ssoBool(strings.Trim(string(data), `"`) == "true")
	return nil
}

// verifyIDToken validates the id_token's signature (asymmetric only), issuer,
// audience (= the provider's client_id), azp (when the token names more than one
// audience), expiry, and the nonce, returning the subject, email, (best-effort)
// name, and whether the email was EXPLICITLY verified. The email is dropped only
// when the IdP explicitly marks it unverified (email_verified: false). An absent
// email_verified claim is treated as trusted for JIT-provisioning — it is OPTIONAL
// in OIDC and common enterprise IdPs (e.g. Entra ID) omit it — but emailVerified is
// reported true only when the claim is present and true, so resolveSSOUser can
// refuse to MATCH AN EXISTING account on a merely-asserted email.
func (c *KeyorixCore) verifyIDToken(ctx context.Context, p *SSOProvider, expectedNonce, raw string) (sub, email, name string, emailVerified bool, err error) { // NOSONAR -- cognitive complexity 16, suppress go:S3776
	var claims struct {
		jwt.RegisteredClaims
		Email         string   `json:"email"`
		EmailVerified *ssoBool `json:"email_verified"`
		Name          string   `json:"name"`
		Nonce         string   `json:"nonce"`
		Azp           string   `json:"azp,omitempty"`
	}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}),
		jwt.WithLeeway(ssoClockSkew),
		jwt.WithExpirationRequired(),
		// WithIssuedAt rejects an iat more than ssoClockSkew into the future
		// (mirrors OIDCVerifier.Verify in oidc.go). It does NOT make iat
		// required and does NOT bound how far in the past iat may be — this
		// path still has no max-age ceiling at all, deliberately: the
		// single-use nonce (below) and the fact that this id_token is only
		// ever obtained via the server-side token-endpoint exchange (never
		// the front channel — see CompleteSSO in this file) already close
		// the long-lived-bearer-token replay surface a max-age check would
		// otherwise guard against (docs/findings/
		// 2026-09-23-FINDING-oidc-future-iat-and-crit.md).
		jwt.WithIssuedAt(),
		// Without this, golang-jwt reads the real wall clock directly for
		// exp/nbf/iat-future, independent of and unsynchronized with every
		// other auth-adjacent expiry check on KeyorixCore (session/PAT/
		// machine-token, all via authEffectiveNow) — reusing that same
		// watermarked clock here closes that gap and makes id_token
		// verification's clock testable/injectable like the rest (#1983).
		jwt.WithTimeFunc(c.authEffectiveNow),
	)
	keyfn := func(t *jwt.Token) (any, error) {
		iss, ierr := t.Claims.GetIssuer()
		if ierr != nil || iss != p.Issuer {
			return nil, fmt.Errorf("issuer mismatch")
		}
		kid, _ := t.Header["kid"].(string)
		return c.ssoJWKS.Key(ctx, p.Issuer, kid)
	}
	token, err := parser.ParseWithClaims(raw, &claims, keyfn)
	if err != nil {
		return "", "", "", false, fmt.Errorf("id_token verification failed: %w", err)
	}
	if !token.Valid || claims.Issuer != p.Issuer {
		return "", "", "", false, fmt.Errorf("id_token invalid")
	}
	// RFC 7515 §4.1.11: a recipient MUST reject a JWS whose "crit" header
	// names an extension it doesn't understand. This verifier understands
	// none, so ANY crit header — regardless of what it names — is rejected.
	if _, hasCrit := token.Header["crit"]; hasCrit {
		return "", "", "", false, fmt.Errorf("id_token has an unrecognized crit header")
	}
	audOK := slices.Contains(claims.Audience, p.ClientID)
	if !audOK {
		return "", "", "", false, fmt.Errorf("id_token audience does not match the client id")
	}
	// A token naming MORE THAN ONE audience is, per OIDC, ambiguous about which
	// party it was actually issued to — any one of the audiences matching our
	// client_id isn't enough, since a multi-tenant IdP could mint a token shared
	// across several relying parties and an attacker holding a copy issued to a
	// DIFFERENT (also-trusted) party could replay it here. azp (authorized party)
	// disambiguates the true recipient and must equal this provider's client_id.
	// Mirrors OIDCVerifier.Verify in oidc.go (the machine-federation path).
	if len(claims.Audience) > 1 {
		if claims.Azp == "" {
			return "", "", "", false, fmt.Errorf("id_token has multiple audiences but no azp claim")
		}
		if claims.Azp != p.ClientID {
			return "", "", "", false, fmt.Errorf("id_token azp does not match the client id")
		}
	}
	if expectedNonce == "" || claims.Nonce != expectedNonce {
		return "", "", "", false, fmt.Errorf("id_token nonce mismatch")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return "", "", "", false, fmt.Errorf("id_token has no subject")
	}
	email = claims.Email
	if email != "" && claims.EmailVerified != nil && !bool(*claims.EmailVerified) {
		// The IdP explicitly says this address is unverified — don't trust it for
		// identity. The subject (externalId) match still works; only the email
		// fallback / JIT-provisioning lose this untrusted address.
		email = ""
	}
	emailVerified = claims.EmailVerified != nil && bool(*claims.EmailVerified)
	return claims.Subject, email, claims.Name, emailVerified, nil
}

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate token: %w", err)
	}
	return hex.EncodeToString(b), nil
}
