// What the login page may print as the reason an SSO sign-in failed.
//
// The reason arrives in a URL (`/login?sso_error=` and the `error` value of the
// `/auth/sso/complete` fragment), so anybody can craft a link that makes the real
// login page show a sentence of their choosing (a phone number to call). Only text
// in the fixed set below is shown; anything else, or nothing recognisable, gets the
// generic sentence. The set holds the OAuth 2.0 / OIDC error codes and the fixed
// sentences the server's SSO callbacks redirect with (server/http/handlers/sso.go,
// sso_binding.go, role_scope_errors.go). A new server sentence that is not listed here shows as the
// generic sentence, which is the safe direction.
export const SSO_GENERIC_ERROR = 'SSO sign-in failed';

const KNOWN_SSO_ERRORS: ReadonlySet<string> = new Set([
    // RFC 6749 §4.1.2.1 / §5.2 and the OIDC extensions the server passes through.
    'access_denied',
    'invalid_request',
    'unauthorized_client',
    'unsupported_response_type',
    'invalid_scope',
    'server_error',
    'temporarily_unavailable',
    'interaction_required',
    'login_required',
    'account_selection_required',
    'consent_required',
    // Fixed sentences from the callback handlers.
    'missing code or state',
    'This sign-in was not started in this browser. Start it again from the login page.',
    'unknown SSO provider',
    'unknown SAML provider',
    'invalid or expired login state',
    'login state does not match the callback provider',
    'login state expired',
    'the token response carried no id_token',
    'the assertion carried no subject or email',
    'no Keyorix account matches this SSO identity',
    'the IdP returned no email; cannot auto-provision an account',
    'email domain is not on the allowlist',
    "could not apply the identity provider's group assertion; login refused",
    "could not apply the identity provider's role mapping; login refused",
    'the identity provider no longer grants this account administrator access, ' +
        "but it is the install's last administrator, so the access cannot be removed; login refused -- " +
        'ask an operator to restore the group at the identity provider or run keyorix-server admin recover-admin',
    'could not record the change in the audit log; nothing was changed, retry',
    'Sign-in refused: this identity provider is configured to grant a role ' +
        "that cannot apply install-wide. Ask your administrator to fix the provider's default_role.",
]);

/** The value to forward or show: the text itself if it is a known reason, else the generic sentence. */
export const knownSSOError = (raw: string | null | undefined): string =>
    raw && KNOWN_SSO_ERRORS.has(raw) ? raw : SSO_GENERIC_ERROR;

/** The banner text for a `sso_error` value; never anything outside the known set. */
export const ssoErrorBanner = (raw: string): string => {
    const known = knownSSOError(raw);
    return known === SSO_GENERIC_ERROR ? SSO_GENERIC_ERROR : `${SSO_GENERIC_ERROR}: ${known}`;
};
