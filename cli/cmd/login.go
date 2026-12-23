package cmd

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/cliout"
	"github.com/keyorixhq/keyorix/cli/internal/credstore"
	"github.com/keyorixhq/keyorix/cli/internal/migrate"
	"github.com/keyorixhq/keyorix/cli/internal/securefiles"
)

var (
	loginServerURL     string
	loginUsername      string
	loginPassword      string
	loginMFACode       string
	loginCAFingerprint string
)

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate to a Keyorix server and store the resulting token",
	Long: `login exchanges a username and password for a session token via POST /auth/login,
verifies it against GET /api/v1/auth/profile, and stores it (with the server URL) at the
one credential-file location this CLI uses: keyorix/credentials.yaml under the OS user
config directory (~/.config on Linux, ~/Library/Application Support on macOS).

The password is read from KEYORIX_PASSWORD or the file named by KEYORIX_PASSWORD_FILE,
then from a no-echo prompt. It is never taken from the command line (visible in ps and
shell history). With no terminal and neither variable set, login reads the password from
the first line of stdin (keyorix login ... < password-file); it stops with an error only
when stdin holds no password.

When the account has TOTP multi-factor authentication enabled, /auth/login answers with a
second-factor challenge instead of a token; login then asks for an authenticator code (or
an unused recovery code) and completes the challenge via POST /auth/mfa/verify. To
supply it non-interactively set KEYORIX_MFA_CODE, or KEYORIX_MFA_CODE_FILE to a file that
holds it; a code on the command line would show in ps and in shell history, so it is
never accepted there. Unlike the password, the code has no stdin form: with no terminal
and neither variable set, login stops with an error naming KEYORIX_MFA_CODE. The code is used for that one request only: it is never echoed, never
logged, and never written to the credential file.

Trust in the server's TLS certificate is settled before anything is asked or sent, and
never by a prompt. A server whose certificate this machine does not trust is refused unless
you name its CA in one of two ways:

  --ca-fingerprint SHA256:...   (or KEYORIX_CA_FINGERPRINT) the CA fingerprint the server's
                                administrator gives you; the server prints it when it creates
                                its CA. login checks that the server presents that CA and that
                                it verifies the server's name, then pins it: the CA is saved
                                next to the credential file and set as ca_file, so later
                                commands need no flag. If the server later presents another
                                CA, every command stops with "the server's CA changed" until
                                you log in again with the new fingerprint.
  --ca-file <ca.pem>            (or KEYORIX_CA_FILE, or keyorix config set ca_file) a CA file
                                your organisation gives you.

Give one of the two, not both.`,
	RunE: runLogin,
}

func init() {
	loginCmd.Flags().StringVar(&loginServerURL, "server", "", "Server base URL (or set KEYORIX_SERVER)")
	loginCmd.Flags().StringVar(&loginUsername, "username", "", "Username")
	loginCmd.Flags().StringVar(&loginPassword, "password", "", "Password (INSECURE on the command line -- prefer KEYORIX_PASSWORD[_FILE], or omit to be prompted)")
	loginCmd.Flags().StringVar(&loginMFACode, "mfa-code", "", "Authenticator (TOTP) code or an unused recovery code, for an MFA-enabled account (omit to be prompted)")
	loginCmd.Flags().StringVar(&loginCAFingerprint, "ca-fingerprint", "",
		"Fingerprint (SHA256:...) of the server's CA, from its administrator: verify the server against it and pin it (or set KEYORIX_CA_FINGERPRINT)")
}

func runLogin(cmd *cobra.Command, args []string) error {
	serverURL, err := resolveLoginServerURL()
	if err != nil {
		return err
	}

	// A bad password source (unreadable KEYORIX_PASSWORD_FILE, ...) is reported first; nothing
	// is prompted for yet.
	password, havePassword, err := lookupLoginPassword(cmd)
	if err != nil {
		return err
	}

	// Resolve and check TLS trust (CA fingerprint, CA file, certificate) before asking for
	// anything: a trust problem is the operator's to fix, and it should not cost them a typed
	// password. There is no trust-on-first-use prompt (ADR-126 2.4): an untrusted CA fails
	// here, with the ways to name it.
	ctx := context.Background()
	pin, err := resolveLoginCAPin(ctx, serverURL)
	if err != nil {
		return err
	}
	if pin != nil {
		loginPin = pin
		defer func() { loginPin = nil }()
	}
	client, err := newAPIClient(serverURL, "")
	if err != nil {
		return fmt.Errorf("build client for %s: %w", serverURL, err)
	}
	if _, err := client.HealthCheckWithResponse(ctx); err != nil {
		return fmt.Errorf("contact %s: %w%s", serverURL, err, tlsTrustHint(err))
	}

	username := loginUsername
	if username == "" {
		u, err := promptLine("Username: ")
		if err != nil {
			return fmt.Errorf("read username: %w", err)
		}
		username = u
	}

	if !havePassword {
		if password, err = promptLoginPassword(); err != nil {
			return err
		}
	}

	loginResp, err := client.AuthLoginWithResponse(ctx, apiclient.AuthLoginJSONRequestBody{
		Username: username,
		Password: password,
	})
	if err != nil {
		return fmt.Errorf("contact %s: %w", serverURL, err)
	}
	token, err := resolveSessionToken(ctx, cmd, client, loginResp.StatusCode(), loginResp.Body)
	if err != nil {
		return err
	}

	// Verify the token before persisting anything -- a bad/mistyped server URL that
	// happens to accept the login POST but isn't really Keyorix should be caught here,
	// not discovered on the next command.
	verifyClient, err := newAPIClient(serverURL, token)
	if err != nil {
		return fmt.Errorf("build verification client: %w", err)
	}
	profileResp, err := verifyClient.GetAuthProfileWithResponse(ctx)
	if err != nil {
		return fmt.Errorf("verify token against %s: %w", serverURL, err)
	}
	if profileResp.StatusCode() != http.StatusOK {
		return httpStatusError("login succeeded but token verification failed", profileResp.StatusCode(), profileResp.Body)
	}

	store, err := resolveCredStore()
	if err != nil {
		return fmt.Errorf("resolve credential store: %w", err)
	}
	// Keep the CA file this login was verified with (flag, env or stored), so the next
	// command trusts the same server certificate without repeating --ca-file. A CA accepted
	// by its fingerprint is saved now, only after the login succeeded, and becomes the pin.
	caFile, _, caPin := resolveCATrust()
	if pin != nil {
		if caFile, err = writeCAPin(store, pin); err != nil {
			return err
		}
		caPin = pin.Fingerprint
	} else if caFile != "" {
		if abs, aerr := filepath.Abs(caFile); aerr == nil {
			caFile = abs
		}
	}
	if err := store.Save(credstore.Credentials{ServerURL: serverURL, Token: token, CAFile: caFile, CAFingerprint: caPin}); err != nil {
		return fmt.Errorf("save credentials: %w", err)
	}
	if pin != nil {
		fmt.Printf("Pinned the server's CA %s (saved to %s); later commands verify the server against it.\n", cliout.SanitizeForTerminal(pin.Fingerprint), caFile)
	}

	if skewResult, err := checkVersionSkew(ctx, verifyClient); err == nil && skewResult.Warning != "" {
		fmt.Fprintln(os.Stderr, "Warning:", cliout.SanitizeForTerminal(skewResult.Warning))
	}

	fmt.Printf("Logged in to %s as %s.\n", serverURL, username)
	if w := mfaGraceWarning(profileResp.Body); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
	return nil
}

// mfaGraceWarning is the warning for a profile that carries mfa_grace (#2923):
// the server is in ADR-112's require_mfa upgrade grace period and this account
// has no second factor yet. "" when the profile has none.
func mfaGraceWarning(profileBody []byte) string {
	p, err := decodeData[struct {
		MFAGrace *apiclient.MFAGrace `json:"mfa_grace"`
	}](profileBody)
	if err != nil || p.MFAGrace == nil {
		return ""
	}
	return fmt.Sprintf("Warning: this server does not require MFA for your account yet (upgrade grace period): %d day(s) left, until %s, or until the first administrator enrols MFA if that comes first. After that you are sent to MFA enrolment when you sign in. Enrol now: keyorix mfa enroll, then keyorix mfa activate.",
		p.MFAGrace.DaysLeft, p.MFAGrace.EndsAt.UTC().Format(time.RFC3339))
}

// ── /auth/login's two 200 response shapes (#2737) ─────────────────────────────

// loginShape names one of the shapes openapi.yaml documents under authLogin's 200
// `data` oneOf. Both are HTTP 200 and they are disambiguated by `mfa_required`, never
// by status code (see the schema comment above LoginSuccessData in
// server/http/handlers/openapi.yaml).
type loginShape int

const (
	// loginShapeUnrecognized is a 200 `data` that matches neither documented shape —
	// a server newer than this CLI, or a URL that is not really Keyorix.
	loginShapeUnrecognized loginShape = iota
	// loginShapeSession is LoginSuccessData: the session token is in hand.
	loginShapeSession
	// loginShapeMFAChallenge is MFAChallengeData: the password was accepted but a
	// second factor is required before any session exists.
	loginShapeMFAChallenge
)

// loginShapeForSchema maps each component schema named in authLogin's 200 `data`
// oneOf to the shape resolveSessionToken handles it as.
//
// TestLoginHandlesEveryDocumentedLoginResponseShape derives the oneOf branch list from
// server/http/handlers/openapi.yaml itself and fails when this map's key set and the
// spec's branch set diverge — so a THIRD shape added to the contract cannot land with
// this command silently dead-ending on it, which is exactly how #2737 happened (the
// MFAChallengeData branch was added to the spec; `login` only ever looked for a token
// and reported the success status code back as a failure).
//
// What that guard does NOT check: that each shape is handled *correctly*. The
// behavioural tests in login_test.go do that, one per branch.
var loginShapeForSchema = map[string]loginShape{
	"LoginSuccessData": loginShapeSession,
	"MFAChallengeData": loginShapeMFAChallenge,
}

// loginEnvelope decodes the sendSuccess envelope /auth/login and /auth/mfa/verify both
// return, flattened across both documented `data` shapes.
//
// Decoded from the raw response body rather than the generated client's JSON200 field
// on purpose: oapi-codegen v2.4.1 renders this inline `oneOf` as an opaque
// `AuthLogin_200_Data struct{ union json.RawMessage }` with no exported field and no
// accessor methods, so the generated type cannot yield either branch's contents.
// TestGeneratedAuthLoginDataIsAnOpaqueUnion pins that premise — when a generator
// upgrade starts emitting real As<Branch>() accessors, it fails and this decoder
// should be replaced by them.
type loginEnvelope struct {
	Message string `json:"message"`
	Data    struct {
		Token             *string `json:"token"`
		MFARequired       bool    `json:"mfa_required"`
		MFAChallenge      string  `json:"mfa_challenge"`
		TOTPAvailable     bool    `json:"totp_available"`
		WebAuthnAvailable bool    `json:"webauthn_available"`
	} `json:"data"`
}

// classify reports which documented shape this decoded 200 body is. A token wins over
// mfa_required: a body carrying a usable session token is a completed login regardless
// of what else it says, and treating it otherwise would re-prompt for a factor the
// server has already accepted.
func (e loginEnvelope) classify() loginShape {
	if e.Data.Token != nil && *e.Data.Token != "" {
		return loginShapeSession
	}
	if e.Data.MFARequired && e.Data.MFAChallenge != "" {
		return loginShapeMFAChallenge
	}
	return loginShapeUnrecognized
}

// resolveSessionToken turns a /auth/login response into a session token, completing the
// second-factor step when the server asked for one.
//
// Before #2737 this was a single condition that required `data.token` to be present and
// reported "login failed: HTTP %d" otherwise — which, on the MFA branch, printed the
// SUCCESS status code back as an error ("login failed: HTTP 200") and left no indication
// that a second factor was wanted.
func resolveSessionToken(ctx context.Context, cmd *cobra.Command, client *apiclient.ClientWithResponses, status int, body []byte) (string, error) {
	if status != http.StatusOK {
		return "", apiError("login", status, body)
	}
	var env loginEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return "", fmt.Errorf("login failed: the server answered HTTP 200 with a body this CLI could not parse as a login response: %w", err)
	}
	switch env.classify() {
	case loginShapeSession:
		return *env.Data.Token, nil
	case loginShapeMFAChallenge:
		return completeMFAChallenge(ctx, cmd, client, env)
	default:
		return "", unrecognizedLoginResponseError(env, body)
	}
}

// completeMFAChallenge finishes a two-step login: it obtains an authenticator or recovery
// code (--mfa-code, else an interactive no-echo prompt) and exchanges it, together with
// the challenge the server just issued, for a session via POST /auth/mfa/verify.
//
// The code is passed straight to that one request. It is never echoed back, never printed
// in an error, and never reaches the credential file — only the session token the server
// returns is persisted (by the caller). No new server endpoint is involved and nothing
// about lockout counting changes: a rejected code is the same failed /auth/mfa/verify a
// browser produces, counted by the same per-account and per-IP throttles.
func completeMFAChallenge(ctx context.Context, cmd *cobra.Command, client *apiclient.ClientWithResponses, env loginEnvelope) (string, error) {
	if !env.Data.TOTPAvailable {
		if env.Data.WebAuthnAvailable {
			return "", fmt.Errorf("this account's only second factor is a WebAuthn passkey, and passkey sign-in is not available " +
				"yet in this CLI or in the web UI: use an existing personal access token (KEYORIX_TOKEN; \"keyorix pat list\" shows them) " +
				"if you have one, or ask an administrator to reset this account's second factor (\"keyorix mfa-reset\", or on the " +
				"server host \"keyorix-server admin reset-mfa\") and enrol an authenticator app at the next sign-in")
		}
		return "", fmt.Errorf("the server requires a second factor for this account but reports no factor this CLI can complete " +
			"(neither an authenticator code nor a passkey): ask an administrator to check the account's second-factor enrolment")
	}

	code, err := resolveMFACode(cmd)
	if err != nil {
		return "", err
	}

	verifyResp, err := client.VerifyMFALoginWithResponse(ctx, apiclient.VerifyMFALoginJSONRequestBody{
		MfaChallenge: env.Data.MFAChallenge,
		Code:         code,
	})
	if err != nil {
		return "", fmt.Errorf("complete second factor: %w", err)
	}
	if verifyResp.StatusCode() != http.StatusOK {
		// The server deliberately answers a wrong code and a dead challenge
		// identically ("Invalid or expired code") — pass its message through rather
		// than guessing which it was, and add the one piece of context it cannot
		// know: a challenge is short-lived, so a slow prompt is a real cause.
		return "", fmt.Errorf("%w (an authenticator code is valid for about a minute, and the login challenge expires too — re-run \"keyorix login\" to get a fresh one)",
			apiError("second-factor verification", verifyResp.StatusCode(), verifyResp.Body))
	}
	var verified loginEnvelope
	if err := json.Unmarshal(verifyResp.Body, &verified); err != nil {
		return "", fmt.Errorf("second-factor verification: the server answered HTTP 200 with a body this CLI could not parse: %w", err)
	}
	if verified.classify() != loginShapeSession {
		return "", fmt.Errorf("second-factor verification: %w", unrecognizedLoginResponseError(verified, verifyResp.Body))
	}
	return *verified.Data.Token, nil
}

// resolveMFACode resolves the second-factor code: the (insecure, warned) --mfa-code flag,
// else KEYORIX_MFA_CODE / KEYORIX_MFA_CODE_FILE, else an interactive no-echo prompt. With neither — no flag and no terminal to prompt
// on — it names the flag instead of blocking on a pipe that will never carry one.
func resolveMFACode(cmd *cobra.Command) (string, error) {
	if loginMFACode != "" {
		warnInsecureFlag(cmd, "mfa-code", "omit it to be prompted instead.")
		return loginMFACode, nil
	}
	if c, found, err := lookupSecretEnv("KEYORIX_MFA_CODE"); err != nil {
		return "", err
	} else if found {
		return strings.TrimSpace(c), nil
	}
	if !stdinIsTerminal() {
		return "", fmt.Errorf("this account requires a second factor and there is no terminal to prompt on: set KEYORIX_MFA_CODE (or KEYORIX_MFA_CODE_FILE) to an authenticator or recovery code")
	}
	code, err := promptSecretLine("Authenticator code (or an unused recovery code): ")
	if err != nil {
		return "", fmt.Errorf("read second-factor code: %w", err)
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return "", fmt.Errorf("no second-factor code given")
	}
	return code, nil
}

// unrecognizedLoginResponseError describes a 200 that is neither documented shape, naming
// the server's own message and the field NAMES present under `data` — never their values,
// which on this route are credential material. "login failed: HTTP 200" (what #2737
// reported) is exactly what this replaces.
func unrecognizedLoginResponseError(env loginEnvelope, body []byte) error {
	detail := fmt.Sprintf("fields in `data`: %s", strings.Join(loginDataFieldNames(body), ", "))
	if env.Message != "" {
		detail = fmt.Sprintf("the server said %q; %s", cliout.SanitizeForTerminal(env.Message), detail)
	}
	return fmt.Errorf("login failed: the server answered HTTP 200 with neither a session token nor a second-factor challenge (%s)", detail)
}

// loginDataFieldNames lists the keys present under the response envelope's `data`
// object, sorted, for the diagnostic above. Returns a placeholder rather than an error
// for any body shape that has no `data` object at all.
func loginDataFieldNames(body []byte) []string {
	var raw struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &raw); err != nil || raw.Data == nil {
		return []string{"(none — the response had no `data` object)"}
	}
	if len(raw.Data) == 0 {
		return []string{"(none — `data` was empty)"}
	}
	names := make([]string, 0, len(raw.Data))
	for k := range raw.Data {
		names = append(names, cliout.SanitizeForTerminal(k))
	}
	sort.Strings(names)
	return names
}

// resolveLoginServerURL resolves the target server URL (flag > KEYORIX_SERVER > old-CLI
// migration prompt) and warns to stderr if it is not HTTPS/loopback before this command's
// username and password are sent to it. CLI-LOGIN-001: prior to this fix, login was the
// one credential-transmitting command in this module that never called
// warnIfInsecureEndpoint -- systeminit.go's `system init --server` does (see its own
// warnIfInsecureEndpoint doc comment), and the old CLI called the equivalent
// common.WarnIfInsecureEndpoint from every credential-persisting/transmitting call site,
// explicitly including "auth login" (#G74) -- this closes the gap this rewrite silently
// reopened for the single most commonly used auth command.
func resolveLoginServerURL() (string, error) {
	serverURL := loginServerURL
	if serverURL == "" {
		serverURL = os.Getenv("KEYORIX_SERVER")
	}
	if serverURL == "" {
		// The server URL logout keeps, so a re-login needs no --server.
		if store, err := resolveCredStore(); err == nil {
			if creds, err := store.Load(); err == nil {
				serverURL = creds.ServerURL
			}
		}
	}
	if serverURL == "" {
		serverURL = offerOldServerURLMigration()
	}
	if serverURL == "" {
		return "", fmt.Errorf("no server given: pass --server or set KEYORIX_SERVER")
	}
	warnIfInsecureEndpoint(serverURL)
	return serverURL, nil
}

// resolveLoginCAPin handles `--ca-fingerprint` / KEYORIX_CA_FINGERPRINT (ADR-126 2.4, path
// 1): it returns the server's root CA when it has the fingerprint given and verifies the
// server, nil when no fingerprint was given, and an error otherwise. A fingerprint together
// with an explicit CA file is refused: each alone decides which CA this login trusts. A
// stored ca_file is not "explicit": a fingerprint replaces it (re-pinning after a rotation).
func resolveLoginCAPin(ctx context.Context, serverURL string) (*apiclient.PinnedCA, error) {
	fp, src := loginCAFingerprint, "--ca-fingerprint"
	if fp == "" {
		fp, src = os.Getenv(caFingerprintEnv), caFingerprintEnv
	}
	if fp == "" {
		return nil, nil
	}
	if caFileFlag != "" || os.Getenv(caFileEnv) != "" {
		return nil, usageErrorf("give a CA fingerprint (%s) or a CA file (--ca-file or %s), not both: each one alone decides which CA this login trusts", src, caFileEnv)
	}
	want, err := apiclient.ParseCAFingerprint(fp)
	if err != nil {
		return nil, usageErrorf("%s: %v", src, err)
	}
	fmt.Fprintf(os.Stderr, "Checking that %s presents the CA %s...\n", serverURL, fp)
	pin, err := apiclient.FetchCAByFingerprint(ctx, serverURL, want)
	if err != nil {
		return nil, withExitCode(exitUnreach, err)
	}
	return pin, nil
}

// writeCAPin saves the pinned root next to the credential file, 0600, named by its
// fingerprint (so a re-pin never rewrites the file an older pin points at), and returns its
// path. securefiles refuses a symlink at any level of the path.
func writeCAPin(store *credstore.FileStore, pin *apiclient.PinnedCA) (string, error) {
	dir := filepath.Dir(store.Path())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("save the pinned CA: %w", err)
	}
	name := "pinned-ca-" + strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(pin.Fingerprint, "SHA256:"), ":", "")) + ".pem"
	if err := securefiles.WriteFile(dir, name, pin.PEM, 0o600); err != nil {
		return "", fmt.Errorf("save the pinned CA: %w", err)
	}
	return filepath.Join(dir, name), nil
}

// tlsTrustHint says how to fix a certificate-verification failure; it is empty for any other
// connection error, and for a changed pinned CA, whose own message says what to do.
func tlsTrustHint(err error) string {
	if _, ok := errors.AsType[*apiclient.PinnedCAChangedError](err); ok {
		return ""
	}
	var unknownAuthority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	if !errors.As(err, &unknownAuthority) && !errors.As(err, &invalid) && !errors.As(err, &hostname) &&
		!strings.Contains(err.Error(), "certificate") {
		return ""
	}
	return "\nThe server's TLS certificate is not trusted. If it is signed by a private CA, get the CA fingerprint " +
		"from the server's administrator and run `keyorix login --ca-fingerprint <fingerprint>`; for a CA file, " +
		"run `keyorix config set ca_file <path-to-ca.pem>` (or pass --ca-file) and retry."
}

// lookupLoginPassword reads the password from the non-interactive sources only (the --password
// flag, KEYORIX_PASSWORD / KEYORIX_PASSWORD_FILE, the non-argv non-TTY path for scripts), so a
// bad password source is reported before anything else happens. found is false when none is set.
func lookupLoginPassword(cmd *cobra.Command) (password string, found bool, err error) {
	if loginPassword != "" {
		warnInsecureFlag(cmd, "password", "omit it to be prompted instead.")
		return loginPassword, true, nil
	}
	return lookupSecretEnv("KEYORIX_PASSWORD")
}

// resolveLoginPassword resolves the password: the (insecure, warned) --password flag, else
// KEYORIX_PASSWORD / KEYORIX_PASSWORD_FILE, else an interactive no-echo prompt. CLI-LOGIN-001: --password previously carried no
// warnInsecureFlag call, unlike every sibling command with a password-bearing flag
// (systeminit.go's --admin-password, user.go's --password).
func resolveLoginPassword(cmd *cobra.Command) (string, error) {
	if p, found, err := lookupLoginPassword(cmd); err != nil || found {
		return p, err
	}
	return promptLoginPassword()
}

func promptLoginPassword() (string, error) {
	p, err := promptPassword("Password: ")
	if err != nil {
		return "", fmt.Errorf("read password: %w (no password given and no terminal to prompt on: set KEYORIX_PASSWORD_FILE to a 0600 file holding it, or pipe it on stdin)", err)
	}
	return p, nil
}

// offerOldServerURLMigration looks for a server URL left behind by the old,
// pre-ADR-108 CLI and, if one is found, asks the operator whether to reuse it --
// it never imports a credential, only a URL (see internal/migrate's doc comment).
// Returns "" if none is found or the operator declines, in which case runLogin
// falls through to its existing "no server given" error exactly as before.
func offerOldServerURLMigration() string {
	c, ok := migrate.DetectOldServerURL()
	if !ok {
		return ""
	}
	answer, err := promptLine(fmt.Sprintf("Found a server URL from an older keyorix CLI config (%s): %s\nUse it? [Y/n]: ", c.Source, c.ServerURL))
	if err != nil {
		return ""
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	if answer == "" || answer == "y" || answer == "yes" {
		return c.ServerURL
	}
	return ""
}

// promptLine reads one line from the shared stdin reader, without its line ending. A final
// line with no newline (`printf %s pw | keyorix login`) is a line: ReadString returns its
// bytes together with io.EOF, and they are accepted. EOF is reported only when no byte was
// read; any other read error is reported as is.
func promptLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	line, err := stdinReader().ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// Seams for the no-echo path: tests replace them to stand in for a terminal on stdin.
var (
	stdinIsTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	readHiddenLine  = func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) }
)

func promptPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if !stdinIsTerminal() {
		return promptLine("")
	}
	b, err := readHiddenLine()
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// promptSecretLine reads a second-factor or recovery code: hidden on a terminal, a plain
// line from a pipe or file. It is promptPassword under a name that fits a code; use it for
// every prompt whose answer is a credential but not a password.
func promptSecretLine(prompt string) (string, error) {
	return promptPassword(prompt)
}
