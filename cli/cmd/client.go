package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"unicode"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/cliout"
	"github.com/keyorixhq/keyorix/cli/internal/cliversion"
	"github.com/keyorixhq/keyorix/cli/internal/credstore"
)

// resolveCredStore returns the one credential store this CLI uses (ADR-108 PR 0 decision --
// see internal/credstore's package doc comment).
func resolveCredStore() (*credstore.FileStore, error) {
	path, err := credstore.DefaultPath()
	if err != nil {
		return nil, err
	}
	return credstore.NewFileStore(path), nil
}

// tokenSourceError is a failure to read the token the environment names (KEYORIX_TOKEN_FILE
// unreadable, empty, too open, or both forms set). It is never answered by falling back to
// another token: the caller asked for this one. The text never contains the token.
type tokenSourceError struct{ err error }

func (e *tokenSourceError) Error() string { return e.err.Error() }
func (e *tokenSourceError) Unwrap() error { return e.err }

// resolveServerAndToken applies the precedence flag > env var > stored credentials file. A
// server URL is required; a token is optional (e.g. `login` itself has none yet). The env
// var is KEYORIX_TOKEN or KEYORIX_TOKEN_FILE (a file of mode 0600, like the other _FILE
// variables), so a script or a Kubernetes Secret volume need not put the token in the
// environment.
func resolveServerAndToken(store *credstore.FileStore) (serverURL, token string, err error) {
	serverURL, token, _, err = resolveServerAndTokenSource(store)
	return serverURL, token, err
}

// Where a resolved token came from, as the words `keyorix doctor` prints after "token from".
const (
	tokenSourceNone      = ""
	tokenSourceEnv       = "KEYORIX_TOKEN"      // #nosec G101 -- env var name, not a credential
	tokenSourceEnvFile   = "KEYORIX_TOKEN_FILE" // #nosec G101 -- env var name, not a credential
	tokenSourceCredsFile = "the credentials file"
)

// resolveServerAndTokenSource is resolveServerAndToken that also says where the token came
// from (one of the tokenSource* constants). It is the single place that knows which of
// KEYORIX_TOKEN, KEYORIX_TOKEN_FILE and the credentials file supplied the token, so a
// command that reports the source (doctor) cannot disagree with the one that uses it.
func resolveServerAndTokenSource(store *credstore.FileStore) (serverURL, token, source string, err error) {
	serverURL = os.Getenv("KEYORIX_SERVER")
	token, found, terr := lookupSecretEnv("KEYORIX_TOKEN")
	if terr != nil {
		if _, isExit := errors.AsType[*exitError](terr); !isExit {
			terr = withExitCode(exitAuth, fmt.Errorf("%w. Next step: fix the file, or unset KEYORIX_TOKEN_FILE", terr))
		}
		return "", "", tokenSourceNone, &tokenSourceError{terr}
	}
	if found {
		// lookupSecretEnv refuses both forms set, so at most one of them names the source.
		source = tokenSourceEnv
		if os.Getenv(tokenSourceEnvFile) != "" {
			source = tokenSourceEnvFile
		}
	}

	if serverURL != "" && token != "" {
		return serverURL, token, source, nil
	}

	creds, loadErr := store.Load()
	if serverURL == "" {
		serverURL = creds.ServerURL
	}
	if token == "" {
		token = creds.Token
		if token != "" {
			source = tokenSourceCredsFile
		}
	}
	if serverURL == "" {
		// A missing credentials file is the ordinary "never logged in" case: say so
		// plainly. Any other failure (wrong permissions, a symlink, bad YAML) is a
		// problem with the file, and its message says how to fix it.
		if loadErr != nil && !errors.Is(loadErr, fs.ErrNotExist) {
			return "", "", tokenSourceNone, withExitCode(exitAuth, fmt.Errorf("not logged in: %w. Next step: fix the credentials file, "+
				"or run `keyorix login --server <url>` (or set KEYORIX_SERVER and KEYORIX_TOKEN)", loadErr))
		}
		return "", "", tokenSourceNone, withExitCode(exitAuth, errors.New("not logged in: no server is configured. "+
			"Next step: run `keyorix login --server <url>` (or set KEYORIX_SERVER and KEYORIX_TOKEN)"))
	}
	return serverURL, token, source, nil
}

// caFileFlag is the global --ca-file flag (root.go).
var caFileFlag string

// caFileEnv names the environment variable form of --ca-file.
const caFileEnv = "KEYORIX_CA_FILE"

// caFingerprintEnv names the environment variable form of `login --ca-fingerprint`.
const caFingerprintEnv = "KEYORIX_CA_FINGERPRINT"

// loginPin is set only while `keyorix login --ca-fingerprint` runs: the CA accepted by its
// fingerprint, used for that login's requests before it is saved as the pin (so a login that
// fails never replaces the stored trust).
var loginPin *apiclient.PinnedCA

// resolveCATrust applies the precedence --ca-file > KEYORIX_CA_FILE > ca_file in the
// credentials file, and names where the value came from (for error messages and for
// `config get`). An unreadable credentials file yields no stored value here: every command
// that needs credentials reports that refusal itself, and without a CA file a self-signed
// server simply fails TLS verification (fails closed).
//
// pin is the fingerprint saved by `keyorix login --ca-fingerprint` (ADR-126 2.4), set only
// when the CA file in use is the stored one. A flag or environment CA file is the
// operator's explicit choice for this command and carries no pin.
func resolveCATrust() (path, source, pin string) {
	if caFileFlag != "" {
		return caFileFlag, "--ca-file", ""
	}
	if v := os.Getenv(caFileEnv); v != "" {
		return v, caFileEnv, ""
	}
	store, err := resolveCredStore()
	if err != nil {
		return "", "", ""
	}
	if creds, err := store.Load(); err == nil && creds.CAFile != "" {
		return creds.CAFile, "ca_file in " + store.Path(), creds.CAFingerprint
	}
	return "", "", ""
}

// newAPIClient builds a generated client against serverURL, attaching an Authorization
// header when token is non-empty. Always uses apiclient.NewHardenedHTTPClient (request
// timeout, response-size cap, redirect refusal) instead of the generated client's bare
// &http.Client{} default -- see hardened_client.go's doc comment for why.
//
// When a CA file is configured (resolveCATrust), the client trusts exactly that file's
// certificates for TLS instead of the system roots. When that file is a CA pinned at login
// (resolveCATrust), the file must still hold the pinned CA, and a server that no longer
// chains to it fails with "the server's CA changed" (ADR-126 2.4).
func newAPIClient(serverURL, token string) (*apiclient.ClientWithResponses, error) {
	httpClient := apiclient.NewHardenedHTTPClient()
	caFile, source, pin := resolveCATrust()
	switch {
	case loginPin != nil:
		c, err := apiclient.NewHardenedHTTPClientForPin(loginPin)
		if err != nil {
			return nil, fmt.Errorf("CA from --ca-fingerprint: %w", err)
		}
		httpClient = c
	case pin != "":
		c, err := apiclient.NewHardenedHTTPClientWithPinnedCA(caFile, pin)
		if err != nil {
			return nil, fmt.Errorf("CA pinned at login (%s): %w", source, err)
		}
		httpClient = c
	case caFile != "":
		c, err := apiclient.NewHardenedHTTPClientWithCAFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("CA file from %s: %w", source, err)
		}
		httpClient = c
	}
	opts := []apiclient.ClientOption{apiclient.WithHTTPClient(httpClient)}
	if token != "" {
		opts = append(opts, apiclient.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer "+token)
			return nil
		}))
	}
	return apiclient.NewClientWithResponses(serverURL, opts...)
}

// resolvedAPIClient resolves credentials and builds a client for a command. It sends
// nothing by itself: the server's API version arrives in a header on the command's own
// requests, and the transport (apiclient/version_signal.go) prints at most one line to
// stderr when it differs from this CLI's. Nothing is refused because of a version
// (ADR-108 Amendment 2).
func resolvedAPIClient(_ context.Context) (*apiclient.ClientWithResponses, error) {
	store, err := resolveCredStore()
	if err != nil {
		return nil, fmt.Errorf("resolve credential store: %w", err)
	}
	serverURL, token, err := resolveServerAndToken(store)
	if err != nil {
		return nil, err
	}
	return newAPIClient(serverURL, token)
}

// serverAPIVersion reads the server's API epoch from GET /api/v1/version for `status`.
// predates is true when the server answers 404 (it is older than that endpoint); any other
// answer without a decodable body is an error, never a version.
func serverAPIVersion(ctx context.Context, client *apiclient.ClientWithResponses) (apiVersion int, predates bool, err error) {
	resp, err := client.GetVersionWithResponse(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("contact server: %w", err)
	}
	if resp.StatusCode() == http.StatusNotFound {
		return 0, true, nil
	}
	if resp.JSON200 == nil {
		return 0, false, fmt.Errorf("unexpected response from GET /api/v1/version: HTTP %d", resp.StatusCode())
	}
	if resp.JSON200.ApiVersion != nil {
		apiVersion = *resp.JSON200.ApiVersion
	}
	return apiVersion, false, nil
}

// apiVersionVerdict is what `status` and `doctor` say about the server's API epoch from
// GET /api/v1/version against the one this CLI was built for: "compatible", or the side to
// update. ok is false when the epochs differ. It never refuses (ADR-108 Amendment 2).
func apiVersionVerdict(serverAPI int) (verdict string, ok bool) {
	target := cliversion.TargetAPIVersion
	switch {
	case serverAPI == target:
		return "compatible", true
	case serverAPI > target:
		return "update the CLI", false
	default:
		return fmt.Sprintf("update the server, or use a CLI built for API v%d", serverAPI), false
	}
}

// apiVersionDetail is the common start of that report.
func apiVersionDetail(serverAPI int) string {
	return fmt.Sprintf("server API v%d; this CLI %s targets v%d", serverAPI, cliversion.Version, cliversion.TargetAPIVersion)
}

// apiEnvelope decodes the `{"success", "data", "message"}` envelope every handler
// (sendSuccess, server/http/handlers/helpers.go) wraps a 2xx response body in. T is the
// shape of the "data" field.
type apiEnvelope[T any] struct {
	Data T `json:"data"`
}

// decodeData unmarshals a 2xx response body's "data" field into T. Used for the routes
// this package calls whose generated response type has no typed JSON2xx field (no response
// schema was added to openapi.yaml for them -- see server/http/handlers/openapi.yaml's PR
// 6/7/8/10 additions and their doc comments for why a full typed schema wasn't worth it for
// a one-PR-only caller): the generated client always exposes the raw Body, decoding it here
// is the documented fallback (docs/cli-split-inventory.md §7).
func decodeData[T any](body []byte) (T, error) {
	var env apiEnvelope[T]
	if err := json.Unmarshal(body, &env); err != nil {
		var zero T
		return zero, fmt.Errorf("decode response: %w", err)
	}
	return env.Data, nil
}

// apiErrorBody mirrors the `{"error", "message"}` fields sendError
// (server/http/handlers/helpers.go) writes on a non-2xx response -- enough to surface a
// readable reason instead of a bare status code. Task requirement (PR 6 method, carried
// forward into PR 7/8/10, docs/cli-split-inventory.md §7): "surface ... refusals readably."
type apiErrorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// apiError builds a readable error for a non-2xx response: action describes what was being
// attempted (e.g. "update user"), statusCode and body come straight from the generated
// response. Falls back to a bare status code if body isn't the expected error shape (e.g.
// an empty body, or a transport-layer failure that never reached a handler).
//
// eb.Message is server-controlled text -- the server may be compromised, misconfigured, or
// (absent a validated TLS chain) MITM'd -- and this error's .Error() text reaches the
// operator's terminal raw via main.go's fmt.Fprintln(os.Stderr, "Error:", err). Route it
// through cliout.SanitizeForTerminal, the same defense every other piece of free text
// printed by this CLI goes through, so a crafted message can't inject a terminal escape
// sequence (found by FuzzApiError, CLI-FUZZ target 2).
func apiError(action string, statusCode int, body []byte) error {
	if err := routeMissingError(action+" failed", statusCode, body); err != nil {
		return err
	}
	var eb apiErrorBody
	if err := json.Unmarshal(body, &eb); err == nil && eb.Message != "" {
		return withExitCode(statusExitCode(statusCode), fmt.Errorf("%s failed: %s (HTTP %d)%s",
			action, serverText(eb.Message), statusCode, hintFor(action, statusCode, eb)))
	}
	return withExitCode(statusExitCode(statusCode), fmt.Errorf("%s failed: HTTP %d%s",
		action, statusCode, statusHint(action, statusCode)))
}

// apiErrorWithHint is apiError for a refusal whose generic " Next step: ..." suffix is wrong or
// missing: when the server sent a message, hint (a complete " Next step: ..." suffix) replaces
// the status hint. Without a server message it is apiError unchanged.
func apiErrorWithHint(action string, statusCode int, body []byte, hint string) error {
	var eb apiErrorBody
	if err := json.Unmarshal(body, &eb); err == nil && eb.Message != "" {
		return withExitCode(statusExitCode(statusCode), fmt.Errorf("%s failed: %s (HTTP %d)%s",
			action, serverText(eb.Message), statusCode, hint))
	}
	return apiError(action, statusCode, body)
}

// redactedToken replaces the configured token in text built from a server reply.
const redactedToken = "[redacted]"

// minRedactTokenLen is the shortest token that is redacted. A token under 8 bytes (an empty
// one, or a placeholder such as "x") would match ordinary words and turn a message into
// "[redacted]" noise, so for those the text is left as it is.
const minRedactTokenLen = 8

// redactToken replaces every occurrence of token, and of the literal "Bearer <token>", in s
// with "[redacted]". A token shorter than minRedactTokenLen is not redacted (see above).
func redactToken(s, token string) string {
	if len(token) < minRedactTokenLen {
		return s
	}
	s = strings.ReplaceAll(s, "Bearer "+token, redactedToken)
	return strings.ReplaceAll(s, token, redactedToken)
}

// configuredToken returns the token the CLI sends: the one resolveServerAndToken returns
// (KEYORIX_TOKEN, KEYORIX_TOKEN_FILE or the credentials file), or "" when none is
// configured or it cannot be read.
func configuredToken() string {
	store, err := resolveCredStore()
	if err != nil {
		return ""
	}
	_, token, err := resolveServerAndToken(store)
	if err != nil {
		return ""
	}
	return token
}

// serverText makes server-supplied free text safe to print in an error: control sequences
// are removed (cliout.SanitizeForTerminal) and the configured token is replaced by
// "[redacted]". The token is replaced both before and after sanitising: before, so the text
// never reaches the sanitiser with the token in it; after, because removing control bytes
// can join the pieces of a token a server split with them.
func serverText(msg string) string {
	return serverTextFor(msg, configuredToken())
}

// serverTextFor is serverText for a command that already holds the token it sent (doctor),
// so the redaction uses exactly that token instead of resolving it again.
//
// A token split with invisible format characters (zero-width space or joiner, soft hyphen)
// survives the sanitiser and looks unchanged on a terminal. Those characters are dropped only
// when doing so exposes the token, so ordinary text that holds them (an emoji sequence) is
// printed as the server sent it.
func serverTextFor(msg, token string) string {
	out := redactToken(cliout.SanitizeForTerminal(redactToken(msg, token)), token)
	stripped := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, out)
	if redacted := redactToken(stripped, token); redacted != stripped {
		return redacted
	}
	return out
}

// hintFor picks the " Next step: ..." suffix for a failed call: the server's own error
// code first (one fixed remedy), then the remedy for the HTTP status.
func hintFor(action string, statusCode int, eb apiErrorBody) string {
	if h := nextStepHint(eb); h != "" {
		return h
	}
	return statusHint(action, statusCode)
}

// errCodeMFAEnrollmentRequired is the "error" code the server's auth middleware
// returns (403) on every authenticated route when security.require_mfa is on and
// the caller has no MFA enrolled (server/middleware/auth.go).
const errCodeMFAEnrollmentRequired = "MFAEnrollmentRequired"

// errCodePasswordChangeRequired is the code of the same 403 when the account must
// change its password first: a one-time password (`user create --one-time-password`,
// `admin recover-admin`). Its message may also ask for MFA enrolment.
const errCodePasswordChangeRequired = "PasswordChangeRequired"

// Codes the server sends when a secret's own state refuses a value read
// (ERRMAP-1, server/http/handlers/openapi.yaml's SecretReadRefused): 403 for the
// schedule, 409 for the others.
const (
	errCodeSecretOutsideSchedule   = "SecretAccessOutsideSchedule"
	errCodeSecretExpired           = "SecretExpired"
	errCodeSecretSuspended         = "SecretSuspended"
	errCodeSecretMaxReadsExhausted = "SecretMaxReadsExhausted"
)

// errCodeProjectMFARequired is the code (HTTP 403) of a read of a project that requires
// MFA by a session that has not confirmed a second factor (ADR-037,
// middleware.projectMFARequiredResponse). A list that returns a row of such a project
// answers it too (MFA-LIST-REST-1).
const errCodeProjectMFARequired = "ProjectMFARequired"

// errCodeSuspendAuditUnavailable is the code (HTTP 500) of a suspend that asked to clear
// synced copies and was refused because the audit log cannot record it
// (core.SuspendAuditUnavailableCode). The refused secret(s) were left unchanged.
const errCodeSuspendAuditUnavailable = "SuspendAuditUnavailable"

// nextStepHint returns a " Next step: ..." suffix for server error codes that
// have one fixed remedy, or "". MFA enrolment: without it a fresh admin logs in
// successfully and then every command fails (#2937). The secret read refusals:
// each names the command that lifts it (run by someone allowed to).
func nextStepHint(eb apiErrorBody) string {
	switch eb.Error {
	case errCodeMFAEnrollmentRequired:
		return " Next step: this server requires multi-factor authentication. " +
			"Enrol MFA with `keyorix mfa enroll`, then `keyorix mfa activate`, " +
			"then log in again with `keyorix login` (it prompts for the code)."
	case errCodePasswordChangeRequired:
		return " Next step: set your own password with `keyorix change-password`; " +
			"if the message above also asks for a second factor, enrol it with `keyorix mfa enroll`, then `keyorix mfa activate`."
	case errCodeProjectMFARequired:
		return " Next step: confirm your second factor for this session with `keyorix mfa stepup` " +
			"(an authenticator code; a recovery code does not count), then run the command again. " +
			"If you have no second factor, enrol one with `keyorix mfa enroll`, then `keyorix mfa activate`."
	case errCodeSecretOutsideSchedule:
		return " Next step: read it inside its access window " +
			"(`keyorix secret get-schedule <secret-id>` shows it)."
	case errCodeSecretExpired:
		return " Next step: someone with secrets.write can extend the expiration " +
			"(`keyorix secret update --id <secret-id> --expires <RFC3339>` or `--clear-expiration`)."
	case errCodeSecretSuspended:
		return " Next step: someone with secrets.write can resume it " +
			"(`keyorix secret resume --id <secret-id>`)."
	case errCodeSecretMaxReadsExhausted:
		return " Next step: someone with secrets.write can raise the limit " +
			"(`keyorix secret update --id <secret-id> --max-reads <n>`, n above the reads already made)."
	case errCodeSuspendAuditUnavailable:
		return " Next step: to cut access now, run the same suspend again without `--clear-synced-copies` " +
			"(a plain suspend is not blocked by the audit log); clear the synced copies once the audit log is back."
	}
	return ""
}

// routeMissingError is the error for an answer that says the server has no route for the
// request (apiclient.RouteMissing): the server does not know this command, and which side
// to update. The exit code is the one the status always had (5 for 404, 1 for 405), so
// scripts see no change; only the text stops reading as "not found". nil for any other
// answer.
func routeMissingError(what string, statusCode int, body []byte) error {
	if !apiclient.RouteMissing(statusCode, body) {
		return nil
	}
	return withExitCode(statusExitCode(statusCode), fmt.Errorf(
		"%s: the server does not know this command (it has no route for the request, HTTP %d). "+
			"Next step: %s (`keyorix status` shows both versions)",
		what, statusCode, apiclient.RouteMissingAdvice()))
}

// httpStatusError is the failure path for a non-2xx response where the caller
// has its own wording: "<what>: <server message> (HTTP <code>)", falling back to
// "<what>: HTTP <code>" when the body carries no message. Every CLI command uses
// this (or apiError) so a 403/409 always says why (#2937, #2938). what is a
// phrase such as "failed to create secret".
func httpStatusError(what string, statusCode int, body []byte) error {
	if err := routeMissingError(what, statusCode, body); err != nil {
		return err
	}
	var eb apiErrorBody
	if err := json.Unmarshal(body, &eb); err == nil && eb.Message != "" {
		return withExitCode(statusExitCode(statusCode), fmt.Errorf("%s: %s (HTTP %d)%s",
			what, serverText(eb.Message), statusCode, hintFor(what, statusCode, eb)))
	}
	return withExitCode(statusExitCode(statusCode), fmt.Errorf("%s: HTTP %d%s", what, statusCode, statusHint(what, statusCode)))
}
