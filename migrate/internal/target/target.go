// Package target defines the narrow surface keyorix-migrate needs against a Keyorix server,
// and a real implementation over the generated apiclient. Kept as an interface (API) so
// internal/plan can be unit-tested against a fake without a live server — the CI integration
// test (docs/design-keyorix-migrate.md's "Testing" section) then exercises the real
// implementation end-to-end.
package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/keyorixhq/keyorix/migrate/internal/apiclient"
	"github.com/keyorixhq/keyorix/migrate/internal/migrateversion"
)

// clientOriginHeader mirrors internal/core.ClientOriginHeader (module boundary — migrate cannot
// import it). The server records its value on the write's audit event as a labelled,
// client-asserted note, so a migrated secret is distinguishable from a hand-created one in the
// audit trail (#2545). It carries this tool's name/version and the source LOCATOR — never a
// value.
const clientOriginHeader = "X-Keyorix-Client-Origin"

type sourceOriginKey struct{}

// WithSourceOrigin tags ctx with the human-readable source locator (plan.Entry.Path, e.g.
// "vault:secret/team-a/db#password") of the item a Create/UpdateValue call is writing.
func WithSourceOrigin(ctx context.Context, path string) context.Context {
	return context.WithValue(ctx, sourceOriginKey{}, path)
}

// SourceOrigin returns the locator WithSourceOrigin attached, or "".
func SourceOrigin(ctx context.Context) string {
	s, _ := ctx.Value(sourceOriginKey{}).(string)
	return s
}

// originEditor sets clientOriginHeader for a write. Control characters are dropped: Go's HTTP
// client refuses a header value containing them, which would otherwise turn an odd Vault key
// name into a failed write.
func originEditor(ctx context.Context) apiclient.RequestEditorFn {
	return func(_ context.Context, req *http.Request) error {
		v := "keyorix-migrate/" + migrateversion.Version
		if src := SourceOrigin(ctx); src != "" {
			v += " source=" + src
		}
		req.Header.Set(clientOriginHeader, strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, v))
		return nil
	}
}

// patTokenPrefixLen mirrors internal/core/pat.go's `raw[:len(patPrefix)+6]` (patPrefix =
// "kx_pat_", so 7+6 = 13) -- used by Preflight to identify which of the account's own PATs
// the operator handed this tool. migrate cannot import internal/core (module boundary,
// docs/design-keyorix-migrate.md), so this is duplicated rather than imported; a future change
// to that prefix scheme only makes Preflight fail to identify the token (which it already
// handles by skipping the scope/expiry checks, never by treating identification failure as
// invalidity — see Preflight's doc comment), not silently accept a bad one.
const patTokenPrefixLen = len("kx_pat_") + 6

// API is every operation keyorix-migrate needs against a Keyorix server, scoped to one
// project/environment (set when the implementation is constructed).
type API interface {
	// LookupByName returns the secret ID for name, or found=false if none exists.
	LookupByName(ctx context.Context, name string) (id int, found bool, err error)
	// Metadata returns the metadata map stored on secret id (never the value).
	Metadata(ctx context.Context, id int) (map[string]string, error)
	// Value returns the decrypted value of secret id. Callers must never log or print it
	// outside a value comparison — see docs/design-keyorix-migrate.md's "Never log, print,
	// or report a secret value".
	Value(ctx context.Context, id int) (string, error)
	// Create creates a new secret and returns its ID.
	Create(ctx context.Context, name, value string, metadata map[string]string) (id int, err error)
	// UpdateValue overwrites the value of an existing secret.
	UpdateValue(ctx context.Context, id int, value string) error
}

// Client implements API over the generated apiclient, scoped to one project/environment.
type Client struct {
	api           *apiclient.ClientWithResponses
	projectID     int
	environmentID int
}

// New builds a Client bound to one project/environment — every keyorix-migrate run targets
// exactly one (docs/design-keyorix-migrate.md: "--project"/"--environment" required flags).
func New(api *apiclient.ClientWithResponses, projectID, environmentID int) *Client {
	return &Client{api: api, projectID: projectID, environmentID: environmentID}
}

func (c *Client) LookupByName(ctx context.Context, name string) (int, bool, error) {
	resp, err := c.api.GetSecretByNameWithResponse(ctx, &apiclient.GetSecretByNameParams{
		Name:          name,
		ProjectId:     c.projectID,
		EnvironmentId: c.environmentID,
	})
	if err != nil {
		return 0, false, fmt.Errorf("look up secret %q: %w", name, err)
	}
	if resp.StatusCode() == http.StatusNotFound {
		return 0, false, nil
	}
	if resp.JSON200 == nil || resp.JSON200.Data == nil || resp.JSON200.Data.Id == nil {
		return 0, false, apiErr("look up secret", resp.StatusCode(), resp.Body)
	}
	return *resp.JSON200.Data.Id, true, nil
}

// secretNodeMetadata decodes just the "metadata" field off a raw secret-node JSON body — the
// generated Secret/SecretGetResult response types don't expose it (a documented schema gap,
// see docs/design-keyorix-migrate.md's "Generated API client" section), but the real handler
// (secretNodeWire, server/http/handlers/secrets_wire.go) does carry it on the wire, snake_case.
type secretNodeMetadata struct {
	Metadata map[string]string `json:"metadata"`
}

func (c *Client) Metadata(ctx context.Context, id int) (map[string]string, error) {
	resp, err := c.api.GetSecretWithResponse(ctx, id, &apiclient.GetSecretParams{})
	if err != nil {
		return nil, fmt.Errorf("get secret %d metadata: %w", id, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, apiErr("get secret metadata", resp.StatusCode(), resp.Body)
	}
	var env struct {
		Data secretNodeMetadata `json:"data"`
	}
	if err := json.Unmarshal(resp.Body, &env); err != nil {
		return nil, fmt.Errorf("decode secret %d metadata: %w", id, err)
	}
	return env.Data.Metadata, nil
}

func (c *Client) Value(ctx context.Context, id int) (string, error) {
	includeValue := true
	resp, err := c.api.GetSecretWithResponse(ctx, id, &apiclient.GetSecretParams{IncludeValue: &includeValue})
	if err != nil {
		return "", fmt.Errorf("get secret %d value: %w", id, err)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil || resp.JSON200.Data == nil || resp.JSON200.Data.Value == nil {
		return "", apiErr("get secret value", resp.StatusCode(), resp.Body)
	}
	return *resp.JSON200.Data.Value, nil
}

func (c *Client) Create(ctx context.Context, name, value string, metadata map[string]string) (int, error) {
	body := apiclient.CreateSecretJSONRequestBody{
		Name:          name,
		Value:         value,
		Type:          "generic",
		ProjectId:     &c.projectID,
		EnvironmentId: c.environmentID,
	}
	if len(metadata) > 0 {
		body.Metadata = &metadata
	}
	resp, err := c.api.CreateSecretWithResponse(ctx, body, originEditor(ctx))
	if err != nil {
		return 0, fmt.Errorf("create secret %q: %w", name, err)
	}
	if resp.StatusCode() == http.StatusRequestEntityTooLarge {
		return 0, valueTooLarge(len(value), resp.Body)
	}
	if resp.JSON201 == nil || resp.JSON201.Data == nil || resp.JSON201.Data.Id == nil {
		return 0, apiErr("create secret", resp.StatusCode(), resp.Body)
	}
	return *resp.JSON201.Data.Id, nil
}

func (c *Client) UpdateValue(ctx context.Context, id int, value string) error {
	resp, err := c.api.UpdateSecretWithResponse(ctx, id, apiclient.UpdateSecretJSONRequestBody{Value: &value}, originEditor(ctx))
	if err != nil {
		return fmt.Errorf("update secret %d: %w", id, err)
	}
	if resp.StatusCode() == http.StatusRequestEntityTooLarge {
		return valueTooLarge(len(value), resp.Body)
	}
	if resp.StatusCode() != http.StatusOK {
		return apiErr("update secret", resp.StatusCode(), resp.Body)
	}
	return nil
}

// Preflight verifies rawToken before any Vault traffic or Keyorix write happens: that it
// authenticates, is not revoked, does not expire within the next hour, and — when the token
// itself declares a scope — is scoped to write in this Client's project/environment. Andrei's
// 2026-09-25 decision (docs/design-keyorix-migrate.md's "Pre-flight check"): run this before
// printing the dry-run plan AND before --apply, not just before --apply, so a bad token fails
// before any Vault data is even read.
//
// A token this tool cannot identify among the account's own PAT list (a different auth
// mechanism, e.g. a machine token, or a token whose prefix scheme has since changed) skips the
// scope/expiry checks — ListPATs itself already proves the token authenticates at all, so an
// identification miss is not evidence of invalidity; it only means this tool can't say
// anything more specific. This function never fails a token BECAUSE it couldn't be identified.
func (c *Client) Preflight(ctx context.Context, rawToken string) error {
	resp, err := c.api.ListPATsWithResponse(ctx)
	if err != nil {
		return fmt.Errorf("preflight: contact Keyorix: %w", err)
	}
	if resp.StatusCode() == http.StatusUnauthorized {
		return fmt.Errorf("preflight: token is invalid or revoked")
	}
	if resp.JSON200 == nil || resp.JSON200.Data == nil {
		return apiErr("preflight: list tokens", resp.StatusCode(), resp.Body)
	}

	prefix := rawToken
	if len(rawToken) > patTokenPrefixLen {
		prefix = rawToken[:patTokenPrefixLen]
	}
	var mine *apiclient.PATToken
	for i := range *resp.JSON200.Data {
		t := &(*resp.JSON200.Data)[i]
		if t.TokenPrefix != nil && *t.TokenPrefix == prefix {
			mine = t
			break
		}
	}
	if mine == nil {
		return nil
	}

	name := "token"
	if mine.Name != nil {
		name = fmt.Sprintf("token %q", *mine.Name)
	}
	if mine.Revoked != nil && *mine.Revoked {
		return fmt.Errorf("preflight: %s is revoked", name)
	}
	if mine.ExpiresAt != nil {
		remaining := time.Until(*mine.ExpiresAt)
		if remaining <= 0 {
			return fmt.Errorf("preflight: %s expired at %s", name, mine.ExpiresAt.Format(time.RFC3339))
		}
		if remaining < time.Hour {
			return fmt.Errorf("preflight: %s expires in %s (at %s) — too close to safely run a migration; create a longer-lived token first", name, remaining.Round(time.Minute), mine.ExpiresAt.Format(time.RFC3339))
		}
	}
	if mine.ProjectScope != nil && *mine.ProjectScope != 0 && *mine.ProjectScope != c.projectID {
		return fmt.Errorf("preflight: %s is scoped to project %d, not the target project %d", name, *mine.ProjectScope, c.projectID)
	}
	if mine.EnvironmentScope != nil && *mine.EnvironmentScope != 0 && *mine.EnvironmentScope != c.environmentID {
		return fmt.Errorf("preflight: %s is scoped to environment %d, not the target environment %d", name, *mine.EnvironmentScope, c.environmentID)
	}
	// Both scopes are needed: the plan looks every name up (secrets.read, dry run included) and
	// --apply writes (secrets.write). Name the one that is missing, not just "insufficient scope".
	if mine.Scopes != nil && len(*mine.Scopes) > 0 {
		for _, need := range []string{"secrets.read", "secrets.write"} {
			if !scopeAllows(*mine.Scopes, need) {
				return fmt.Errorf("preflight: %s lacks the %s scope (it has %v); create a token with secrets.read and secrets.write, or one with no scope list to inherit its owner's permissions", name, need, *mine.Scopes)
			}
		}
	}
	return nil
}

// scopeAllows reports whether scopes (ADR-042's PAT scope allowlist) authorizes the exact
// permission need. "*" and "secrets.*" are documented wildcard forms (openapi.yaml's createPAT
// operation).
func scopeAllows(scopes []string, need string) bool {
	for _, s := range scopes {
		if s == "*" || s == need || (s == "secrets.*" && strings.HasPrefix(need, "secrets.")) {
			return true
		}
	}
	return false
}

// DefaultMaxSecretSize / MaxSecretSizeHardCeiling mirror internal/core.DefaultMaxSecretSize and
// internal/config.MaxSecretSizeHardCeiling — the Keyorix server's default and absolute maximum
// secret VALUE size in bytes (secrets.limits.max_secret_size). migrate cannot import either
// package (module boundary, docs/design-keyorix-migrate.md), so they are duplicated here and
// pinned to the server's source by TestSizeLimitsMatchServer. No API exposes the target's
// configured limit, so the plan can only use these two bounds: above the ceiling no server
// configuration can accept the value; above the default, only a server whose limit was raised.
// The server stays authoritative either way — its 413 is classified by ValueTooLargeError.
const (
	DefaultMaxSecretSize     = 65536
	MaxSecretSizeHardCeiling = 1 << 20
)

// ValueTooLargeError is returned by Create/UpdateValue when the Keyorix server rejects a value
// as exceeding its configured secrets.limits.max_secret_size (HTTP 413) — a distinct failure
// class from a transient or auth error, needing a different remediation (raise the target's
// limit, or split the value), so callers can tell it apart via errors.As (#2544).
type ValueTooLargeError struct {
	Size          int    // bytes in the rejected value
	ServerMessage string // the server's own structured message (names the configured limit); may be empty
}

func (e *ValueTooLargeError) Error() string {
	msg := fmt.Sprintf("value is %d bytes, which exceeds the target Keyorix server's max_secret_size", e.Size)
	if e.ServerMessage != "" {
		msg += " (server: " + e.ServerMessage + ")"
	}
	return msg + fmt.Sprintf(" — raise secrets.limits.max_secret_size on the server (hard ceiling %d bytes) or split the value", MaxSecretSizeHardCeiling)
}

// IsValueTooLarge reports whether err is (or wraps) a ValueTooLargeError.
func IsValueTooLarge(err error) bool {
	var e *ValueTooLargeError
	return errors.As(err, &e)
}

// valueTooLarge builds a ValueTooLargeError from a 413 body, keeping only the structured
// "message" field (same rule as apiErr: never interpolate a raw body).
func valueTooLarge(size int, body []byte) error {
	var eb apiErrorBody
	_ = json.Unmarshal(body, &eb)
	return &ValueTooLargeError{Size: size, ServerMessage: eb.Message}
}

type apiErrorBody struct {
	Message string `json:"message"`
}

// apiErr builds a readable error from a non-2xx response body. Deliberately does not
// interpolate resp.Body verbatim into the error — only the structured "message" field, so an
// unexpected response shape (which could, in principle, echo request content back) never
// reaches an error string that this tool's report then surfaces (docs/design-keyorix-migrate.md's
// "Never log, print, or report a secret value").
func apiErr(action string, statusCode int, body []byte) error {
	var eb apiErrorBody
	if err := json.Unmarshal(body, &eb); err == nil && eb.Message != "" {
		return fmt.Errorf("%s failed: %s (HTTP %d)", action, eb.Message, statusCode)
	}
	return fmt.Errorf("%s failed: HTTP %d", action, statusCode)
}
