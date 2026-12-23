// azure.go — the Azure AD application rotation executor (ADR-047), a GENERATE-upstream
// backend: it rotates an app registration's client secret by minting a fresh secret via
// Microsoft Graph (addPassword) and removing the app's prior secrets, then returns the
// new client secret for Keyorix to store. Credentials come from the ambient Azure
// identity chain (DefaultAzureCredential), never from Keyorix config. The Graph calls go
// over net/http (no Graph SDK dependency), authenticated with a bearer token obtained
// through the azureTokenSource seam below.
//
// This file has NO build tag and always compiles — including in a noazure build —
// because internal/rotation/azure_fuzz_test.go (owned by another active track; not to
// be edited here) references AzureAppSecretExecutor directly and must keep compiling
// under every tag combination. Dropping the actual Azure SDK from a noazure build (ADR-109
// step 6) is achieved one level down: azureTokenSource is this package's own minimal
// interface (not azure-sdk-for-go's azcore.TokenCredential), so this file never imports
// azure-sdk-for-go. The real, azidentity-backed token source lives in azure_sdk.go
// (//go:build !noazure), which is the only place that SDK is imported; azure_noazure.go
// (//go:build noazure) supplies a stub that errors instead, and registers nothing, so a
// noazure build's `go list -deps` carries no azure-sdk-for-go package, and
// rotation.LookupCloudExecutor("azure-app") reports not-found (fail-closed) in that build.
package rotation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/keyorixhq/keyorix/internal/netutil"
	"github.com/keyorixhq/keyorix/internal/rotation/quote"
)

const (
	azureGraphBase   = "https://graph.microsoft.com/v1.0"
	azureGraphScope  = "https://graph.microsoft.com/.default"
	azureHTTPTimeout = 30 * time.Second
	// azureRollbackTimeout bounds the removal of a newly added secret after its store failed,
	// and the lookup and removal of a secret whose addPassword reply was unreadable.
	azureRollbackTimeout = 30 * time.Second
	// azureAttemptNamePrefix starts the displayName of every secret this executor adds; the
	// rest is a per-attempt random nonce (azureAttemptDisplayName).
	azureAttemptNamePrefix = "keyorix-rotated-"
)

// maxGraphResponseBytes caps how much of a Microsoft Graph API response body
// this client will read into memory before decoding. azureGraphClient.do is a
// shared helper for every Graph call this executor makes (list password key
// IDs, add/remove a password credential) — all normally small objects/lists —
// but the cap is kept generous rather than tuned per call site, bounding a
// misbehaving or compromised Graph response from exhausting client memory via
// an unbounded json.Decode of resp.Body.
const maxGraphResponseBytes = 5 << 20 // 5MB

// azureGraphAPI is the high-level slice of Microsoft Graph the executor uses — an
// interface seam so the HTTP/SDK details stay contained and tests inject a fake. appID
// is the application's object id.
type azureGraphAPI interface {
	ListPasswordKeyIDs(ctx context.Context, appID string) ([]string, error)
	// FindPasswordKeyIDs lists the keyIds of the app's secrets whose displayName equals
	// displayName exactly (issue #5919: find the secret of an attempt whose reply was lost).
	FindPasswordKeyIDs(ctx context.Context, appID, displayName string) ([]string, error)
	// AddPassword adds a secret named displayName and returns its keyId (empty if the reply
	// carried none) with its text; the keyId is what a rollback after a failed store removes.
	AddPassword(ctx context.Context, appID, displayName string) (keyID, secretText string, err error)
	RemovePassword(ctx context.Context, appID, keyID string) error
}

// AzureAppSecretExecutor rotates an Azure AD application's client secret. The stored
// value is the new secret text.
type AzureAppSecretExecutor struct {
	name        string
	allowedRefs []string
	newClient   func(ctx context.Context) (azureGraphAPI, error)
}

// NewAzureAppSecretExecutor builds an Azure app-secret rotation executor. allowedRefs
// restricts which application object ids it may rotate (prefix allowlist) — required
// (fail-closed).
func NewAzureAppSecretExecutor(name string, allowedRefs []string) *AzureAppSecretExecutor {
	return &AzureAppSecretExecutor{name: name, allowedRefs: allowedRefs}
}

func (e *AzureAppSecretExecutor) Name() string { return e.name }
func (e *AzureAppSecretExecutor) Type() string { return "azure-app" }

// CheckRef applies the GUID and allowed_refs gate GenerateUpstream applies, without calling Graph (ports.RotationRefChecker).
func (e *AzureAppSecretExecutor) CheckRef(ref string) error {
	return quote.ValidateAzureRef(e.name, ref, e.allowedRefs)
}

// Rotate is not the path for a generate-upstream backend: the secret is minted by Azure.
func (e *AzureAppSecretExecutor) Rotate(_ context.Context, _, _ string) error {
	return fmt.Errorf("azure-app: backend mints the new secret upstream; use GenerateUpstream")
}

func (e *AzureAppSecretExecutor) client(ctx context.Context) (azureGraphAPI, error) {
	if e.newClient != nil {
		return e.newClient(ctx)
	}
	if newAzureTokenSource == nil {
		return nil, fmt.Errorf("azure-app: no token source registered for this build (internal error)")
	}
	ts, err := newAzureTokenSource()
	if err != nil {
		return nil, fmt.Errorf("azure-app: %w", err)
	}
	return &azureGraphClient{tokenSource: ts, http: azureGraphHTTPClient()}, nil
}

// azureGraphHTTPClient builds the hardened HTTP client every Graph call goes
// through, matching the rest of the repo's outbound clients instead of a bare
// http.Client. Two defence-in-depth controls (the Graph host is the hard-coded
// constant azureGraphBase, so neither closes an attacker-influenced-host SSRF —
// they bound what a compromised or MITM'd upstream Graph response can do):
//
//   - CheckRedirect refuses every redirect. None of the single-object Graph
//     calls this executor makes (list password key IDs, add/remove a password
//     credential) has any legitimate reason to redirect, so a 30x from a
//     compromised or man-in-the-middled upstream must not bounce the
//     bearer-token-bearing request to another host (the stdlib default follows
//     up to 10 redirects to any host). Matches connect/notary/operator's
//     refuse-all-redirects policy.
//   - The transport dials through a netutil.Dialer that refuses link-local
//     targets (IsLinkLocal, including cloud IMDS 169.254.169.254) on every dial:
//     Graph is a public endpoint, so link-local egress from this client is never
//     legitimate, and resolving-and-validating per dial also closes DNS
//     rebinding of the Graph hostname. IsLinkLocal (not IsPrivateOrLinkLocal) is
//     the right tier here — same as connect/oidcverify.
//
// The transport is a clone of http.DefaultTransport (what the bare http.Client
// used before), so HTTPS_PROXY/NO_PROXY, HTTP/2 and the TLS-handshake and idle
// timeouts are kept; only DialContext is replaced. With a proxy configured the
// guarded dial is the dial to the proxy, so a proxy on an RFC-1918 address
// keeps working and a proxy on a link-local address is refused.
func azureGraphHTTPClient() *http.Client {
	guard := netutil.Dialer{Disallow: netutil.IsLinkLocal}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = guard.DialContext
	return &http.Client{
		Timeout:       azureHTTPTimeout,
		CheckRedirect: refuseAzureGraphRedirect,
		Transport:     transport,
	}
}

// refuseAzureGraphRedirect refuses any redirect the Graph client receives. A
// custom CheckRedirect fully replaces net/http's default (follow up to 10, any
// host), so this is what keeps a bearer-token-bearing Graph request from being
// bounced to an attacker-controlled host by a 30x response.
func refuseAzureGraphRedirect(req *http.Request, via []*http.Request) error {
	return fmt.Errorf("azure-app: refusing redirect to %q", netutil.RedactURLHost(req.URL.String()))
}

// GenerateUpstream rotates application `ref` (its object id): mint a fresh client secret
// and delete the app's prior secrets, returning the new secret text.
func (e *AzureAppSecretExecutor) GenerateUpstream(ctx context.Context, ref string) (string, error) {
	return e.generate(ctx, ref, nil)
}

// GenerateUpstreamCommit is GenerateUpstream with the order #5617 requires: the new secret is
// handed to commit (core stores it) BEFORE any prior secret is removed. A commit error removes
// only the secret added in this call and returns the commit error wrapped; the prior secrets
// are untouched. After a nil commit the prior secrets are removed, a failure there is a
// *PartialRotationError whose Value is already stored. Azure has no at-cap eviction: at Graph's
// cap addPassword is refused and nothing is removed or committed (INV-ROTATION-cloud-delete-ordering).
func (e *AzureAppSecretExecutor) GenerateUpstreamCommit(ctx context.Context, ref string, commit func(string) error) error {
	if commit == nil {
		return fmt.Errorf("azure-app: GenerateUpstreamCommit requires a commit callback")
	}
	_, err := e.generate(ctx, ref, commit)
	return err
}

// generate is the shared body. commit == nil is the legacy order (remove priors, return the
// value for the caller to store); otherwise the value goes to commit before any prior removal.
func (e *AzureAppSecretExecutor) generate(ctx context.Context, ref string, commit func(string) error) (string, error) {
	// ref is interpolated into the Graph URL path; an app object id is a GUID, so accept
	// only the bare 8-4-4-4-12 hex GUID shape. Without this, a crafted ref that begins
	// with an allowed prefix (e.g. "<allowed-guid>/../<victim-guid>") could path-traverse
	// to a different application and defeat allowed_refs. This is layer TWO of defense in
	// depth: layer ONE is core.validateRotationRef (internal/core/rotation_executor.go),
	// which rejects the "/?#%" class (plus SQL metacharacters and control characters) at
	// configuration time, before the ref is ever persisted, but does not enforce the GUID
	// shape: a non-GUID ref that passes it is refused here, at the first rotation. Keep
	// both — this check must not be removed just because the earlier layer also covers part of it.
	//
	// quote.ValidateAzureRef (internal/rotation/quote) holds this validation — moved there
	// so it can be fuzzed cheaply as a pure leaf-package function (FuzzAzureRefValidation)
	// — while GenerateUpstream itself stays here because it also performs real Graph I/O.
	if err := quote.ValidateAzureRef(e.name, ref, e.allowedRefs); err != nil {
		return "", err
	}
	cl, err := e.client(ctx)
	if err != nil {
		return "", err
	}

	prior, err := cl.ListPasswordKeyIDs(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("azure-app: list secrets for %q: %w", ref, err)
	}
	displayName, err := azureAttemptDisplayName()
	if err != nil {
		return "", err
	}
	newKeyID, secret, err := cl.AddPassword(ctx, ref, displayName)
	if err == nil && secret == "" {
		err = errors.New("returned no secret text")
	}
	if err != nil {
		// Graph may have added the secret although its reply was lost (issue #5919). A 4xx is
		// a refusal (nothing was added); anything else may have added it, so remove the
		// secret carrying this attempt's name, and nothing else.
		if azureGraphRefused(err) {
			return "", fmt.Errorf("azure-app: add secret for %q: %w", ref, err)
		}
		return "", removeUnreadableAzureSecret(ctx, cl, ref, displayName, err)
	}
	// INV-ROTATION-commit-before-delete: store the new secret first. If that fails the prior
	// secrets stay (the operator keeps the working credential) and only the secret added here
	// is removed; if even that removal fails, name its keyId in the error (never the secret
	// text). The rollback ignores ctx cancellation: a store that failed because ctx was
	// cancelled must still remove the secret it would otherwise orphan.
	if commit != nil {
		if cerr := commit(secret); cerr != nil {
			return "", rollbackNewAzureSecret(ctx, cl, ref, newKeyID, cerr)
		}
	}
	// Remove the prior secrets so only the freshly-minted one remains. Security-critical
	// (rotation must INVALIDATE the old, possibly compromised secret), so a delete
	// failure must not be swallowed and reported as success. Attempt every removal; if
	// any survived, return a PartialRotationError carrying the new secret — the caller
	// stores it (so it isn't lost) while recording the rotation incomplete and alerting
	// an operator to remove the leftover secret.
	var undeleted []string
	var lastErr error
	for _, kid := range prior {
		if derr := cl.RemovePassword(ctx, ref, kid); derr != nil {
			undeleted = append(undeleted, kid)
			lastErr = derr
		}
	}
	if len(undeleted) > 0 {
		return "", &PartialRotationError{
			Value: secret,
			Err: fmt.Errorf("azure-app: rotated %q but failed to delete prior secret(s) %v (the old secret is still live and must be removed manually): %w",
				ref, undeleted, lastErr),
			Leftover: undeleted,
		}
	}
	return secret, nil
}

// rollbackNewAzureSecret removes the secret added in this call after commit failed, on a
// context that survives the caller's cancellation, and returns the error to report: always
// wrapping cerr, and naming the keyId when the secret could not be removed.
func rollbackNewAzureSecret(ctx context.Context, cl azureGraphAPI, ref, newKeyID string, cerr error) error {
	if newKeyID == "" {
		return fmt.Errorf("azure-app: storing the new secret for %q failed and the addPassword reply carried no keyId, so the new secret could not be removed (it is live but unrecorded; delete the newest client secret of this application in Entra ID): %w", ref, cerr)
	}
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), azureRollbackTimeout)
	defer cancel()
	if derr := cl.RemovePassword(rbCtx, ref, newKeyID); derr != nil {
		return fmt.Errorf("azure-app: storing the new secret for %q failed and the new secret %s could not be removed (it is live but unrecorded; delete it in Entra ID): %w: %w",
			ref, newKeyID, derr, cerr)
	}
	return fmt.Errorf("azure-app: storing the new secret for %q failed; the new secret was removed and the prior secrets were kept: %w", ref, cerr)
}

// azureAttemptDisplayName returns the displayName of the secret one rotation attempt adds:
// azureAttemptNamePrefix and 16 random hex digits. Only this attempt knows the nonce, so a
// lookup by the name finds this attempt's secret and never a concurrent attempt's (another
// replica, another backend on the same app) or one an operator added.
func azureAttemptDisplayName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("azure-app: generate secret name nonce: %w", err)
	}
	return azureAttemptNamePrefix + hex.EncodeToString(b[:]), nil
}

// removeUnreadableAzureSecret runs after an addPassword whose reply was unreadable (transport
// error, unparseable body, 5xx, caller cancelled, or no secret text): it lists the app's
// secrets and removes those named displayName, on a context that survives the caller's
// cancellation. Nothing is committed and no prior secret is touched. The returned error
// always wraps addErr and says what happened to the secret; it carries the displayName and
// keyIds, never secret text (the text never reached us).
func removeUnreadableAzureSecret(ctx context.Context, cl azureGraphAPI, ref, displayName string, addErr error) error {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), azureRollbackTimeout)
	defer cancel()
	ids, lerr := cl.FindPasswordKeyIDs(rbCtx, ref, displayName)
	if lerr != nil {
		return fmt.Errorf("azure-app: add secret for %q: %w; listing the secrets to find one this attempt may have added also failed (if a client secret named %s exists in Entra ID it is live but unrecorded; delete it): %w",
			ref, addErr, displayName, lerr)
	}
	if len(ids) == 0 {
		return fmt.Errorf("azure-app: add secret for %q: %w (no client secret named %s is listed, so nothing was removed; if one appears later it is unrecorded, delete it in Entra ID)",
			ref, addErr, displayName)
	}
	var left []string
	var lastErr error
	for _, id := range ids {
		if derr := cl.RemovePassword(rbCtx, ref, id); derr != nil {
			left = append(left, id)
			lastErr = derr
		}
	}
	if len(left) > 0 {
		return fmt.Errorf("azure-app: add secret for %q: %w; the secret this attempt added (%s, keyId %v) could not be removed (it is live but unrecorded; delete it in Entra ID): %w",
			ref, addErr, displayName, left, lastErr)
	}
	return fmt.Errorf("azure-app: add secret for %q: %w; the secret this attempt added (keyId %v) was removed and the prior secrets were kept",
		ref, addErr, ids)
}

// azureGraphStatusError is a Graph reply with a non-2xx status.
type azureGraphStatusError struct {
	method string
	status int
}

func (e *azureGraphStatusError) Error() string {
	return fmt.Sprintf("graph %s returned %d", e.method, e.status)
}

// azureGraphRefused reports whether err is a 4xx Graph reply: the request was refused and
// nothing was added. A 5xx, a transport error or an unreadable body leave that open.
func azureGraphRefused(err error) bool {
	var se *azureGraphStatusError
	return errors.As(err, &se) && se.status >= 400 && se.status < 500
}

// azureTokenSource mints a bearer token scoped for Microsoft Graph. This is this
// package's own seam over the real Azure identity SDK — see azure.go's doc comment for
// why it exists instead of using azure-sdk-for-go's azcore.TokenCredential directly.
// newAzureTokenSource is set by exactly one of azure_sdk.go (!noazure, the real
// azidentity-backed source) or azure_noazure.go (noazure, an always-erroring stub) —
// whichever the build tag selects — so it is never nil.
type azureTokenSource interface {
	Token(ctx context.Context) (string, error)
}

var newAzureTokenSource func() (azureTokenSource, error)

// azureGraphClient calls Microsoft Graph over net/http with a bearer token from
// tokenSource.
type azureGraphClient struct {
	tokenSource azureTokenSource
	http        *http.Client
}

func (c *azureGraphClient) token(ctx context.Context) (string, error) {
	tok, err := c.tokenSource.Token(ctx)
	if err != nil {
		return "", fmt.Errorf("acquire graph token: %w", err)
	}
	return tok, nil
}

// do issues an authenticated Graph request and decodes a JSON response into out (out may
// be nil for no-content responses).
func (c *azureGraphClient) do(ctx context.Context, method, url string, body, out any) error {
	tok, err := c.token(ctx)
	if err != nil {
		return err
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("graph %s: %w", method, netutil.SafeTransportError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// The response body is server-controlled and is not echoed (KFZ-2026-191): the
		// status code is what an operator needs, and the Graph error text can be read
		// from the tenant's own audit log.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
		return &azureGraphStatusError{method: method, status: resp.StatusCode}
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxGraphResponseBytes)).Decode(out); err != nil {
			return fmt.Errorf("graph %s: %s", method, netutil.TextMalformedJSON)
		}
	}
	return nil
}

// azurePasswordCredential is the part of a Graph passwordCredential the executor reads.
type azurePasswordCredential struct {
	KeyID       string `json:"keyId"`
	DisplayName string `json:"displayName"`
}

func (c *azureGraphClient) ListPasswordKeyIDs(ctx context.Context, appID string) ([]string, error) {
	creds, err := c.listPasswordCredentials(ctx, appID)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(creds))
	for _, p := range creds {
		if p.KeyID != "" {
			ids = append(ids, p.KeyID)
		}
	}
	return ids, nil
}

func (c *azureGraphClient) FindPasswordKeyIDs(ctx context.Context, appID, displayName string) ([]string, error) {
	creds, err := c.listPasswordCredentials(ctx, appID)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, p := range creds {
		if p.KeyID != "" && p.DisplayName == displayName {
			ids = append(ids, p.KeyID)
		}
	}
	return ids, nil
}

func (c *azureGraphClient) listPasswordCredentials(ctx context.Context, appID string) ([]azurePasswordCredential, error) {
	// A pointer to the slice tells an absent (or null) passwordCredentials, which is not
	// an answer about the app's secrets, from an empty array, which is.
	var out struct {
		PasswordCredentials *[]azurePasswordCredential `json:"passwordCredentials"`
	}
	reqURL := fmt.Sprintf("%s/applications/%s?$select=passwordCredentials", azureGraphBase, url.PathEscape(appID))
	if err := c.do(ctx, http.MethodGet, reqURL, nil, &out); err != nil {
		return nil, err
	}
	// Graph returns passwordCredentials, an array that is [] when the app has no secrets,
	// for $select=passwordCredentials. A 200 without it cannot be told from "no secrets"
	// and would let the rotation add a secret while removing none of the old ones, so
	// fail closed (the rotation is retryable; nothing has been minted yet).
	if out.PasswordCredentials == nil {
		return nil, errors.New("graph GET: reply carries no passwordCredentials list")
	}
	return *out.PasswordCredentials, nil
}

func (c *azureGraphClient) AddPassword(ctx context.Context, appID, displayName string) (string, string, error) {
	body := map[string]any{"passwordCredential": map[string]any{"displayName": displayName}}
	var out struct {
		KeyID      string `json:"keyId"`
		SecretText string `json:"secretText"`
	}
	reqURL := fmt.Sprintf("%s/applications/%s/addPassword", azureGraphBase, url.PathEscape(appID))
	if err := c.do(ctx, http.MethodPost, reqURL, body, &out); err != nil {
		return "", "", err
	}
	return out.KeyID, out.SecretText, nil
}

func (c *azureGraphClient) RemovePassword(ctx context.Context, appID, keyID string) error {
	reqURL := fmt.Sprintf("%s/applications/%s/removePassword", azureGraphBase, url.PathEscape(appID))
	return c.do(ctx, http.MethodPost, reqURL, map[string]any{"keyId": keyID}, nil)
}
