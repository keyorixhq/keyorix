// gcpsa.go — the GCP service-account key rotation executor (ADR-047), a GENERATE-upstream
// backend: it rotates a service account's key by minting a fresh user-managed key (GCP
// generates it — Keyorix does not supply it) and deleting the account's prior
// user-managed keys, then returns the new key file (JSON) for Keyorix to store.
// Credentials come from Application Default Credentials, never from Keyorix config.
//
// A nogcp build (see gcpsa_nogcp.go, ADR-109 step 6) compiles this file out
// entirely, dropping google.golang.org/api/iam from the binary.
//
//go:build !nogcp

package rotation

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"

	"github.com/keyorixhq/keyorix/internal/connect"
)

// gcpHTTPTimeout bounds every IAM call end to end (headers and body), like azureHTTPTimeout.
// A variable only so a test can shorten it; nothing else assigns it.
var gcpHTTPTimeout = 30 * time.Second

// gcpServiceAccountMaxKeys is GCP's per-account limit on user-managed keys; free a slot
// before creating when already at the limit.
const gcpServiceAccountMaxKeys = 10

// gcpKeyAPI is the high-level slice of the IAM key API the executor uses — an interface
// seam so the SDK stays contained here and tests inject a fake. saName is the resource
// name "projects/-/serviceAccounts/<email>"; keyName is a full key resource name.
type gcpKeyAPI interface {
	ListKeys(ctx context.Context, saName string) ([]gcpServiceAccountKeyInfo, error)
	CreateKey(ctx context.Context, saName string) (keyName, privateKeyJSON string, err error)
	DeleteKey(ctx context.Context, keyName string) error
}

// gcpServiceAccountKeyInfo carries just enough per-key metadata to pick a safe eviction
// candidate (see evictableServiceAccountKey) without exposing the full iam.ServiceAccountKey
// SDK type through the gcpKeyAPI seam.
type gcpServiceAccountKeyInfo struct {
	Name           string
	Disabled       bool
	ValidAfterTime string // RFC3339; GCP's closest equivalent to AWS IAM's CreateDate
}

// GCPServiceAccountKeyExecutor rotates a GCP service account's user-managed key. The
// stored value is the new key file as JSON.
type GCPServiceAccountKeyExecutor struct {
	name        string
	allowedRefs []string
	newClient   func(ctx context.Context) (gcpKeyAPI, error)
	// test is the zero value in production; see gcpTestEndpoint.
	test gcpTestEndpoint
}

// NewGCPServiceAccountKeyExecutor builds a GCP service-account key rotation executor.
// allowedRefs restricts which service-account emails it may rotate (prefix allowlist) —
// required (fail-closed).
func NewGCPServiceAccountKeyExecutor(name string, allowedRefs []string) *GCPServiceAccountKeyExecutor {
	return &GCPServiceAccountKeyExecutor{name: name, allowedRefs: allowedRefs}
}

func (e *GCPServiceAccountKeyExecutor) Name() string { return e.name }
func (e *GCPServiceAccountKeyExecutor) Type() string { return "gcp-service-account" }

// CheckRef applies the allowed_refs gate GenerateUpstream applies, without calling GCP (ports.RotationRefChecker).
func (e *GCPServiceAccountKeyExecutor) CheckRef(ref string) error {
	return checkRefAllowed("gcp-service-account", "account", e.name, e.allowedRefs, ref)
}

// Rotate is not the path for a generate-upstream backend: the key is minted by GCP.
func (e *GCPServiceAccountKeyExecutor) Rotate(_ context.Context, _, _ string) error {
	return fmt.Errorf("gcp-service-account: backend mints the new key upstream; use GenerateUpstream")
}

func (e *GCPServiceAccountKeyExecutor) client(ctx context.Context) (gcpKeyAPI, error) {
	if e.newClient != nil {
		return e.newClient(ctx)
	}
	svc, err := newGCPIAMService(ctx, connect.HardenedTransport(), e.test)
	if err != nil {
		return nil, fmt.Errorf("gcp-service-account: new client: %w", err)
	}
	return &gcpIAMClient{svc: svc}, nil
}

// newGCPIAMService builds the IAM service over base (issue #5821): a client with a timeout
// and no redirects, over the connect package's hardened transport (post-decompression
// response cap, link-local-refusing dialer) instead of the SDK default.
//
// option.WithHTTPClient would REPLACE the SDK's authenticated transport, so the client is
// not handed over as-is: htransport.NewTransport layers the Application Default Credentials
// (OAuth2 bearer token, user agent, quota project) on top of base, and that authenticated
// transport is what the http.Client carries. The credential lookup and token refresh keep
// using their own HTTP client (the metadata server, the OAuth2 token endpoint); only the
// IAM API calls go through base.
func newGCPIAMService(ctx context.Context, base http.RoundTripper, test gcpTestEndpoint) (*iam.Service, error) {
	authOpts := []option.ClientOption{option.WithScopes(iam.CloudPlatformScope)}
	svcOpts := []option.ClientOption{}
	if test.tokenSource != nil {
		authOpts = append(authOpts, option.WithTokenSource(test.tokenSource))
	}
	if test.noAuth {
		authOpts = append(authOpts, option.WithoutAuthentication())
	}
	if test.endpoint != "" {
		svcOpts = append(svcOpts, option.WithEndpoint(test.endpoint))
	}
	authed, err := htransport.NewTransport(ctx, base, authOpts...)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Transport: authed, Timeout: gcpHTTPTimeout, CheckRedirect: connect.RefuseRedirect}
	return iam.NewService(ctx, append(svcOpts, option.WithHTTPClient(hc))...)
}

// gcpTestEndpoint is the zero value in production. Tests set it to aim the real client at an
// httptest IAM endpoint with a fixed token source; the transport stays the hardened one.
type gcpTestEndpoint struct {
	endpoint    string
	tokenSource oauth2.TokenSource
	noAuth      bool // the hostile-fuzz harness has no credentials to attach
}

// isServiceAccountEmail reports whether ref has the shape of a GCP service-account
// email: one "@", a local part of [A-Za-z0-9._-], and a domain of non-empty
// [A-Za-z0-9-] labels ending in ".gserviceaccount.com" (user-managed accounts are
// name@project.iam.gserviceaccount.com; the default compute and App Engine accounts
// are name@developer. / project@appspot.gserviceaccount.com). Shape only: whether the
// account exists, and whether this backend may rotate it, is decided elsewhere
// (allowed_refs, GCP).
func isServiceAccountEmail(ref string) bool {
	local, domain, ok := strings.Cut(ref, "@")
	if !ok || local == "" || !allBytesIn(local, ".-_") {
		return false
	}
	project, ok := strings.CutSuffix(domain, ".gserviceaccount.com")
	if !ok || project == "" {
		return false
	}
	for label := range strings.SplitSeq(project, ".") {
		if label == "" || !allBytesIn(label, "-") {
			return false
		}
	}
	return true
}

// allBytesIn reports whether s consists only of ASCII letters, digits and the bytes in extra.
func allBytesIn(s, extra string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte(extra, c) >= 0 {
			continue
		}
		return false
	}
	return true
}

// GenerateUpstream rotates service account `ref` (its email): free a slot if at the
// key limit, mint a fresh user-managed key, delete the prior user-managed keys, and
// return the new key file JSON.
func (e *GCPServiceAccountKeyExecutor) GenerateUpstream(ctx context.Context, ref string) (string, error) {
	if ref == "" {
		return "", fmt.Errorf("gcp-service-account: service-account email (ref) is required")
	}
	// ref is concatenated into the SA resource name; a service-account email never
	// contains any of "/?#%", so reject them defensively (they cannot then introduce
	// extra path segments or otherwise reshape the resource name). This is layer TWO of
	// defense in depth: layer ONE is core.validateRotationRef
	// (internal/core/rotation_executor.go), which already rejects this same "/?#%" class
	// (plus SQL metacharacters and control characters) at configuration time, before the
	// ref is ever persisted. Keep both — this check must not be removed just because the
	// earlier layer also covers it.
	if strings.ContainsAny(ref, "/?#%") {
		return "", fmt.Errorf("gcp-service-account: ref %q must be a service-account email, not a resource path", ref)
	}
	if !isServiceAccountEmail(ref) {
		return "", fmt.Errorf("gcp-service-account: ref %q must be a service-account email (name@project.iam.gserviceaccount.com)", ref)
	}
	if len(e.allowedRefs) == 0 {
		return "", fmt.Errorf("gcp-service-account: backend %q has no allowed_refs configured — refusing to rotate (fail-closed)", e.name)
	}
	if !prefixAllowed(e.allowedRefs, ref) {
		return "", fmt.Errorf("gcp-service-account: account %q is not permitted by this backend's allowed_refs", ref)
	}
	cl, err := e.client(ctx)
	if err != nil {
		return "", err
	}

	saName := "projects/-/serviceAccounts/" + ref
	prior, err := cl.ListKeys(ctx, saName)
	if err != nil {
		return "", fmt.Errorf("gcp-service-account: list keys for %q: %w", ref, err)
	}
	if len(prior) >= gcpServiceAccountMaxKeys {
		victim := evictableServiceAccountKey(prior)
		if victim == "" {
			// Only a Disabled key may be evicted: an enabled key may be in use, and the
			// delete happens before the create, so a failed create would strand the
			// account without it. Refuse; the error is retryable once an operator
			// disables or deletes a key. Nothing has been deleted or created.
			return "", fmt.Errorf("gcp-service-account: %q is at the %d-key limit and no disabled key can be evicted — refusing to delete an enabled key; disable or delete a key and retry", ref, gcpServiceAccountMaxKeys)
		}
		if err := cl.DeleteKey(ctx, victim); err != nil {
			return "", fmt.Errorf("gcp-service-account: free key slot for %q: %w", ref, err)
		}
		prior = removeKeyByName(prior, victim)
	}

	_, keyJSON, err := cl.CreateKey(ctx, saName)
	if err != nil {
		return "", fmt.Errorf("gcp-service-account: create key for %q: %w", ref, err)
	}
	if keyJSON == "" {
		return "", fmt.Errorf("gcp-service-account: create key for %q returned no key material", ref)
	}

	// Remove every prior user-managed key so only the freshly-minted one remains.
	// Security-critical (rotation must INVALIDATE the old, possibly compromised key),
	// so a delete failure must not be swallowed and reported as success. Attempt every
	// deletion; if any survived, return a PartialRotationError carrying the new key
	// material — the caller MUST still store it (GCP returns the private key only once,
	// so discarding it would orphan a live key) while recording the rotation incomplete
	// and alerting an operator to remove the leftover key.
	var undeleted []string
	var lastErr error
	for _, kn := range prior {
		if derr := cl.DeleteKey(ctx, kn.Name); derr != nil {
			undeleted = append(undeleted, kn.Name)
			lastErr = derr
		}
	}
	if len(undeleted) > 0 {
		return "", &PartialRotationError{
			Value: keyJSON,
			Err: fmt.Errorf("gcp-service-account: rotated %q but failed to delete prior key(s) %v (the old key is still live and must be removed manually): %w",
				ref, undeleted, lastErr),
			Leftover: undeleted,
		}
	}
	return keyJSON, nil
}

// evictableServiceAccountKey picks the key to remove when freeing a slot at the
// per-service-account key cap: the first Disabled key that has a name, and nothing else.
// It returns "" when there is none (every key enabled, or the disabled keys are nameless);
// the caller must then refuse rather than delete an enabled key or call DeleteKey("").
// Owner decision 2026-12-16 (the issue #5630 rule; aws-iam is tracked separately in #5606).
func evictableServiceAccountKey(keys []gcpServiceAccountKeyInfo) string {
	for _, k := range keys {
		if k.Name != "" && k.Disabled {
			return k.Name
		}
	}
	return ""
}

// removeKeyByName returns keys with the entry named victim removed (at most one, since
// key names are unique). Used after evicting a slot so the caller's local view of
// remaining prior keys stays in sync with what was actually deleted.
func removeKeyByName(keys []gcpServiceAccountKeyInfo, victim string) []gcpServiceAccountKeyInfo {
	out := make([]gcpServiceAccountKeyInfo, 0, len(keys))
	removed := false
	for _, k := range keys {
		if !removed && k.Name == victim {
			removed = true
			continue
		}
		out = append(out, k)
	}
	return out
}

// gcpIAMClient adapts *iam.Service to the gcpKeyAPI seam.
type gcpIAMClient struct{ svc *iam.Service }

func (g *gcpIAMClient) ListKeys(ctx context.Context, saName string) ([]gcpServiceAccountKeyInfo, error) {
	resp, err := g.svc.Projects.ServiceAccounts.Keys.List(saName).KeyTypes("USER_MANAGED").Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	keys := make([]gcpServiceAccountKeyInfo, 0, len(resp.Keys))
	for _, k := range resp.Keys {
		keys = append(keys, gcpServiceAccountKeyInfo{
			Name:           k.Name,
			Disabled:       k.Disabled,
			ValidAfterTime: k.ValidAfterTime,
		})
	}
	return keys, nil
}

func (g *gcpIAMClient) CreateKey(ctx context.Context, saName string) (string, string, error) {
	key, err := g.svc.Projects.ServiceAccounts.Keys.Create(saName, &iam.CreateServiceAccountKeyRequest{}).Context(ctx).Do()
	if err != nil {
		return "", "", err
	}
	// PrivateKeyData is the base64-encoded key file; decode to the JSON credentials.
	raw, err := base64.StdEncoding.DecodeString(key.PrivateKeyData)
	if err != nil {
		return "", "", fmt.Errorf("decode private key data: %w", err)
	}
	return key.Name, string(raw), nil
}

func (g *gcpIAMClient) DeleteKey(ctx context.Context, keyName string) error {
	_, err := g.svc.Projects.ServiceAccounts.Keys.Delete(keyName).Context(ctx).Do()
	return err
}

func init() {
	registerCloudExecutor("gcp-service-account", func(p CloudExecutorParams) Executor {
		return NewGCPServiceAccountKeyExecutor(p.Name, p.AllowedRefs)
	})
}
