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
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"

	"github.com/keyorixhq/keyorix/internal/connect"
)

// gcpHTTPTimeout bounds every IAM call end to end (headers and body), like azureHTTPTimeout.
// A variable only so a test can shorten it; nothing else assigns it.
var gcpHTTPTimeout = 30 * time.Second

// gcpRollbackTimeout bounds the delete of a newly created key after its store failed, and
// the second listing after a create whose reply was unreadable.
const gcpRollbackTimeout = 30 * time.Second

// gcpServiceAccountMaxKeys is GCP's per-account limit on user-managed keys; free a slot
// before creating when already at the limit.
const gcpServiceAccountMaxKeys = 10

// gcpKeyAPI is the high-level slice of the IAM key API the executor uses — an interface
// seam so the SDK stays contained here and tests inject a fake. saName is the resource
// name "projects/-/serviceAccounts/<email>"; keyName is a full key resource name.
type gcpKeyAPI interface {
	ListKeys(ctx context.Context, saName string) ([]gcpServiceAccountKeyInfo, error)
	// CreateKey returns the new key's name with its key file. When the reply named the key
	// but its key data could not be decoded it returns that name with the error.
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

// newGCPIAMService builds the IAM service over base (issue #5821) with the shared Google REST
// client (connect.GoogleAPIHTTPClient: Google credentials layered over base, a timeout, no
// redirects) instead of the SDK default client.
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
	hc, err := connect.GoogleAPIHTTPClient(ctx, base, gcpHTTPTimeout, authOpts...)
	if err != nil {
		return nil, err
	}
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
	return e.generate(ctx, ref, nil)
}

// GenerateUpstreamCommit is GenerateUpstream with the order #5617 requires: the new key file
// is handed to commit (core stores it) BEFORE any prior key is deleted. A commit error deletes
// only the key created in this call and returns the commit error wrapped; the prior keys are
// untouched. After a nil commit the prior keys are deleted, a failure there is a
// *PartialRotationError whose Value is already stored. The only delete before the commit is
// the at-cap eviction of a Disabled key, unchanged (INV-ROTATION-cloud-delete-ordering).
func (e *GCPServiceAccountKeyExecutor) GenerateUpstreamCommit(ctx context.Context, ref string, commit func(string) error) error {
	if commit == nil {
		return fmt.Errorf("gcp-service-account: GenerateUpstreamCommit requires a commit callback")
	}
	_, err := e.generate(ctx, ref, commit)
	return err
}

// generate is the shared body. commit == nil is the legacy order (delete priors, return the
// value for the caller to store); otherwise the value goes to commit before any prior delete.
func (e *GCPServiceAccountKeyExecutor) generate(ctx context.Context, ref string, commit func(string) error) (string, error) { // NOSONAR -- cognitive complexity, suppress go:S3776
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

	newName, keyJSON, err := cl.CreateKey(ctx, saName)
	if err == nil && keyJSON == "" {
		err = errors.New("returned no key material")
	}
	if err != nil {
		// GCP may have created the key although its reply was lost (issue #5919). A 4xx is a
		// refusal (nothing was created); otherwise name the key that may be live. Never
		// delete it: a key carries no client-chosen marker, so a key new since the first
		// listing may belong to a concurrent rotation or an operator.
		if gcpCreateRefused(err) {
			return "", fmt.Errorf("gcp-service-account: create key for %q: %w", ref, err)
		}
		return "", nameUnreadableGCPKey(ctx, cl, ref, saName, newName, prior, err)
	}

	// INV-ROTATION-commit-before-delete: store the new key first. If that fails the prior
	// keys stay (the operator keeps the working credential) and only the key created here is
	// removed; if even that delete fails, name the orphaned key in the error (its resource
	// name, never the key material). The rollback ignores ctx cancellation: a store that
	// failed because ctx was cancelled must still remove the key it would otherwise orphan.
	if commit != nil {
		if cerr := commit(keyJSON); cerr != nil {
			return "", e.rollbackNewKey(ctx, cl, ref, saName, newName, cerr)
		}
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
				ref, gcpKeyNamesForError(saName, undeleted), lastErr),
			Leftover: undeleted,
		}
	}
	return keyJSON, nil
}

// rollbackNewKey deletes the key created in this call after commit failed, on a context that
// survives the caller's cancellation, and returns the error to report: always wrapping cerr,
// and naming the key (resource name only) when it could not be removed.
func (e *GCPServiceAccountKeyExecutor) rollbackNewKey(ctx context.Context, cl gcpKeyAPI, ref, saName, newName string, cerr error) error {
	if newName == "" {
		return fmt.Errorf("gcp-service-account: storing the new key for %q failed and the create reply carried no key name, so the new key could not be removed (it is live but unrecorded; delete the newest user-managed key of this account in GCP IAM): %w", ref, cerr)
	}
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gcpRollbackTimeout)
	defer cancel()
	if derr := cl.DeleteKey(rbCtx, newName); derr != nil {
		return fmt.Errorf("gcp-service-account: storing the new key for %q failed and the new key %s could not be removed (it is live but unrecorded; delete it in GCP IAM): %w: %w",
			ref, gcpKeyNameForError(saName, newName), derr, cerr)
	}
	return fmt.Errorf("gcp-service-account: storing the new key for %q failed; the new key was removed and the prior keys were kept: %w", ref, cerr)
}

// gcpKeyIDPattern is the shape of the id at the end of a GCP key resource name (GCP issues
// 40 hex characters). Letters and digits only, so reply text cannot ride in it.
var gcpKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// gcpUnrecognisedKeyName stands in for a key name the reply supplied in a shape that is not
// a key resource name.
const gcpUnrecognisedKeyName = "<key name in the IAM reply was not a recognised key resource name; compare the account's user-managed keys in GCP IAM>"

// gcpKeyNameForError returns the text to show for a key name taken from an IAM reply. The
// reply is server-controlled, so the text is rebuilt from our own service-account name and
// the key id (the last path segment, letters and digits only) rather than echoed. A name
// without that shape yields gcpUnrecognisedKeyName.
func gcpKeyNameForError(saName, name string) string {
	i := strings.LastIndex(name, "keys/")
	if i < 0 || (i > 0 && name[i-1] != '/') {
		return gcpUnrecognisedKeyName
	}
	id := name[i+len("keys/"):]
	if !gcpKeyIDPattern.MatchString(id) {
		return gcpUnrecognisedKeyName
	}
	return saName + "/keys/" + id
}

// gcpKeyNamesForError applies gcpKeyNameForError to each name.
func gcpKeyNamesForError(saName string, names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = gcpKeyNameForError(saName, n)
	}
	return out
}

// nameUnreadableGCPKey runs after a create whose reply was unreadable (transport error,
// undecodable key data, 5xx, caller cancelled, or no key material). It deletes nothing. It
// names the new key when the reply named it, else lists the keys again (on a context that
// survives the caller's cancellation) and names every key not in prior, the listing taken
// before the create. The returned error always wraps createErr; it carries key resource
// names, never key material (the material never reached us).
func nameUnreadableGCPKey(ctx context.Context, cl gcpKeyAPI, ref, saName, newName string, prior []gcpServiceAccountKeyInfo, createErr error) error {
	if newName != "" {
		return fmt.Errorf("gcp-service-account: create key for %q: %w; the key this attempt created may be live and unrecorded: %s (nothing was deleted; delete it in GCP IAM)",
			ref, createErr, gcpKeyNameForError(saName, newName))
	}
	lsCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gcpRollbackTimeout)
	defer cancel()
	after, lerr := cl.ListKeys(lsCtx, saName)
	if lerr != nil {
		return fmt.Errorf("gcp-service-account: create key for %q: %w; listing the keys again to find a key this attempt may have created also failed (a new key may be live and unrecorded; compare the account's user-managed keys in GCP IAM): %w",
			ref, createErr, lerr)
	}
	seen := make(map[string]bool, len(prior))
	for _, k := range prior {
		seen[k.Name] = true
	}
	var added []string
	for _, k := range after {
		if k.Name != "" && !seen[k.Name] {
			added = append(added, k.Name)
		}
	}
	switch len(added) {
	case 0:
		return fmt.Errorf("gcp-service-account: create key for %q: %w (a second listing shows no new key; nothing was deleted)", ref, createErr)
	case 1:
		return fmt.Errorf("gcp-service-account: create key for %q: %w; a key created by this attempt may be live and unrecorded: %s (nothing was deleted; delete it in GCP IAM unless another rotation or an operator created it)",
			ref, createErr, gcpKeyNameForError(saName, added[0]))
	default:
		return fmt.Errorf("gcp-service-account: create key for %q: %w; one of these new keys may have been created by this attempt and be live and unrecorded: %v (nothing was deleted; the others belong to another rotation or an operator, check before deleting)",
			ref, createErr, gcpKeyNamesForError(saName, added))
	}
}

// gcpCreateRefused reports whether err is a 4xx IAM reply: the request was refused and no
// key was created. A 5xx, a transport error or an unreadable body leave that open.
func gcpCreateRefused(err error) bool {
	var ge *googleapi.Error
	return errors.As(err, &ge) && ge.Code >= 400 && ge.Code < 500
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
		return nil, redactGCPURLErr(err)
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
		return "", "", redactGCPURLErr(err)
	}
	// PrivateKeyData is the base64-encoded key file; decode to the JSON credentials.
	raw, err := base64.StdEncoding.DecodeString(key.PrivateKeyData)
	if err != nil {
		return key.Name, "", fmt.Errorf("decode private key data: %w", err)
	}
	return key.Name, string(raw), nil
}

func (g *gcpIAMClient) DeleteKey(ctx context.Context, keyName string) error {
	_, err := g.svc.Projects.ServiceAccounts.Keys.Delete(keyName).Context(ctx).Do()
	return redactGCPURLErr(err)
}

// gcpRedactedURL stands in for the request URL in a transport error from the IAM client.
const gcpRedactedURL = "<IAM key resource URL>"

// redactGCPURLErr removes the request URL from a transport error (*url.Error). A DeleteKey URL
// is built from a key name taken from an IAM reply, which is server-controlled, so it must not
// reach an error text (see gcpKeyNameForError). The wrapped cause is kept, so errors.Is on
// context errors, Timeout() and gcpCreateRefused still see it.
func redactGCPURLErr(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	red := &url.Error{Op: ue.Op, URL: gcpRedactedURL, Err: ue.Err}
	if err == error(ue) {
		return red
	}
	return &gcpRedactedErr{msg: strings.ReplaceAll(err.Error(), ue.URL, gcpRedactedURL), err: red}
}

// gcpRedactedErr is an error whose text had a request URL removed; it unwraps to the
// redacted *url.Error.
type gcpRedactedErr struct {
	msg string
	err error
}

func (e *gcpRedactedErr) Error() string { return e.msg }
func (e *gcpRedactedErr) Unwrap() error { return e.err }

func init() {
	registerCloudExecutor("gcp-service-account", func(p CloudExecutorParams) Executor {
		return NewGCPServiceAccountKeyExecutor(p.Name, p.AllowedRefs)
	})
}
