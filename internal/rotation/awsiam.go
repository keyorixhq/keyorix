// awsiam.go — the AWS IAM rotation executor (ADR-047), a GENERATE-upstream backend: it
// rotates an IAM user's access key by minting a fresh key pair (the cloud generates the
// value — Keyorix does not supply it) and removing the user's prior keys, then returns
// the new credential as JSON for Keyorix to store. Credentials come from the ambient
// AWS identity chain, never from Keyorix config.
//
// A `lean` build (see awsiam_lean.go) compiles this file out to drop
// aws-sdk-go-v2/service/iam from the binary (~2.5MB of the ~7.2MB AWS SDK
// footprint) for the air-gapped/lightweight release variant. A noaws build
// (see awsiam_noaws.go, ADR-109 step 6) does the same, and unlike lean
// registers nothing rather than a stand-in that errors at call time.
//
//go:build !lean && !noaws

package rotation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/keyorixhq/keyorix/internal/awstransport"
	"github.com/keyorixhq/keyorix/internal/connect"
)

// iamAPI is the slice of the IAM client the executor uses — an interface seam so the
// SDK stays contained here and tests inject a fake.
type iamAPI interface {
	ListAccessKeys(ctx context.Context, in *iam.ListAccessKeysInput, opts ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
	CreateAccessKey(ctx context.Context, in *iam.CreateAccessKeyInput, opts ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error)
	DeleteAccessKey(ctx context.Context, in *iam.DeleteAccessKeyInput, opts ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error)
}

// iamRollbackTimeout bounds the delete of a newly created key after its store failed.
const iamRollbackTimeout = 30 * time.Second

// AWSIAMExecutor rotates an IAM user's access key. The stored value is JSON:
// {"access_key_id":"…","secret_access_key":"…"}.
type AWSIAMExecutor struct {
	name        string
	region      string
	allowedRefs []string
	// newClient builds an IAM client; nil uses the real client (ambient chain). Tests inject.
	newClient func(ctx context.Context) (iamAPI, error)
	// reconcileTimeout bounds the lost-create reconcile; zero means iamRollbackTimeout. Tests
	// shorten it so a hung IAM cannot outlast a hang oracle's deadline.
	reconcileTimeout time.Duration
}

// NewAWSIAMExecutor builds an AWS IAM rotation executor. region configures the client
// (IAM is global; any region works). allowedRefs restricts which IAM usernames it may
// rotate (prefix allowlist) — required (fail-closed).
func NewAWSIAMExecutor(name, region string, allowedRefs []string) *AWSIAMExecutor {
	return &AWSIAMExecutor{name: name, region: region, allowedRefs: allowedRefs}
}

func (e *AWSIAMExecutor) Name() string { return e.name }
func (e *AWSIAMExecutor) Type() string { return "aws-iam" }

// CheckRef applies the allowed_refs gate GenerateUpstream applies, without calling AWS (ports.RotationRefChecker).
func (e *AWSIAMExecutor) CheckRef(ref string) error {
	return checkRefAllowed("aws-iam", "user", e.name, e.allowedRefs, ref)
}

// Rotate is not the path for a generate-upstream backend: the new value is minted by
// AWS, not supplied. The rotation flow calls GenerateUpstream instead.
func (e *AWSIAMExecutor) Rotate(_ context.Context, _, _ string) error {
	return fmt.Errorf("aws-iam: backend mints the new value upstream; use GenerateUpstream")
}

func (e *AWSIAMExecutor) client(ctx context.Context) (iamAPI, error) {
	if e.newClient != nil {
		return e.newClient(ctx)
	}
	opts := []func(*awsconfig.LoadOptions) error{awstransport.LoadOption()}
	if e.region != "" {
		opts = append(opts, awsconfig.WithRegion(e.region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws-iam: load config: %w", err)
	}
	return newHardenedIAMClient(cfg, connect.AWSHardenedHTTPClient()), nil
}

// newHardenedIAMClient builds the IAM client over base (issue #5620). base must already
// bound the inflated response body (connect.AWSHardenedHTTPClient does; tests pass a
// transport wrapped in connect.CapResponseBody). Every IAM call here answers 200 only,
// so a 2xx other than 200 is refused before the SDK decodes it.
func newHardenedIAMClient(cfg aws.Config, base iam.HTTPClient) *iam.Client {
	return iam.NewFromConfig(cfg, func(o *iam.Options) {
		o.HTTPClient = status200Client{inner: base}
	})
}

// unexpectedIAMStatusError is returned for a 2xx other than 200. It carries only the
// status code, never anything the peer sent, and tells the SDK retryer not to re-send.
type unexpectedIAMStatusError struct{ status int }

func (e unexpectedIAMStatusError) Error() string {
	return fmt.Sprintf("unexpected success status %d (only 200 is accepted)", e.status)
}
func (unexpectedIAMStatusError) RetryableError() bool { return false }

// status200Client refuses any 2xx response other than 200: the IAM query protocol client
// treats every 2xx as success, but IAM answers these calls with 200 only, so a 201/202/
// 204/206 means the peer is not IAM (or a proxy rewrote the exchange).
type status200Client struct{ inner iam.HTTPClient }

func (c status200Client) Do(req *http.Request) (*http.Response, error) {
	resp, err := c.inner.Do(req)
	if err != nil || resp == nil {
		return resp, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && resp.StatusCode != http.StatusOK {
		status := resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, unexpectedIAMStatusError{status: status}
	}
	return resp, nil
}

// GenerateUpstream rotates IAM user `ref`'s access key: ensure room (delete a prior key
// if the user is already at the two-key limit), create a fresh key, then delete every
// prior key — so only the new key remains — and return it as JSON.
func (e *AWSIAMExecutor) GenerateUpstream(ctx context.Context, ref string) (string, error) {
	return e.generate(ctx, ref, nil)
}

// GenerateUpstreamCommit is GenerateUpstream with the order #5617 requires: the new key is
// handed to commit (core stores it) BEFORE any prior key is deleted. A commit error deletes
// only the key created in this call and returns the commit error wrapped; the prior keys are
// untouched. After a nil commit the prior keys are deleted, a failure there is a
// *PartialRotationError whose Value is already stored. The only delete before the commit is
// the at-cap eviction of an Inactive key, unchanged (INV-ROTATION-awsiam-at-cap-evicts-inactive-only).
func (e *AWSIAMExecutor) GenerateUpstreamCommit(ctx context.Context, ref string, commit func(string) error) error {
	if commit == nil {
		return fmt.Errorf("aws-iam: GenerateUpstreamCommit requires a commit callback")
	}
	_, err := e.generate(ctx, ref, commit)
	return err
}

// generate is the shared body. commit == nil is the legacy order (delete priors, return the
// value for the caller to store); otherwise the value goes to commit before any prior delete.
func (e *AWSIAMExecutor) generate(ctx context.Context, ref string, commit func(string) error) (string, error) { // NOSONAR -- cognitive complexity 26, suppress go:S3776
	if ref == "" {
		return "", fmt.Errorf("aws-iam: IAM username (ref) is required")
	}
	// Fail closed: a rotation backend wields a powerful ambient identity, so it must
	// carry an explicit allow-list of the usernames it may rotate.
	if len(e.allowedRefs) == 0 {
		return "", fmt.Errorf("aws-iam: backend %q has no allowed_refs configured — refusing to rotate (fail-closed)", e.name)
	}
	if !prefixAllowed(e.allowedRefs, ref) {
		return "", fmt.Errorf("aws-iam: user %q is not permitted by this backend's allowed_refs", ref)
	}
	// Concurrency note (g05): this list→evict→create→delete sequence is an
	// unsynchronized read-modify-write against AWS IAM — two concurrent calls for the
	// SAME ref could otherwise interleave (e.g. one call's cleanup deleting a key the
	// other just minted and is about to report as "the" live credential). This used to
	// be guarded by a private per-ref mutex here; that protection now lives centrally
	// in internal/core/rotation_executor.go's applyBackendRotation (rotationBackendLock),
	// the single entry point both the auto-rotation scheduler and on-demand rotation go
	// through — which also extends the same protection to every OTHER registered
	// backend (Azure, GCP, …), not just AWS. See that function's doc comment for the
	// full rationale and scope/limits.
	cl, err := e.client(ctx)
	if err != nil {
		return "", err
	}

	list, err := cl.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(ref)})
	if err != nil {
		return "", fmt.Errorf("aws-iam: list access keys for %q: %w", ref, err)
	}
	prior := make([]string, 0, len(list.AccessKeyMetadata))
	for _, k := range list.AccessKeyMetadata {
		if k.AccessKeyId != nil {
			prior = append(prior, *k.AccessKeyId)
		}
	}
	// listed is every key the user had before this attempt, the eviction victim included: a
	// lost create reply is reconciled against it, and a key in it is never deleted for that.
	listed := slices.Clone(prior)
	// IAM caps a user at two access keys. Only when both slots are full must we delete
	// one BEFORE creating the new key (the create would otherwise fail) — the one
	// unavoidable "revoke-before-mint" window. INV-ROTATION-awsiam-at-cap-evicts-inactive-only:
	// at the cap ONLY an Inactive key may be evicted, because an Inactive key cannot be the
	// credential in use. If both keys are Active nothing is deleted and nothing is created:
	// we cannot know which one is live, and deleting a guess before a create that may then
	// fail could strand the operator without the working credential. The operator must
	// deactivate or delete one key themselves, after which the rotation is retried. Below
	// the cap we skip this and create first, then delete priors (no window at all).
	if len(prior) >= 2 {
		victim := evictableAccessKey(list.AccessKeyMetadata)
		if victim == "" {
			return "", fmt.Errorf("aws-iam: user %q already has the maximum of two access keys and both are Active: refusing to delete a key that may be in use; deactivate or delete one access key for this user in AWS IAM, then retry the rotation", ref)
		}
		if err := e.deleteKey(ctx, cl, ref, victim); err != nil {
			return "", err
		}
		filtered := prior[:0]
		for _, id := range prior {
			if id != victim {
				filtered = append(filtered, id)
			}
		}
		prior = filtered
	}

	// One attempt only: CreateAccessKey is not idempotent, and the SDK's default retryer re-sends
	// it after a 5xx or a connection reset. A retry after a lost reply meets 409 LimitExceeded
	// (or mints a second key), which hides the lost create from the reconcile below. List and
	// Delete keep the retryer; the rotation itself is retried by the scheduler.
	created, err := cl.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(ref)}, iamSingleAttempt)
	if err != nil {
		// The request may have reached AWS although the reply was lost (timeout, connection
		// reset, 5xx, cancelled caller): a live key nobody recorded. A 4xx is a refusal
		// (LimitExceeded, AccessDenied): nothing was created.
		if iamCreateRefused(err) {
			return "", fmt.Errorf("aws-iam: create access key for %q: %w", ref, err)
		}
		return "", e.reconcileLostCreate(ctx, cl, ref, listed, err)
	}
	if created.AccessKey == nil || aws.ToString(created.AccessKey.AccessKeyId) == "" || aws.ToString(created.AccessKey.SecretAccessKey) == "" {
		return "", fmt.Errorf("aws-iam: create access key for %q returned no credential", ref)
	}
	newID := *created.AccessKey.AccessKeyId

	out, err := json.Marshal(map[string]string{
		"access_key_id":     newID,
		"secret_access_key": *created.AccessKey.SecretAccessKey,
	})
	if err != nil {
		return "", fmt.Errorf("aws-iam: marshal credential: %w", err)
	}

	// INV-ROTATION-commit-before-delete: store the new credential first. If that fails the
	// prior keys stay (the operator keeps the working credential) and only the key created
	// here is removed; if even that delete fails, name the orphaned key in the error. The
	// rollback ignores ctx cancellation: a store that failed because ctx was cancelled
	// (shutdown, client disconnect) must still remove the key it would otherwise orphan.
	if commit != nil {
		if cerr := commit(string(out)); cerr != nil {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), iamRollbackTimeout)
			derr := e.deleteKey(rbCtx, cl, ref, newID)
			cancel()
			if derr != nil {
				return "", fmt.Errorf("aws-iam: storing the new access key for %q failed and the new key %s could not be removed (it is live but unrecorded; delete it in AWS IAM): %w: %w",
					ref, newID, derr, cerr)
			}
			return "", fmt.Errorf("aws-iam: storing the new access key for %q failed; the new key was removed and the prior keys were kept: %w", ref, cerr)
		}
	}

	// Remove every prior key so only the freshly-minted one remains. This is the
	// security-critical step — rotation exists to INVALIDATE the old (possibly
	// compromised) credential — so a delete failure must NOT be swallowed and the
	// run reported as success. Attempt every deletion, then, if any survived, return
	// a PartialRotationError carrying the new value: the caller stores the new
	// credential (so it isn't lost) but records the rotation as incomplete and alerts
	// an operator to remove the leftover key.
	var undeleted []string
	var lastErr error
	for _, id := range prior {
		if derr := e.deleteKey(ctx, cl, ref, id); derr != nil {
			undeleted = append(undeleted, id)
			lastErr = derr
		}
	}
	if len(undeleted) > 0 {
		return "", &PartialRotationError{
			Value: string(out),
			Err: fmt.Errorf("aws-iam: rotated %q but failed to delete prior access key(s) %v (the old credential is still live and must be removed manually): %w",
				ref, undeleted, lastErr),
			Leftover: undeleted,
		}
	}
	return string(out), nil
}

// iamSingleAttempt turns off the SDK retryer for one call (INV-ROTATION-lost-create-reply-reconciled).
func iamSingleAttempt(o *iam.Options) { o.RetryMaxAttempts = 1 }

// iamCreateRefused reports whether a CreateAccessKey error is an HTTP 4xx answer from IAM,
// which means nothing was created. Any other error (no response, 5xx, unreadable reply,
// cancelled context) leaves it unknown whether the key exists.
func iamCreateRefused(err error) bool {
	var re interface{ HTTPStatusCode() int } // *awshttp.ResponseError in production
	if !errors.As(err, &re) {
		return false
	}
	code := re.HTTPStatusCode()
	return code >= 400 && code < 500
}

// reconcileLostCreate runs after a CreateAccessKey whose outcome is unknown (INV-ROTATION-lost-
// create-reply-reconciled). It lists the user's keys again and deletes every key that was not in
// prior, the listing taken before the create, on a context that survives the caller's
// cancellation. A key in prior is never deleted. Nothing is committed. The returned error
// always wraps createErr and names every key that could not be removed or found out about.
func (e *AWSIAMExecutor) reconcileLostCreate(ctx context.Context, cl iamAPI, ref string, prior []string, createErr error) error {
	budget := iamRollbackTimeout
	if e.reconcileTimeout > 0 {
		budget = e.reconcileTimeout
	}
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer cancel()
	list, lerr := cl.ListAccessKeys(rbCtx, &iam.ListAccessKeysInput{UserName: aws.String(ref)})
	if lerr != nil {
		return fmt.Errorf("aws-iam: create access key for %q: %w; listing the keys to find one this attempt may have created also failed (a new access key may be live but unrecorded; check the user's keys in AWS IAM): %w",
			ref, createErr, lerr)
	}
	var fresh []string
	for _, k := range list.AccessKeyMetadata {
		if id := aws.ToString(k.AccessKeyId); id != "" && !slices.Contains(prior, id) {
			fresh = append(fresh, id)
		}
	}
	if len(fresh) == 0 {
		return fmt.Errorf("aws-iam: create access key for %q: %w (no new access key is listed, so nothing was removed)", ref, createErr)
	}
	var left []string
	var lastErr error
	for _, id := range fresh {
		if derr := e.deleteKey(rbCtx, cl, ref, id); derr != nil {
			left = append(left, id)
			lastErr = derr
		}
	}
	if len(left) > 0 {
		return fmt.Errorf("aws-iam: create access key for %q: %w; the key(s) not present before this attempt (%v) could not be removed (it is live but unrecorded; delete it in AWS IAM): %w",
			ref, createErr, left, lastErr)
	}
	return fmt.Errorf("aws-iam: create access key for %q: %w; the key(s) not present before this attempt (%v) were removed and the prior keys were kept", ref, createErr, fresh)
}

// evictableAccessKey returns the id of an Inactive key, the only kind that may be
// deleted to free a slot at the IAM two-key cap (INV-ROTATION-awsiam-at-cap-evicts-inactive-only).
// It returns "" when no key is positively Inactive (all Active, or an unset/unknown
// status, which is not proof the key is unused) or no key has an ID.
func evictableAccessKey(keys []iamtypes.AccessKeyMetadata) string {
	for _, k := range keys {
		if k.AccessKeyId != nil && k.Status == iamtypes.StatusTypeInactive {
			return *k.AccessKeyId
		}
	}
	return ""
}

func (e *AWSIAMExecutor) deleteKey(ctx context.Context, cl iamAPI, user, keyID string) error {
	if _, err := cl.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{
		UserName:    aws.String(user),
		AccessKeyId: aws.String(keyID),
	}); err != nil {
		return fmt.Errorf("aws-iam: delete access key %s for %q: %w", keyID, user, err)
	}
	return nil
}

func init() {
	registerCloudExecutor("aws-iam", func(p CloudExecutorParams) Executor {
		return NewAWSIAMExecutor(p.Name, p.Region, p.AllowedRefs)
	})
}
