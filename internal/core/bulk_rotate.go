// bulk_rotate.go — BulkRotateSecrets: trigger rotation for multiple secrets in one call.
// Incident response: "rotate everything tagged confidential in project X" in a single
// operation instead of one call per secret. Secrets without auto-rotate configured are
// skipped (reported in Failed with reason "no rotation config") — they never silently
// block the rest. Returns partial results; never returns a top-level error unless the
// ENTIRE operation cannot begin (e.g. invalid arguments or DB connectivity failure on
// the initial load).
package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// bulkValueGen is the random-value generator used by bulkRotateOne. It is a package-level
// variable so tests can substitute a failing stub to cover the error path without
// touching crypto/rand.
var bulkValueGen = generateRotatedValueSpec

// BulkRotateRequest describes a bulk rotation request. SecretIDs is an explicit list;
// if empty the operation rotates every matching secret in ProjectID (with optional EnvID
// and Classification filters). ProjectID is required in all cases.
type BulkRotateRequest struct {
	// SecretIDs: explicit list of secret IDs to rotate. When non-empty, ProjectID is
	// still required as a cross-project guard — only secrets that actually belong to
	// ProjectID are rotated; others are reported as failures.
	SecretIDs []uint
	// ProjectID scopes the operation. Required.
	ProjectID uint
	// EnvID optionally restricts a project-wide rotation to one environment.
	// Ignored when SecretIDs is non-empty.
	EnvID uint
	// Classification optionally restricts a project-wide rotation to secrets with
	// a specific classification label (e.g. "confidential"). Empty = all.
	// Ignored when SecretIDs is non-empty.
	Classification string
	// RotatedBy is the actor string recorded on each rotation (username, "system:", etc.).
	RotatedBy string
}

// BulkRotateResult summarises the outcome. Triggered contains every secret ID for
// which rotation was successfully scheduled; Failed lists the rest with per-entry
// reasons. Never nil.
type BulkRotateResult struct {
	Triggered []uint            `json:"triggered"`
	Failed    []BulkRotateError `json:"failed,omitempty"`
	Total     int               `json:"total"`
}

// Stable machine-readable codes of a BulkRotateError item. Clients branch on the code,
// never on the message. audit_unavailable and storage_unavailable are the retryable
// outages (BulkErrCodeAuditUnavailable / BulkErrCodeStorageUnavailable, shared with
// bulk delete): nothing was rotated for that item and the call can be repeated.
const (
	BulkRotateCodeNotFound         = "secret_not_found"
	BulkRotateCodeNotASecret       = "not_a_secret"
	BulkRotateCodeNoRotationConfig = "no_rotation_config"
	BulkRotateCodeValueGeneration  = "value_generation_failed"
	BulkRotateCodePermissionDenied = "permission_denied"
	BulkRotateCodeRotationFailed   = "rotation_failed"
)

// BulkRotateError is a per-secret failure entry in BulkRotateResult. Code is the stable
// class of the failure (the BulkRotateCode* constants, plus the shared outage codes); it
// is set on every item. Error stays the human-readable text.
type BulkRotateError struct {
	SecretID uint   `json:"secret_id"`
	Name     string `json:"name,omitempty"`
	Error    string `json:"error"`
	Code     string `json:"code"`
}

// bulkRotateFailure classifies a failed per-item rotation into its message and stable
// code. The message is err's text, except an audit outage and a storage outage, whose
// wrapped causes name the storage driver failure (backend and capacity state): those get a
// fixed sentence (as bulkDeleteFailure does).
func bulkRotateFailure(ctx context.Context, err error) (msg, code string) {
	switch {
	case errors.Is(err, ErrMutationAuditUnavailable):
		return MutationAuditUnavailableMessage, BulkErrCodeAuditUnavailable
	case errors.Is(err, ErrPermissionDenied):
		return err.Error(), BulkRotateCodePermissionDenied
	case isPositiveNotFound(err):
		return err.Error(), BulkRotateCodeNotFound
	case IsStorageReadUnavailable(err) || IsAuthorizeTransient(ctx, err):
		return StorageReadUnavailableMessage, BulkErrCodeStorageUnavailable
	default:
		return err.Error(), BulkRotateCodeRotationFailed
	}
}

// maxBulkRotateBatchSize bounds an explicit req.SecretIDs list — each ID does a
// per-item rotation round trip, so an unbounded list is a per-request resource-
// exhaustion vector (#G44), the same class of bug as maxBulkAccessRequestBatchSize
// (bulk_access_requests.go). The project-wide path (SecretIDs empty) is already
// bounded by bulkRotatePageSize below.
const maxBulkRotateBatchSize = 500

// BulkRotateSecrets schedules rotation for all matching secrets.
//
// When req.SecretIDs is non-empty, only those secrets are processed. Each is
// checked against req.ProjectID so a project-scoped caller cannot rotate another
// project's secrets by guessing IDs.
//
// When req.SecretIDs is empty, every live secret in req.ProjectID is processed,
// with optional req.EnvID and req.Classification filters.
//
// For each secret: if AutoRotate is not enabled, the secret is reported in
// BulkRotateResult.Failed with reason "no rotation config" — it is never treated
// as a fatal error. Otherwise, rotation is triggered via RotateSecretOnDemand.
//
// actorID is the authenticated caller. Core decides the route gate itself (#4666):
// secrets.write at req.ProjectID (requireScopedGate), after the request-shape
// checks and before any secret is read. A per-secret grant (ACL, share) does not
// stand in for it. A machine actor tagged on ctx is decided on its own machine
// roles, as the route gate decides it; actorID 0 with no machine tag is the exempt
// internal pseudo-actor. An inactive account is refused first (requireActorActive).
// req.RotatedBy remains an audit label and is never trusted as an identity.
//
// Returns partial results; individual secret failures do not abort the run.
// Returns an error only if the request is structurally invalid or the initial
// secret load fails entirely.
func (c *KeyorixCore) BulkRotateSecrets(ctx context.Context, actorID uint, req BulkRotateRequest) (*BulkRotateResult, error) {
	if err := c.requireActorActive(ctx, actorID); err != nil { // #4159
		return nil, err
	}
	if req.ProjectID == 0 {
		return nil, fmt.Errorf("project ID is required")
	}
	if req.RotatedBy == "" {
		req.RotatedBy = "system:bulk-rotate"
	}
	if len(req.SecretIDs) > maxBulkRotateBatchSize {
		return nil, fmt.Errorf("secret_ids exceeds the maximum batch size of %d", maxBulkRotateBatchSize)
	}
	// The route gate, decided in core (#4666, as BulkRenameSecrets): secrets.write at
	// the project, before any secret is listed or loaded. A refusal rotates nothing
	// and writes no bulk_rotate_attempted row.
	if err := c.requireScopedGate(ctx, actorID, permSecretsWrite, Scope{ProjectID: req.ProjectID}); err != nil {
		return nil, err
	}

	// Each rotation commits its secret.rotated row in its own transaction
	// (RotateSecret). A transport's tag attributes it (the REST handler's names the
	// caller's IP and user agent); otherwise it is the authenticated actor and
	// req.RotatedBy, never the "no user" sentinel bulkRotateOne passes as actorID.
	rotCtx := defaultSecretMutationAudit(ctx, SecretMutationAudit{UserID: actorID, Username: req.RotatedBy})

	result := &BulkRotateResult{
		Triggered: []uint{},
		Failed:    []BulkRotateError{},
	}

	if len(req.SecretIDs) > 0 {
		if err := c.bulkRotateExplicit(ctx, rotCtx, req, result); err != nil {
			return nil, err
		}
		c.logBulkRotateAttempted(ctx, req, result)
		return result, nil
	}

	// Project-wide: list all matching secrets. Use the storage ceiling page size (10 000)
	// so we get all secrets in one shot; Page=1 with a large PageSize is the established
	// pattern for trusted internal callers (see inventory/csv export callers in this repo).
	const bulkRotatePageSize = 10000
	filter := &storage.SecretFilter{
		ProjectID: &req.ProjectID,
		Page:      1,
		PageSize:  bulkRotatePageSize,
	}
	if req.EnvID != 0 {
		filter.EnvironmentID = &req.EnvID
	}
	if req.Classification != "" {
		filter.Classification = &req.Classification
	}
	isSecret := true
	filter.IsSecret = &isSecret

	secrets, _, err := c.storage.ListSecrets(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("list secrets for project %d: %w", req.ProjectID, err)
	}

	for _, s := range secrets {
		result.Total++
		if !s.AutoRotate {
			result.Failed = append(result.Failed, BulkRotateError{
				SecretID: s.ID,
				Name:     s.Name,
				Error:    "no rotation config",
				Code:     BulkRotateCodeNoRotationConfig,
			})
			continue
		}
		_ = c.bulkRotateOne(rotCtx, s.ID, s.RotationLength, s.RotationCharset, req.RotatedBy, result)
	}
	c.logBulkRotateAttempted(ctx, req, result)
	return result, nil
}

// logBulkRotateAttempted records that a bulk-rotate call was made, unconditionally.
// Each individual rotation commits its own secret.rotated row in its transaction
// (RotateSecret, #4719; a rotation whose row cannot be written is reported in
// Failed and changes nothing), so this summary is not the record of any change. A
// call that matched nothing (empty project, all not-rotation-configured, all
// not-found) would otherwise leave no trail that this bulk operation was attempted
// (F5, audit-completeness campaign) -- same reasoning as
// SuspendProjectSecrets/ResumeProjectSecrets/ExtendExpiringSecrets.
func (c *KeyorixCore) logBulkRotateAttempted(ctx context.Context, req BulkRotateRequest, result *BulkRotateResult) {
	pid := req.ProjectID
	// audit-best-effort: bulk summary; each rotated secret commits its own secret.rotated row in its transaction
	c.writeAuditEventFull(ctx, "secret.bulk_rotate_attempted", nil, nil, &pid, "",
		fmt.Sprintf("project %d bulk-rotate attempted by %q: %d/%d secret(s) triggered",
			req.ProjectID, req.RotatedBy, len(result.Triggered), result.Total))
}

// bulkRotateExplicit processes an explicit list of secret IDs, checking project membership
// and rotation eligibility before triggering each one. rotCtx carries the rotations'
// audit attribution; ctx is used for the reads.
func (c *KeyorixCore) bulkRotateExplicit(ctx, rotCtx context.Context, req BulkRotateRequest, result *BulkRotateResult) error {
	secrets, err := c.storage.GetSecretsByIDs(ctx, req.SecretIDs)
	if err != nil {
		return fmt.Errorf("load secrets: %w", err)
	}
	found := make(map[uint]bool, len(secrets))
	for _, s := range secrets {
		found[s.ID] = true
	}
	for _, id := range req.SecretIDs {
		if !found[id] {
			result.Failed = append(result.Failed, BulkRotateError{SecretID: id, Error: "secret not found", Code: BulkRotateCodeNotFound})
			result.Total++
		}
	}
	for _, s := range secrets {
		result.Total++
		if s.ProjectID != req.ProjectID {
			// #G31: a secret from another project is reported identically to a
			// nonexistent one — the caller has no right to learn that another
			// tenant's secret exists at all, let alone its name.
			result.Failed = append(result.Failed, BulkRotateError{SecretID: s.ID, Error: "secret not found", Code: BulkRotateCodeNotFound})
			continue
		}
		if !s.IsSecret {
			result.Failed = append(result.Failed, BulkRotateError{SecretID: s.ID, Name: s.Name, Error: "not a secret (folder nodes cannot be rotated)", Code: BulkRotateCodeNotASecret})
			continue
		}
		if !s.AutoRotate {
			result.Failed = append(result.Failed, BulkRotateError{SecretID: s.ID, Name: s.Name, Error: "no rotation config", Code: BulkRotateCodeNoRotationConfig})
			continue
		}
		_ = c.bulkRotateOne(rotCtx, s.ID, s.RotationLength, s.RotationCharset, req.RotatedBy, result)
	}
	return nil
}

// bulkRotateOne generates a fresh value and rotates a single secret via RotateSecretOnDemand.
// On success it appends the secret ID to result.Triggered; on failure it appends to
// result.Failed. Returns a non-nil error only when value generation itself fails.
func (c *KeyorixCore) bulkRotateOne(ctx context.Context, secretID uint, rotationLength int, rotationCharset, rotatedBy string, result *BulkRotateResult) error {
	val, err := bulkValueGen(rotationLength, rotationCharset)
	if err != nil {
		result.Failed = append(result.Failed, BulkRotateError{
			SecretID: secretID,
			Error:    fmt.Sprintf("generate value: %v", err),
			Code:     BulkRotateCodeValueGeneration,
		})
		return err
	}
	// actorID 0: BulkRotateRequest has no per-secret actor field, only the
	// RotatedBy display string — matches auto-rotation's own "no identifiable
	// user" sentinel (see RotateSecret's #G09 doc); only degrades the no-op
	// comparison for a classification-restricted secret, never blocks rotation.
	if _, err := c.RotateSecretOnDemand(ctx, secretID, []byte(val), 0, rotatedBy); err != nil {
		msg, code := bulkRotateFailure(ctx, err)
		result.Failed = append(result.Failed, BulkRotateError{
			SecretID: secretID,
			Error:    msg,
			Code:     code,
		})
		return nil // rotation error is per-secret, not fatal
	}
	result.Triggered = append(result.Triggered, secretID)
	return nil
}
