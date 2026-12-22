// secret_bulk_rename.go — bulk rename of secrets toward naming-policy conformance. The
// naming policy ([[secret_name_policy]]) is enforced only at create time, so the
// conformance report ([[secret_name_conformance]]) surfaces live secrets whose names
// have fallen out of conformance — this is the remediation: rename them in one call.
// Each requested new name must itself satisfy the current policy (you can only rename
// TOWARD conformance, never into a fresh violation) and must not collide with a sibling.
// dry-run validates and reports what WOULD change without touching anything. Never reads
// or changes a secret's value. Project-scoped (route-gated secrets.write). Parallels the
// bulk extend-expiring / reassign-owner / suspend-all operations.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/identity"
)

// Rename outcome statuses.
const (
	renameStatusRenamed     = "renamed"      // applied
	renameStatusWouldRename = "would_rename" // dry-run: passed all checks, not applied
	renameStatusSkipped     = "skipped"      // failed a precondition; reason carries why
)

// SecretRename is one requested rename: the target secret's ID and the new name.
type SecretRename struct {
	ID      uint   `json:"id"`
	NewName string `json:"new_name"`
}

// maxBulkRenameBatchSize bounds the renames list — each entry does several per-item
// storage round trips, so an unbounded list is a per-request resource-exhaustion
// vector (#G44), the same class of bug as maxBulkAccessRequestBatchSize
// (bulk_access_requests.go).
const maxBulkRenameBatchSize = 500

// SecretRenameOutcome reports what happened (or, in dry-run, would happen) for one
// requested rename. Skipped outcomes carry the reason.
type SecretRenameOutcome struct {
	ID      uint   `json:"id"`
	OldName string `json:"old_name,omitempty"`
	NewName string `json:"new_name"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

// BulkRenameReport summarizes a bulk-rename run. DryRun=true means nothing was changed;
// Renamed counts the secrets that were (or, in dry-run, would be) renamed.
type BulkRenameReport struct {
	DryRun   bool                  `json:"dry_run"`
	Renamed  int                   `json:"renamed"`
	Skipped  int                   `json:"skipped"`
	Outcomes []SecretRenameOutcome `json:"outcomes"`
}

// BulkRenameSecrets renames each requested secret to its new name, within a single
// project. For every entry it enforces, in order: the secret exists and belongs to THIS
// project (cross-project guard — a project-scoped caller can never reach another
// project's secret), it is a secret and not a folder, the name actually changes, the new
// name satisfies the current naming policy (rename toward conformance only), and the new
// name does not collide with a sibling in the same environment. An entry failing any
// check is skipped with a reason; the rest proceed (best-effort, like the other bulk
// ops). With dryRun the checks run but nothing is persisted. Each applied rename is
// audited as secret.updated with a name before/after diff. Never reads a secret value.
func (c *KeyorixCore) BulkRenameSecrets(ctx context.Context, projectID uint, renames []SecretRename, dryRun bool, actor string, actorID uint, ip, ua string) (*BulkRenameReport, error) { // NOSONAR -- domain-driven parameter count; cognitive complexity 28, suppress go:S3776
	if err := refuseMachineActor(ctx, actorID); err != nil { // #4514
		return nil, err
	}
	if err := c.requireActorActive(ctx, actorID); err != nil { // #4159
		return nil, err
	}
	if projectID == 0 || actorID == 0 {
		return nil, fmt.Errorf("project ID and actor ID are required")
	}
	if len(renames) == 0 {
		return nil, fmt.Errorf("at least one rename is required")
	}
	if len(renames) > maxBulkRenameBatchSize {
		return nil, fmt.Errorf("renames exceeds the maximum batch size of %d", maxBulkRenameBatchSize)
	}
	// The route gate, decided in core (#4657, as SuspendProjectSecretsWithOptions):
	// secrets.write at the project, after the request-shape checks and before any
	// secret is read or renamed, dry run included. A per-secret grant does not stand
	// in for it; the per-entry checks below still run on top. A refusal renames
	// nothing and reports no outcomes.
	if err := c.requireScopedGate(ctx, actorID, permSecretsWrite, Scope{ProjectID: projectID}); err != nil {
		return nil, err
	}

	report := &BulkRenameReport{DryRun: dryRun, Outcomes: make([]SecretRenameOutcome, 0, len(renames))}

	auditCtx := defaultSecretMutationAudit(ctx, SecretMutationAudit{UserID: actorID, Username: actor, IP: ip, UserAgent: ua})
	skip := func(id uint, oldName, newName, reason string) {
		report.Outcomes = append(report.Outcomes, SecretRenameOutcome{
			ID: id, OldName: oldName, NewName: newName, Status: renameStatusSkipped, Reason: reason,
		})
		report.Skipped++
	}

	for _, rn := range renames {
		newName := strings.TrimSpace(rn.NewName)
		if rn.ID == 0 {
			skip(rn.ID, "", newName, "secret ID is required")
			continue
		}
		if newName == "" {
			skip(rn.ID, "", "", "new name is empty")
			continue
		}
		// #1642: normalize once here, use for the unchanged-check, the
		// uniqueness check, and the stored value — GetSecretByName below
		// already normalizes its own lookup key, but the pre-normalization
		// newName must never be what actually gets written, or the stored
		// row would end up in whatever form the caller happened to submit
		// instead of the canonical NFC form CreateSecret always stores.
		// Before normalisation: NewAddressName turns invalid UTF-8 into U+FFFD, which
		// would let a malformed name through as a rewritten one.
		if verr := checkNameText("secret name", "new_name", newName); verr != nil {
			skip(rn.ID, "", newName, verr.Error())
			continue
		}
		normalizedName, nerr := identity.NewAddressName(newName)
		if nerr != nil {
			skip(rn.ID, "", newName, "invalid name: "+nerr.Error())
			continue
		}
		newName = normalizedName.String()

		// #G14: "not found", "belongs to another project", and "not authorized" are
		// collapsed into one uniform denial below — a distinct message per case
		// would let a caller enumerate secret IDs that exist in OTHER projects
		// (or that they can't individually act on) from the shape of the failure
		// alone, even though they're plainly a real, existing secret.
		secret, err := c.storage.GetSecret(ctx, rn.ID)
		if err != nil && !isPositiveNotFound(err) {
			// A storage fault is not "secret not found": report it distinctly so the
			// caller retries instead of concluding the secret is gone.
			log.Printf("bulk rename: secret %d skipped, storage read failed: %s", rn.ID, StorageReadFaultDetail(err))
			skip(rn.ID, "", newName, StorageReadUnavailableMessage)
			continue
		}
		if err != nil || secret == nil || secret.ProjectID != projectID {
			skip(rn.ID, "", newName, "secret not found")
			continue
		}
		// Re-check per-secret write authorization (owner/share). The project-wide
		// secrets.write route gate is not sufficient on its own — the single-secret PUT
		// path enforces this, so the bulk op must not let a caller rename a secret they
		// can't update individually. And the other way round (#4508 sibling,
		// CORE-AUTHZ-RACE-NOV-1 item 2): an OWNER who holds no secrets.write is skipped,
		// as the route gate refuses them.
		//
		// The check action is "" (not share-elevating), as in MoveSecret: the bulk
		// route gates on project-scope secrets.write with no share term, so a write
		// share alone must not let a caller rename a secret here that the route
		// refuses them (REVFIX-4559-1). The gate action still names the rename.
		if perr := c.enforceSecretWriteGate(ctx, secret.ID, actorID, "", SecretActionUpdateMetadata); perr != nil {
			if IsStorageReadUnavailable(perr) {
				// A role/ACL read fault is a retry, not a verdict on the secret.
				log.Printf("bulk rename: secret %d skipped, permission re-check read failed: %s", rn.ID, StorageReadFaultDetail(perr))
				skip(rn.ID, "", newName, StorageReadUnavailableMessage)
				continue
			}
			skip(rn.ID, "", newName, "secret not found")
			continue
		}
		if !secret.IsSecret {
			skip(rn.ID, secret.Name, newName, "not a secret (folder nodes have no governed name)")
			continue
		}
		if secret.Name == newName {
			skip(rn.ID, secret.Name, newName, "name unchanged")
			continue
		}
		// The mandatory length cap applies regardless of whether a naming policy is
		// configured — validateSecretName below only enforces a length cap when a
		// policy is enabled, so this call is the only thing standing between an
		// unbounded new_name and storage when no policy is set (#G44).
		if verr := validateNameLength("secret name", newName); verr != nil {
			skip(rn.ID, secret.Name, newName, verr.Error())
			continue
		}
		// Rename toward conformance only — refuse a new name that itself violates the
		// current policy. (With no policy configured this always passes.)
		if verr := c.validateSecretName(newName); verr != nil {
			skip(rn.ID, secret.Name, newName, verr.Error())
			continue
		}
		// Name uniqueness is scoped to (name, project, environment) — don't collide with
		// a sibling already holding the target name.
		if existing, err := c.storage.GetSecretByName(ctx, newName, secret.ProjectID, secret.EnvironmentID); err == nil && existing != nil && existing.ID != secret.ID {
			skip(rn.ID, secret.Name, newName, "a secret with that name already exists in this environment")
			continue
		}

		if dryRun {
			report.Outcomes = append(report.Outcomes, SecretRenameOutcome{
				ID: rn.ID, OldName: secret.Name, NewName: newName, Status: renameStatusWouldRename,
			})
			report.Renamed++
			continue
		}

		oldName := secret.Name
		// #2695: name only — see ClassifySecret's comment. A rename is the
		// likeliest of all these callers to run concurrently with something
		// else (a bulk pass over many secrets), and it owns exactly one column.
		// #4719: the rename and its secret.updated row commit together; a refused row
		// renames nothing and is reported for this item.
		row := mutationAuditRowFor(auditCtx, evtSecretUpdated, "update", "updated", secret.ID, projectID, newName)
		row.diff = buildNameRenameDiff(oldName, newName)
		matched, uerr := c.writeSecretFieldsAudited(ctx, secret.ID, storage.SecretFieldUpdate{Name: &newName}, row)
		if errors.Is(uerr, ErrSecretMutationAuditUnavailable) {
			skip(rn.ID, oldName, newName, ErrSecretMutationAuditUnavailable.Error())
			continue
		}
		if uerr != nil || !matched {
			skip(rn.ID, oldName, newName, "storage error")
			continue
		}
		secret.Name = newName
		report.Outcomes = append(report.Outcomes, SecretRenameOutcome{
			ID: rn.ID, OldName: oldName, NewName: newName, Status: renameStatusRenamed,
		})
		report.Renamed++
	}
	return report, nil
}

// buildNameRenameDiff renders the audit before/after for a name change. Never carries a
// value — only the renamed names.
func buildNameRenameDiff(oldName, newName string) string {
	b, err := json.Marshal(map[string]map[string]string{
		"name": {"before": oldName, "after": newName},
	})
	if err != nil {
		return ""
	}
	return string(b)
}
