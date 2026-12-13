package auditverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
)

// Deployment binding (#5291, ADR-127): mirrors
// internal/core/audit_deployment_binding.go. A trail bound to a deployment
// signs its checkpoints, high-water mark, retention anchor and exported
// anchors in the v3 forms, which name the deployment id, so an artifact of
// another deployment that shares the key files does not authenticate here.
const (
	// DeploymentIDKey is the system_metadata row holding the deployment id.
	DeploymentIDKey = "audit_deployment_id"
	// deploymentBoundEvent is the in-chain marker binding the trail to an id.
	deploymentBoundEvent = "system.audit_deployment_bound"
	// deploymentIDMaxLen matches internal/core.auditDeploymentIDMaxLen.
	deploymentIDMaxLen = 64
)

// deploymentBoundRE reads the id back from the marker's description
// (internal/core.auditDeploymentBoundText).
var deploymentBoundRE = regexp.MustCompile(`\(deployment ([A-Za-z0-9._-]{1,64})\)$`)

// ValidDeploymentID reports whether id can be a deployment id: 1 to 64 bytes
// of [A-Za-z0-9._-] (internal/core.validAuditDeploymentID). The charset keeps
// the separators of the signed and stored layouts out of an id.
func ValidDeploymentID(id string) bool {
	if id == "" || len(id) > deploymentIDMaxLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		switch b := id[i]; {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '.', b == '_', b == '-':
		default:
			return false
		}
	}
	return true
}

// deploymentFromMarker returns the id a marker description names; ok is false
// on a description that names none (an unreadable marker).
func deploymentFromMarker(desc string) (string, bool) {
	m := deploymentBoundRE.FindStringSubmatch(desc)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// DeploymentFingerprint names an id in a message without repeating it, which
// matters when the id comes from an attacker-supplied anchor: "sha256:" and
// the first 12 hex digits of its SHA-256.
func DeploymentFingerprint(id string) string {
	if id == "" {
		return "none"
	}
	sum := sha256.Sum256([]byte(id))
	return "sha256:" + hex.EncodeToString(sum[:])[:12]
}

// DeploymentStatus reports the trail's deployment binding (#5291).
type DeploymentStatus struct {
	// Bound: the trail carries a deployment binding marker (or, after a
	// purge removed it, a signed v3 retention anchor).
	Bound bool `json:"bound"`
	// MarkerEventID is the newest binding marker event, 0 when none survives.
	MarkerEventID uint64 `json:"marker_event_id,omitempty"`
	// Fingerprint names the bound id (DeploymentFingerprint).
	Fingerprint string `json:"fingerprint,omitempty"`
	// Expected is where the id the trail must be bound to came from:
	// "pinned" (Options.DeploymentID) or "unpinned" (the database row).
	Expected string `json:"expected,omitempty"`
}

// bindDeployment settles which deployment the trail is bound to, checks it
// against the expected id (Options.DeploymentID, else the audit_deployment_id
// row) and binds result.seals to it, so every later signature check uses the
// v3 forms. It needs no key: the marker is part of the hash chain.
func bindDeployment(ctx context.Context, db *DB, opts Options, result *Result) error {
	row, rowFound, err := db.GetSystemMetadata(ctx, DeploymentIDKey)
	if err != nil {
		return err
	}
	if result.deploymentMarkerID != 0 && result.deploymentMarker == "" {
		result.escalate(VerdictBroken, fmt.Sprintf(
			"audit event #%d, the deployment binding marker, names no readable deployment id", result.deploymentMarkerID))
		return nil
	}
	bound := result.deploymentMarker
	if bound == "" {
		bound = result.retentionAnchorDeployment // a purge removed the marker
	}
	if bound == "" {
		if opts.DeploymentID != "" {
			result.escalate(VerdictBroken, fmt.Sprintf(
				"--deployment-id expects the audit trail of deployment %s, but this trail is not bound to any deployment "+
					"(a copy from before the binding, or another deployment's)", DeploymentFingerprint(opts.DeploymentID)))
		}
		result.deploymentNotProven = append(result.deploymentNotProven,
			"that the checkpoints and anchors belong to this deployment: the audit trail is not bound to a deployment, "+
				"so those of another deployment that shares these key files would authenticate here")
		return nil
	}
	result.Deployment = DeploymentStatus{Bound: true, MarkerEventID: result.deploymentMarkerID, Fingerprint: DeploymentFingerprint(bound), Expected: "unpinned"}
	if opts.DeploymentID != "" {
		result.Deployment.Expected = "pinned"
	} else {
		result.deploymentNotProven = append(result.deploymentNotProven,
			"that this is the expected deployment's trail: the deployment id was read from the database under test "+
				"(unpinned); pass --deployment-id to pin it")
	}
	switch {
	case opts.DeploymentID != "" && opts.DeploymentID != bound:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"the audit trail is bound to deployment %s, but --deployment-id expects %s: this is another deployment's trail",
			DeploymentFingerprint(bound), DeploymentFingerprint(opts.DeploymentID)))
	case !rowFound:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"the audit trail is bound to deployment %s (%s), but the audit_deployment_id row is missing", DeploymentFingerprint(bound), bindingSource(result)))
	case row != bound:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"the audit_deployment_id row names deployment %s, but the audit trail is bound to %s (%s)",
			DeploymentFingerprint(row), DeploymentFingerprint(bound), bindingSource(result)))
	case result.retentionAnchorDeployment != "" && result.retentionAnchorDeployment != bound:
		result.escalate(VerdictBroken, fmt.Sprintf(
			"the signed retention anchor is bound to deployment %s, but the audit trail to %s: an anchor from another deployment",
			DeploymentFingerprint(result.retentionAnchorDeployment), DeploymentFingerprint(bound)))
	}
	if result.seals.N >= 0 {
		result.seals.DeploymentID = bound
	}
	return nil
}

// bindingSource names what binds the trail, for a message.
func bindingSource(result *Result) string {
	if result.deploymentMarkerID != 0 {
		return fmt.Sprintf("marker audit event #%d", result.deploymentMarkerID)
	}
	return "the signed retention anchor, after a purge removed the marker"
}

// deploymentMismatch explains why the artifact what, bound to got, does not
// belong to the trail's binding (result.seals.DeploymentID).
func deploymentMismatch(what, got string, result *Result) string {
	want := result.seals.DeploymentID
	switch {
	case want == "":
		return fmt.Sprintf("%s is bound to deployment %s, but the audit trail holds no deployment binding: it comes from another "+
			"deployment that shares the key files, or the binding marker was removed", what, DeploymentFingerprint(got))
	case got == "":
		return fmt.Sprintf("%s is not bound to a deployment although the audit trail is bound to %s (%s): "+
			"an artifact from before the binding was put back (downgrade)", what, DeploymentFingerprint(want), bindingSource(result))
	}
	return fmt.Sprintf("%s is bound to deployment %s, but the audit trail to %s: an artifact from another deployment",
		what, DeploymentFingerprint(got), DeploymentFingerprint(want))
}
