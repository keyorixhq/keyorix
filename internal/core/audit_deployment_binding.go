package core

import (
	"crypto/sha256"
	"encoding/hex"
)

// Deployment binding of the audit trail's signed artifacts (#5291, ADR-127).
//
// Two deployments that share key files (a copied KEK, a restored archive on a
// second host) sign checkpoints, high-water marks, retention anchors and
// published anchors with the same checkpoint key, so before this binding an
// anchor of one authenticated against the other. A deployment id in the seal
// binding (auditSealBinding.DeploymentID) moves every signed form to its v3
// layout, which names the id ahead of the v2 fields: an artifact of another
// deployment no longer authenticates.
//
// The format is dormant: nothing in this package sets a deployment id yet, so
// every artifact stays byte-identical to its v1/v2 form. Minting the id (the
// audit_deployment_id row and the in-chain marker event below) is DEPLOYBIND-2.
const (
	// auditDeploymentIDKey is the system_metadata row holding the id.
	auditDeploymentIDKey = "audit_deployment_id"
	// auditDeploymentBoundEvent is the in-chain marker that binds the trail to
	// the id its description names (auditDeploymentBoundText). Once it is in
	// the chain, a newest checkpoint, high-water mark or verification state
	// that is not bound to that id is a downgrade.
	auditDeploymentBoundEvent = "system.audit_deployment_bound"
	// auditDeploymentIDMaxLen bounds an id; validAuditDeploymentID.
	auditDeploymentIDMaxLen = 64
)

// validAuditDeploymentID reports whether id can be a deployment id: 1 to 64
// bytes of [A-Za-z0-9._-]. The charset keeps the id free of the \x00 and \x1f
// separators of the signed and stored layouts, so it cannot shift a field.
func validAuditDeploymentID(id string) bool {
	if id == "" || len(id) > auditDeploymentIDMaxLen {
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

// auditDeploymentBoundText is the description of the marker event for id; the
// verifier reads the id back from "(deployment <id>)".
func auditDeploymentBoundText(id string) string {
	return "audit trail bound to this deployment (deployment " + id + ")"
}

// auditDeploymentFingerprint names an id in messages without repeating it:
// "sha256:" and the first 12 hex digits of its SHA-256.
func auditDeploymentFingerprint(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "sha256:" + hex.EncodeToString(sum[:])[:12]
}

// fingerprintOrNone is auditDeploymentFingerprint, or "none" for no id.
func fingerprintOrNone(id string) string {
	if id == "" {
		return "none"
	}
	return auditDeploymentFingerprint(id)
}
