package auditverify

import (
	"crypto/sha256"
	"encoding/hex"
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
