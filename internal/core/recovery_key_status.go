// recovery_key_status.go — read-only recovery-key configuration status for
// admin-facing surfaces (F6, recovery-key visibility). Never exposes the key
// itself or its hash — only whether one has been generated, which generation
// and its key id, mirroring what the startup WARN and `admin diagnose` already
// report.
package core

import (
	"context"
	"strings"
)

// RecoveryKeyStatus is a read-only summary of the local admin recovery key's
// configuration state. Never carries the key or its hash.
type RecoveryKeyStatus struct {
	Configured bool   `json:"configured"`
	Generation int    `json:"generation,omitempty"`
	KeyID      string `json:"key_id,omitempty"` // RecoveryKeyID of the stored verifier
}

// RecoveryKeyID names a recovery key by its stored verifier (the SHA-256 hex
// of the key, recoverykey.Hash): "RK-" and the verifier's first 8 hex
// characters, upper case (ADR-108 Amendment 1). 32 bits of a hash of a 260-bit
// key reveal nothing usable, so the id may be shown where the generation is:
// the recovery sheet, `admin diagnose`, /system/info, the audit event. Empty for
// a verifier shorter than 8 characters (a record not written by Keyorix).
func RecoveryKeyID(verifier string) string {
	if len(verifier) < 8 {
		return ""
	}
	return "RK-" + strings.ToUpper(verifier[:8])
}

// GetRecoveryKeyStatus reports whether a recovery key has been generated on
// this install, and if so, its generation (rotation count).
func (c *KeyorixCore) GetRecoveryKeyStatus(ctx context.Context) (*RecoveryKeyStatus, error) {
	rec, found, err := c.storage.GetRecoveryKeyRecord(ctx)
	if err != nil {
		return nil, err
	}
	if !found {
		return &RecoveryKeyStatus{Configured: false}, nil
	}
	return &RecoveryKeyStatus{Configured: true, Generation: rec.KeyVersion, KeyID: RecoveryKeyID(rec.KeyHash)}, nil
}
