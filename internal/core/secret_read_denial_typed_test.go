package core

// CORE-REFUSAL-TAILS-2 item 3: ClassifySecretReadDenial decides a gate or
// permission refusal by its sentinel (errors.Is), never by what its message says.

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClassifySecretReadDenial_ByTypeNotByText(t *testing.T) {
	typed := []struct {
		name string
		err  error
		want SecretReadDenialReason
	}{
		{"gate refusal", classificationGateDeniedf("secret %q is restricted: a recent MFA verification is required", "x"), SecretReadDeniedClassificationGate},
		{"gate refusal in other words", classificationGateDeniedf("a translated message"), SecretReadDeniedClassificationGate},
		{"wrapped gate refusal", fmt.Errorf("read: %w", classificationGateDeniedf("a translated message")), SecretReadDeniedClassificationGate},
		{"permission refusal", permissionDeniedf("permission denied: insufficient permissions"), SecretReadDeniedForbidden},
		{"permission refusal in other words", permissionDeniedf("a translated refusal"), SecretReadDeniedForbidden},
		{"wrapped permission refusal", fmt.Errorf("read: %w", permissionDeniedf("x")), SecretReadDeniedForbidden},
		{"bare sentinel", fmt.Errorf("x: %w", ErrPermissionDenied), SecretReadDeniedForbidden},
	}
	for _, tc := range typed {
		assert.Equal(t, tc.want, ClassifySecretReadDenial(tc.err), tc.name)
	}

	// Text alone is no verdict. The gate's "could not verify" storage failure
	// carries the "is restricted:" text but is a failed read, not a refusal.
	for _, msg := range []string{
		`secret "x" is restricted: a recent MFA verification is required`,
		`secret "x" is restricted: could not verify MFA step-up: connection reset`,
		"permission denied: insufficient permissions",
		"insufficient permissions",
		"access denied",
		"not authorized",
		"open /etc/keyorix/dek.key: permission denied",
	} {
		assert.Equal(t, SecretReadDeniedInternalError, ClassifySecretReadDenial(errors.New(msg)), msg)
	}
}
