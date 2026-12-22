package rules

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Issue #5812: a NUL is refused whatever the configured policy, because the
// request-body middleware rejects any JSON body containing one.
func TestUnmet_NULIsRefusedEvenWithEveryRuleRelaxed(t *testing.T) {
	relaxed := PasswordPolicy{MinLength: 1}
	assert.Empty(t, relaxed.Unmet("plain", nil))

	unmet := relaxed.Unmet("pla\x00in", nil)
	require.Equal(t, []Requirement{ReqNoNUL}, unmet)
	assert.Equal(t, "not contain a NUL (null) character", relaxed.Describe(ReqNoNUL))

	assert.ErrorContains(t, DefaultPasswordPolicy().Validate("Str0ng!Passw0rd\x00-2026", nil), "not contain a NUL")
}
