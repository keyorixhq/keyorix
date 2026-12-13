package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A database error reading the witness's head row leaves the file alone and
// records nothing.
func TestAuditWitness_DatabaseErrorLeavesTheWitness(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	launderCertify(t, h.c, h.clk)
	witness := readWitnessFile(t, h.w)
	cp, b, _, ok := parseAuditHighWaterSealed(witness)
	require.True(t, ok)
	h.close(t)
	why, err := h.c.auditWitnessAboveDatabase(context.Background(), cp, b)
	require.Error(t, err)
	assert.Empty(t, why)
	assert.Equal(t, witness, readWitnessFile(t, h.w))
}
