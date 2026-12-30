package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #6100: a seal line that does not parse may have been a restart record, so
// the notice names nothing and says so, rather than vanishing from list and
// export responses. A valid restart record beside it changes nothing.
func TestAuditIntegrityNotice_MalformedSealLineSaysUnauthenticated(t *testing.T) {
	t.Parallel()
	for name, bad := range map[string]string{
		"not the aseal shape":  "garbage",
		"payload not base64":   strings.Join([]string{"aseal-v1", "!!!", "v1", "00"}, auditVerifyStateSep),
		"payload not JSON":     strings.Join([]string{"aseal-v1", "bm90IGpzb24", "v1", "00"}, auditVerifyStateSep),
		"wrong field count":    strings.Join([]string{"aseal-v1", "e30", "v1"}, auditVerifyStateSep),
		"restart line garbled": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			c, _ := newCheckpointCore(t)
			seedRestartRecords(t, c, false, restartRec(1, 2, 1, 1041, 18))
			good, _, err := c.storage.GetSystemMetadata(ctx, auditSealsKey)
			require.NoError(t, err)
			n, err := c.AuditIntegrityNotice(ctx)
			require.NoError(t, err)
			require.NotNil(t, n)
			require.False(t, n.Unauthenticated, "precondition: the valid record alone names its segment")

			val := good + "\n" + bad
			if bad == "" {
				val = good[:len(good)-3] // the restart line itself, cut short
			}
			require.NoError(t, c.storage.SetSystemMetadata(ctx, auditSealsKey, val))
			n, err = c.AuditIntegrityNotice(ctx)
			require.NoError(t, err)
			require.NotNil(t, n, "a malformed seal line must not remove the notice")
			assert.True(t, n.Unauthenticated)
			assert.Empty(t, n.Segments)
			assert.Equal(t, auditUnauthenticatedNotice, n.Message)
		})
	}
}

// Only a malformed line, no restart record parsed: still the notice.
func TestAuditIntegrityNotice_OnlyMalformedLineSaysUnauthenticated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, _ := newCheckpointCore(t)
	require.NoError(t, c.storage.SetSystemMetadata(ctx, auditSealsKey, "aseal-v1"+auditVerifyStateSep+"%%%"))
	n, err := c.AuditIntegrityNotice(ctx)
	require.NoError(t, err)
	require.NotNil(t, n)
	assert.True(t, n.Unauthenticated)
}
