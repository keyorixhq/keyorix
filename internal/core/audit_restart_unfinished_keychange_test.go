package core

// ADR-134 §10.2 row 20: the audit key transition that rotate-kek and
// migrate-provider run before writing any key file refuses while a segment
// restart is unfinished; the commands' own runs are in server/admin
// (restart_unfinished_refusal_test.go).

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRestart_KeyTransitionWhileUnfinished_Refused(t *testing.T) {
	f, digest := unfinishedRestart(t)
	newKey := bytes.Repeat([]byte{7}, 32)
	read := func(key string) (string, bool) {
		val, found, err := f.c.storage.GetSystemMetadata(f.ctx, key)
		require.NoError(t, err)
		return val, found
	}
	transitions, transitionsFound := read(auditKeyTransitionsKey)

	err := f.c.PrepareAuditKeyTransition(f.ctx, newKey, "v2")
	require.Error(t, err, "a key change while the restart is unfinished must be refused")
	assert.Contains(t, err.Error(), "segment restart #1 is unfinished")
	assert.Contains(t, err.Error(), "--resume-seal "+digest)
	gotTransitions, gotFound := read(auditKeyTransitionsKey)
	assert.Equal(t, transitionsFound, gotFound, "no key transition record written")
	assert.Equal(t, transitions, gotTransitions, "no key transition record written")
	_, stateFound := read(auditVerifyStateKey)
	assert.False(t, stateFound, "no verification state saved: the restart stays resumable")
	f.requireUnfinished(digest)

	_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.NoError(t, err)
	require.NoError(t, f.c.PrepareAuditKeyTransition(f.ctx, newKey, "v2"), "after --resume-seal the key change runs")
}
