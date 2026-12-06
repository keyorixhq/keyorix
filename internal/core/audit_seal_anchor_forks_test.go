// audit_seal_anchor_forks_test.go — the plan names anchors under the current
// seal list that certify the same count but different heads
// (auditLossDirAnchorForks, audit_seal_accept_anchors.go).
package core

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Two anchors under the current seal list with the same count and different
// heads are named in the plan (a fork or a rollback between replicas); the
// same head twice, or an anchor under an earlier seal list, is not.
func TestAuditLossDirAnchorForks(t *testing.T) {
	a := func(path string, events int64, head uint, hash string, seals int) auditDirAnchor {
		return auditDirAnchor{path: path, seals: seals, a: &AuditLossAnchor{ChainedEvents: events, HeadID: head, HeadHash: hash}}
	}
	same := []auditDirAnchor{a("/a/x.json", 10, 10, "aa", 1), a("/b/x.json", 10, 10, "aa", 1), a("/c/old.json", 10, 9, "bb", 0)}
	assert.Empty(t, auditLossDirAnchorForks(same, 1))

	forks := auditLossDirAnchorForks(append(same, a("/d/y.json", 10, 11, "cc", 1)), 1)
	require.Len(t, forks, 2)
	assert.Contains(t, forks[0], "anchor files /a/x.json (head #10")
	assert.Contains(t, forks[0], "/d/y.json (head #11")
	assert.Contains(t, forks[0], "both certify 10 events but name different heads")
	p := &AuditLossPlan{AnchorDirs: []AuditAnchorDirReport{{Path: "/a"}}, AnchorForks: forks}
	assert.Contains(t, strings.Join(describeAnchorDirs(p.AnchorDirs, nil, p.AnchorForks), "\n"), "name different heads")
}
