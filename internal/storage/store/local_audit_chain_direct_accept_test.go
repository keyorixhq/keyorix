package store

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestAcceptAuditLinkedRow: the Postgres direct append keeps a row only when
// its stored entry_hash is the Go encoding's over its stored prev_hash
// (PERF-AUDIT-LOCK-1).
func TestAcceptAuditLinkedRow(t *testing.T) {
	e := &models.AuditEvent{EventType: "secret.updated", EventTime: time.Unix(1700000000, 0)}
	good := computeAuditEntryHash(e, auditGenesisHash)
	require.Error(t, acceptAuditLinkedRow(e, 0, auditGenesisHash, good), "no row")
	require.Error(t, acceptAuditLinkedRow(e, 3, auditGenesisHash, strings.Repeat("0", 64)), "foreign hash")
	require.Error(t, acceptAuditLinkedRow(e, 3, strings.Repeat("1", 64), good), "hash over another prev")
	assert.Zero(t, e.ID, "a refused row is not put on the event")
	require.NoError(t, acceptAuditLinkedRow(e, 3, auditGenesisHash, good))
	assert.Equal(t, uint(3), e.ID)
	assert.Equal(t, auditGenesisHash, e.PrevHash)
	assert.Equal(t, good, e.EntryHash)
}
