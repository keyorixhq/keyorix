package core

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// INV-CORE-audit-description-drops-bidi-new-events-only: sanitizeAuditText drops the
// bidirectional formatting characters for events written from this version on, and rows
// written before keep verifying because verification recomputes over stored bytes.

// bidiFormattingRunes is the set the description sanitizer must drop, spelled out here
// rather than read from textsafety so a change to that set shows up in this test.
var bidiFormattingRunes = []rune{
	0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
	0x2066, 0x2067, 0x2068, 0x2069,
	0x200E, 0x200F,
	0x061C,
}

// sanitizeAuditTextBeforeBidiDrop is sanitizeAuditText as it was before the bidi
// formatting characters were added to its drop set. It produces the descriptions that
// rows written by earlier versions hold.
func sanitizeAuditTextBeforeBidiDrop(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func TestSanitizeAuditText_DropsBidiFormatting(t *testing.T) {
	t.Parallel()
	for _, r := range bidiFormattingRunes {
		in := "secret a" + string(r) + "b"
		if got := sanitizeAuditText(in); got != "secret ab" {
			t.Errorf("sanitizeAuditText(%q) = %q; want %q", in, got, "secret ab")
		}
	}
	// Right-to-left letters and other printable text are kept: only the formatting
	// characters go.
	for _, keep := range []string{"سر-مفتاح", "סוד", "café ✓", "a\u200Db"} {
		if got := sanitizeAuditText(keep); got != keep {
			t.Errorf("sanitizeAuditText(%q) = %q; want it unchanged", keep, got)
		}
	}
}

// The stored description of an event written through the real writer carries no bidi
// formatting character, and the rest of the text is unchanged.
func TestAuditDescription_StoredRowHasNoBidiFormatting(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newCheckpointCore(t)
	uid := uint(7)

	require.True(t, c.writeAuditEventFull(ctx, "secret.created", &uid, nil, nil, "10.0.0.1",
		"user alice created secret invoice\u202Etxt.exe"))

	var row models.AuditEvent
	require.NoError(t, db.Order("id DESC").First(&row).Error)
	require.Equal(t, "user alice created secret invoicetxt.exe", row.Description)
	for _, r := range bidiFormattingRunes {
		require.NotContains(t, row.Description, string(r))
	}
}

// writeAuditEventBeforeBidiDrop appends an event the way writeAuditEventFull did before
// the change: same fields, description cleaned by the previous sanitizer, through the
// same storage call.
func writeAuditEventBeforeBidiDrop(t *testing.T, c *KeyorixCore, uid uint, desc string) {
	t.Helper()
	tr := true
	require.NoError(t, c.storage.LogAuditEvent(context.Background(), &models.AuditEvent{
		EventType:   "secret.created",
		UserID:      &uid,
		IPAddress:   "10.0.0.1",
		Description: sanitizeAuditTextBeforeBidiDrop(desc),
		Success:     &tr,
		EventTime:   time.Now(),
		ActorType:   "user",
	}))
}

// buildMixedBidiChain writes rows the way the previous version did and rows the way this
// version does, interleaved as during a rolling upgrade where both versions write to one
// database. It returns the ids of the rows written the old way.
func buildMixedBidiChain(t *testing.T) (*KeyorixCore, *gorm.DB, []uint) {
	t.Helper()
	ctx := context.Background()
	c, db := newCheckpointCore(t)
	uid := uint(7)
	desc := "user alice created secret invoice\u202Etxt.exe \u2066x\u2069"

	var oldIDs []uint
	lastID := func() uint {
		var row models.AuditEvent
		require.NoError(t, db.Order("id DESC").First(&row).Error)
		return row.ID
	}
	for range 2 {
		writeAuditEventBeforeBidiDrop(t, c, uid, desc)
		oldIDs = append(oldIDs, lastID())
		require.True(t, c.writeAuditEventFull(ctx, "secret.created", &uid, nil, nil, "10.0.0.1", desc))
	}

	var rows []models.AuditEvent
	require.NoError(t, db.Order("id ASC").Find(&rows).Error)
	require.Len(t, rows, 4)
	for _, row := range rows {
		isOld := row.ID == oldIDs[0] || row.ID == oldIDs[1]
		require.Equal(t, isOld, strings.ContainsRune(row.Description, 0x202E),
			"row %d: old rows keep U+202E, new rows drop it", row.ID)
	}
	return c, db, oldIDs
}

// A chain holding rows written before and after the change verifies, through the
// server's verifier and through the offline verifier's independent hash
// (auditverify.ComputeEntryHash, used by `keyorix-server admin verify-audit`), which
// recompute over the stored bytes and never re-sanitize them.
func TestAuditChain_RowsWrittenBeforeBidiDropStillVerify(t *testing.T) {
	t.Parallel()
	c, db, _ := buildMixedBidiChain(t)

	v, err := c.VerifyAuditChain(context.Background())
	require.NoError(t, err)
	require.True(t, v.Valid, "mixed chain must verify: %s", v.Reason)
	require.EqualValues(t, 4, v.ChainedEvents)

	var rows []models.AuditEvent
	require.NoError(t, db.Order("id ASC").Find(&rows).Error)
	prev := rows[0].PrevHash // genesis value
	for i := range rows {
		e := &rows[i]
		require.Equal(t, prev, e.PrevHash, "row %d links to the previous row", e.ID)
		require.Equal(t, e.EntryHash, store.ComputeAuditEntryHash(e, e.PrevHash), "row %d (server hash)", e.ID)
		require.Equal(t, e.EntryHash, auditverify.ComputeEntryHash(auditverifyRow(e), e.PrevHash), "row %d (offline hash)", e.ID)
		prev = e.EntryHash
	}

	// A signed checkpoint over the mixed chain, then a further new row: still valid.
	ctx := context.Background()
	_, written, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)
	uid := uint(7)
	require.True(t, c.writeAuditEventFull(ctx, "secret.created", &uid, nil, nil, "10.0.0.1", "after checkpoint \u202Ex"))
	v, err = c.VerifyAuditChain(ctx)
	require.NoError(t, err)
	require.True(t, v.Valid, "mixed chain with a checkpoint must verify: %s", v.Reason)
	require.EqualValues(t, 5, v.ChainedEvents)
}

// Positive controls: the verifier still fails on a changed stored byte of a row written
// before the change, and it fails if such a row's bidi characters are removed after the
// fact, which is why the drop applies to new events only.
func TestAuditChain_RowsWrittenBeforeBidiDrop_TamperDetected(t *testing.T) {
	t.Parallel()
	cases := map[string]func(desc string) string{
		"one byte changed": func(d string) string { return strings.Replace(d, "alice", "alicf", 1) },
		"bidi removed":     sanitizeAuditText,
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, db, oldIDs := buildMixedBidiChain(t)
			target := oldIDs[1]
			var row models.AuditEvent
			require.NoError(t, db.First(&row, target).Error)
			changed := tamper(row.Description)
			require.NotEqual(t, row.Description, changed)
			require.NoError(t, db.Exec("UPDATE audit_events SET description = ? WHERE id = ?", changed, target).Error)

			v, err := c.VerifyAuditChain(context.Background())
			require.NoError(t, err)
			require.False(t, v.Valid, "an altered stored description must break verification")
			require.NotNil(t, v.FirstBrokenID)
			require.Equal(t, target, *v.FirstBrokenID)
		})
	}
}

func auditverifyRow(e *models.AuditEvent) *auditverify.AuditEventRow {
	u := func(p *uint) *uint64 {
		if p == nil {
			return nil
		}
		v := uint64(*p)
		return &v
	}
	var hashVersion *int64
	if e.HashVersion != nil {
		v := int64(*e.HashVersion)
		hashVersion = &v
	}
	return &auditverify.AuditEventRow{
		ID: uint64(e.ID), EventType: e.EventType, UserID: u(e.UserID), SecretNodeID: u(e.SecretNodeID),
		ProjectID: u(e.ProjectID), IPAddress: e.IPAddress, Description: e.Description, Success: e.Success,
		EventTime: e.EventTime, Diff: e.Diff, ImpersonatedBy: u(e.ImpersonatedBy), ActingAs: u(e.ActingAs),
		Impersonation: e.Impersonation, ActorType: e.ActorType, PrevHash: e.PrevHash, EntryHash: e.EntryHash,
		MachineIdentityID: u(e.MachineIdentityID), HashVersion: hashVersion,
	}
}
