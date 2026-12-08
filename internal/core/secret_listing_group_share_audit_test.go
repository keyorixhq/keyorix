package core

// secret_listing_group_share_audit_test.go — the no-role secret listing names the
// secrets a share to the caller's group makes readable (groupSharedSecretRows). Its
// batch read decision is a share elevation per secret, but the action performed is
// one list call: it must be audited as ONE share_access_elevated row (action
// secrets.list), never as one "secrets.read performed" row per listed secret, with or
// without a transport recorder on ctx (#3456, share_list_elevation_audit.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// newGroupShareListAuditWorld: project P, an owner, a recipient who is a member of P
// with a role that grants nothing (tier 3 of the listing), a group the recipient
// belongs to, and n secrets in P each read-shared to that group.
func newGroupShareListAuditWorld(t *testing.T, n int) *shareListAuditWorld {
	t.Helper()
	w := newC4World(t, "sqlite")
	db := w.db
	rNone := w.role(false)
	p := w.project()
	e := w.env(p.ID)
	owner, recipient := w.user(), w.user()
	require.NoError(t, db.Create(&models.UserRole{UserID: recipient.ID, RoleID: rNone.ID, ProjectID: p.ID}).Error)
	g := w.group()
	require.NoError(t, db.Create(&models.UserGroup{UserID: recipient.ID, GroupID: g.ID}).Error)
	sw := &shareListAuditWorld{w: w, recipient: recipient.ID}
	for i := range n {
		s := &models.SecretNode{
			Name: fmt.Sprintf("group-shared-%d", i), ProjectID: p.ID, EnvironmentID: e.ID, IsSecret: true, Type: "generic",
			Status: "active", OwnerID: owner.ID, CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
		require.NoError(t, db.Create(s).Error)
		sh := &models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read"}
		require.NoError(t, db.Create(sh).Error)
		sw.secrets = append(sw.secrets, s.ID)
		sw.shares = append(sw.shares, sh.ID)
	}
	return sw
}

func TestListReadableSecrets_GroupShareListWritesOneElevationRow(t *testing.T) {
	const n = 5
	sw := newGroupShareListAuditWorld(t, n)
	ctx := context.Background()
	filter := &models.SecretListFilter{Page: 1, PageSize: 100}

	before := sbAuditHighWater(t, sw.w.db)
	resp, err := sw.w.core.ListReadableSecrets(ctx, sw.recipient, sw.recipient, filter)
	require.NoError(t, err)
	require.Len(t, resp.Secrets, n, "every group-shared secret is listed")

	rows := sw.elevationRows(t, before)
	require.Len(t, rows, 1, "one list call writes one share_access_elevated row, not one per group-shared secret")
	r := rows[0]
	require.NotNil(t, r.UserID)
	assert.Equal(t, sw.recipient, *r.UserID)
	assert.Nil(t, r.SecretNodeID, "the summary row covers several secrets; no secret was read")
	var d struct {
		Action     string `json:"action"`
		Permission string `json:"permission"`
		Count      int    `json:"count"`
		Elevations []struct {
			SecretID uint `json:"secret_id"`
			ShareID  uint `json:"share_id"`
		} `json:"elevations"`
	}
	require.NoError(t, json.Unmarshal([]byte(r.Diff), &d), r.Diff)
	assert.Equal(t, "secrets.list", d.Action)
	assert.Equal(t, permSecretsRead, d.Permission)
	assert.Equal(t, n, d.Count)
	gotSecrets := make([]uint, 0, len(d.Elevations))
	gotShares := make([]uint, 0, len(d.Elevations))
	for _, e := range d.Elevations {
		gotSecrets = append(gotSecrets, e.SecretID)
		gotShares = append(gotShares, e.ShareID)
	}
	assert.ElementsMatch(t, sw.secrets, gotSecrets)
	assert.ElementsMatch(t, sw.shares, gotShares)

	// The dashboard count is the same listing: one more row at most, none per secret.
	total, _, err := sw.w.core.CountReadableSecrets(ctx, sw.recipient, sw.recipient)
	require.NoError(t, err)
	assert.EqualValues(t, n, total)
	rows = sw.elevationRows(t, before)
	assert.LessOrEqual(t, len(rows), 2, "the count call writes at most one more row")

	// The gRPC shape: a transport recorder on ctx, committed after the RPC succeeded.
	// The list's elevations are its own summary row, never per-secret rows committed
	// through the transport's recorder.
	rctx, rec := WithShareElevationRecorder(ctx)
	listed, err := sw.w.core.ListSecretsWithSharingInfo(rctx, sw.recipient, filter)
	require.NoError(t, err)
	require.Len(t, listed.Secrets, n)
	sw.w.core.CommitShareElevations(rctx, rec)

	for _, row := range sw.elevationRows(t, before) {
		assert.Nil(t, row.SecretNodeID, "no per-secret \"secrets.read performed\" row: %s", row.Description)
	}
}

// UserPermission counts only the group memberships that apply to the secret's project,
// as the read decision does: a write share reached through a membership scoped to
// another project is not reported, so the row says read, not write.
func TestListReadableSecrets_GroupSharePermissionScopedToSecretProject(t *testing.T) {
	w := newC4World(t, "sqlite")
	ctx := context.Background()
	owner, alice := w.user(), w.user()
	p, pOther := w.project(), w.project()
	e := w.env(p.ID)
	empty := w.role(false)
	require.NoError(t, w.db.Create(&models.UserRole{UserID: alice.ID, RoleID: empty.ID, ProjectID: p.ID}).Error)
	sec := &models.SecretNode{Name: "scoped", ProjectID: p.ID, EnvironmentID: e.ID, IsSecret: true, Type: "generic",
		Status: "active", OwnerID: owner.ID, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	require.NoError(t, w.db.Create(sec).Error)
	gRead, gWrite := w.group(), w.group()
	require.NoError(t, w.db.Create(&models.UserGroup{UserID: alice.ID, GroupID: gRead.ID}).Error)
	require.NoError(t, w.db.Create(&models.UserGroup{UserID: alice.ID, GroupID: gWrite.ID, ProjectID: pOther.ID}).Error)
	require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: sec.ID, OwnerID: owner.ID, RecipientID: gRead.ID, IsGroup: true, Permission: "read"}).Error)
	require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: sec.ID, OwnerID: owner.ID, RecipientID: gWrite.ID, IsGroup: true, Permission: "write"}).Error)

	resp, err := w.core.ListReadableSecrets(ctx, alice.ID, alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
	require.NoError(t, err)
	var row *models.SecretWithSharingInfo
	for _, s := range resp.Secrets {
		if s.ID == sec.ID {
			row = s
		}
	}
	require.NotNil(t, row, "the read share through the global membership lists the secret")
	assert.Equal(t, "read", row.UserPermission)
	canWrite, err := w.core.CanUserModifySecret(ctx, sec.ID, alice.ID)
	require.NoError(t, err)
	assert.False(t, canWrite, "the server refuses the write the row must not offer")
}
