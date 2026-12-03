// transfer_ownership_oracle_test.go — OWNERSHIP-ORACLE-1 over REST: a caller who
// passes the route gate (scoped secrets.write) but may not transfer the secret gets
// the same status and body for every new_owner_id: an existing user, a missing one,
// and the current owner. Before the fix the last two answered 404 "new owner N not
// found" and 400 "already owned", so the refusal said which IDs are users and who
// owns the secret.
//
// No gRPC RPC reaches core.TransferSecretOwnership (the share service has none), so
// REST is the only transport to pin.
package http

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransferOwnership_UnauthorizedActorIdenticalRefusalOverREST(t *testing.T) {
	f := newOwnedShareFixture(t)
	secretID := mustShareSecretID(t, f, f.olgaShareP) // owned by olga, in P
	path := fmt.Sprintf("/api/v1/secrets/%d/transfer-ownership", secretID)

	// wendy holds secrets.write at P (passes the route gate) but is not the owner.
	targets := map[string]uint{
		"existing user": f.d.aliceID,
		"missing user":  999999,
		"current owner": f.ownerID,
	}
	type answer struct {
		code int
		body string
	}
	got := map[string]answer{}
	for label, newOwner := range targets {
		code, raw := doMachineRequest(t, f.d.srv, f.writerTok, http.MethodPost, path,
			[]byte(fmt.Sprintf(`{"new_owner_id":%d}`, newOwner)))
		require.Equal(t, http.StatusForbidden, code, "%s: %s", label, raw)
		got[label] = answer{code, raw}
	}
	want := got["existing user"]
	for label, a := range got {
		assert.Equal(t, want, a, "%s answers differently from an existing user", label)
	}

	// The owner still gets the specific answers.
	code, raw := doMachineRequest(t, f.d.srv, f.ownerTok, http.MethodPost, path, []byte(`{"new_owner_id":999999}`))
	assert.Equal(t, http.StatusNotFound, code, raw)
	code, raw = doMachineRequest(t, f.d.srv, f.ownerTok, http.MethodPost, path,
		[]byte(fmt.Sprintf(`{"new_owner_id":%d}`, f.ownerID)))
	assert.Equal(t, http.StatusBadRequest, code, raw)
}

// TestTransferOwnership_RefusalBranchesIdenticalIncludingAudit extends the test above
// to both refusal branches of transferOwnership and to the audit trail: a caller who
// may not transfer the secret gets the same status, body AND audit rows for every
// new_owner_id, on a live-owned secret (not the owner) and on an orphaned one (no
// roles.assign). The authorized caller on each branch still gets the specific answers.
func TestTransferOwnership_RefusalBranchesIdenticalIncludingAudit(t *testing.T) {
	type answer struct {
		code  int
		body  string
		audit []string
	}
	ctx := context.Background()
	// newRows returns event type, outcome and description of every audit row written
	// after the row with ID after.
	lastAuditID := func(t *testing.T, c *core.KeyorixCore) uint {
		t.Helper()
		rows, _, err := c.Storage().GetAuditLogs(ctx, &storage.AuditFilter{Page: 1, PageSize: 100000})
		require.NoError(t, err)
		var maxID uint
		for _, r := range rows {
			maxID = max(maxID, r.ID)
		}
		return maxID
	}
	newRows := func(t *testing.T, c *core.KeyorixCore, after uint) []string {
		t.Helper()
		rows, _, err := c.Storage().GetAuditLogs(ctx, &storage.AuditFilter{Page: 1, PageSize: 100000})
		require.NoError(t, err)
		var out []string
		for _, r := range rows {
			if r.ID > after {
				ok := r.Success == nil || *r.Success
				out = append(out, fmt.Sprintf("%s success=%t %s", r.EventType, ok, r.Description))
			}
		}
		slices.Sort(out)
		return out
	}

	cases := []struct {
		name   string
		orphan bool
		// targets get an identical refusal; "current owner" is 0 on an orphaned secret,
		// which the handler rejects as a missing field, so the actor names themselves.
		targets func(f *ownedShareFixture) map[string]uint
	}{
		{
			name: "live owner, non-owner actor",
			targets: func(f *ownedShareFixture) map[string]uint {
				return map[string]uint{"existing user": f.d.aliceID, "missing user": 999999, "current owner": f.ownerID, "self": f.ids["wendy"]}
			},
		},
		{
			name: "orphaned secret, actor without roles.assign", orphan: true,
			targets: func(f *ownedShareFixture) map[string]uint {
				return map[string]uint{"existing user": f.d.aliceID, "missing user": 999999, "self": f.ids["wendy"]}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newOwnedShareFixture(t)
			c := f.d.c
			secretID := mustShareSecretID(t, f, f.olgaShareP) // owned by olga, in P
			if tc.orphan {
				orphan := uint(0)
				matched, err := c.Storage().UpdateSecretFields(ctx, secretID, storage.SecretFieldUpdate{OwnerID: &orphan})
				require.NoError(t, err)
				require.True(t, matched)
			}
			path := fmt.Sprintf("/api/v1/secrets/%d/transfer-ownership", secretID)

			got := map[string]answer{}
			for label, newOwner := range tc.targets(f) {
				before := lastAuditID(t, c)
				code, raw := doMachineRequest(t, f.d.srv, f.writerTok, http.MethodPost, path,
					[]byte(fmt.Sprintf(`{"new_owner_id":%d}`, newOwner)))
				require.Equal(t, http.StatusForbidden, code, "%s: %s", label, raw)
				got[label] = answer{code, raw, newRows(t, c, before)}
			}
			want := got["existing user"]
			for label, a := range got {
				assert.Equal(t, want, a, "%s answers (status, body or audit) differently from an existing user", label)
			}
			s, err := c.Storage().GetSecret(ctx, secretID)
			require.NoError(t, err)
			if tc.orphan {
				assert.Zero(t, s.OwnerID, "a refused transfer changes nothing")
			} else {
				assert.Equal(t, f.ownerID, s.OwnerID, "a refused transfer changes nothing")
			}

			// The authorized caller gets the specific answer for a missing user: olga is
			// the live owner, and project_admin at P (roles.assign) for the orphan.
			code, raw := doMachineRequest(t, f.d.srv, f.ownerTok, http.MethodPost, path, []byte(`{"new_owner_id":999999}`))
			assert.Equal(t, http.StatusNotFound, code, raw)
			assert.Contains(t, raw, "999999 not found", raw)
		})
	}
}
