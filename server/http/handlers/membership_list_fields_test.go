package handlers

// MEMBERSHIP-API-FIELDS-1: the memberships and invitations list responses carry
// additive fields (membership_state, user_email / invitee_email) so a client can
// say why an invite is stuck and who a member is. The emails of other users are
// shown only to a caller holding users.read at the project; without it the field
// is omitted (never a 403).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
)

type mafWorld struct {
	cs        *core.KeyorixCore
	db        *gorm.DB
	h         *CatalogHandler
	projectID uint
}

func newMAFWorld(t *testing.T) *mafWorld {
	t.Helper()
	cs, db := freshCoreS12WithAdmin(t)
	proj, err := cs.CreateProject(t.Context(), "maf-project", "")
	require.NoError(t, err)
	return &mafWorld{cs: cs, db: db, h: NewCatalogHandler(cs), projectID: proj.ID}
}

// member seeds a user and a membership row in the given state.
func (w *mafWorld) member(t *testing.T, name, state string) *models.User {
	t.Helper()
	u := &models.User{Username: name, UsernameFolded: name, Email: name + "@example.com", EmailFolded: name + "@example.com", AccountState: "active"}
	require.NoError(t, w.db.Create(u).Error)
	require.NoError(t, w.db.Create(&models.ProjectMembership{
		ProjectID: w.projectID, UserID: u.ID, Role: "viewer", State: state, InvitedBy: 1, InvitedAt: time.Now().UTC(),
	}).Error)
	return u
}

func (w *mafWorld) get(t *testing.T, path string, fn http.HandlerFunc, asUser uint) map[string]any {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r = withChiParam(r, "id", fmt.Sprintf("%d", w.projectID))
	if asUser != 0 {
		r = withUserCtxID(r, asUser, "caller")
	}
	rec := httptest.NewRecorder()
	fn(rec, r)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	return env.Data
}

func rows(t *testing.T, data map[string]any, key string) []map[string]any {
	t.Helper()
	raw, ok := data[key].([]any)
	require.True(t, ok, "data.%s must be an array, got %T", key, data[key])
	out := make([]map[string]any, 0, len(raw))
	for _, e := range raw {
		out = append(out, e.(map[string]any))
	}
	return out
}

func TestListProjectMemberships_StateAndEmail_MAF1(t *testing.T) {
	t.Parallel()
	w := newMAFWorld(t)
	a := w.member(t, "maf-invited", "invited")
	b := w.member(t, "maf-active", "active")

	got := rows(t, w.get(t, "/", w.h.ListProjectMemberships, 1), "memberships")
	require.Len(t, got, 2)
	byUser := map[float64]map[string]any{}
	for _, row := range got {
		byUser[row["UserID"].(float64)] = row
	}
	assert.Equal(t, "invited", byUser[float64(a.ID)]["membership_state"])
	assert.Equal(t, a.Email, byUser[float64(a.ID)]["user_email"])
	assert.Equal(t, "active", byUser[float64(b.ID)]["membership_state"])
	assert.Equal(t, b.Email, byUser[float64(b.ID)]["user_email"])
	// Additive only: the existing fields keep their names, types and values.
	assert.Equal(t, "invited", byUser[float64(a.ID)]["State"])
	assert.Equal(t, "viewer", byUser[float64(a.ID)]["Role"])
	assert.Contains(t, byUser[float64(a.ID)], "ProjectID")
}

func TestListProjectMemberships_StaleCarriesFields_MAF1(t *testing.T) {
	t.Parallel()
	w := newMAFWorld(t)
	u := &models.User{Username: "maf-stale", UsernameFolded: "maf-stale", Email: "maf-stale@example.com", EmailFolded: "maf-stale@example.com", AccountState: "active"}
	require.NoError(t, w.db.Create(u).Error)
	require.NoError(t, w.db.Create(&models.ProjectMembership{
		ProjectID: w.projectID, UserID: u.ID, Role: "viewer", State: "invited", InvitedBy: 1,
		InvitedAt: time.Now().UTC().Add(-10 * 24 * time.Hour),
	}).Error)

	got := rows(t, w.get(t, "/?stale=true", w.h.ListProjectMemberships, 1), "memberships")
	require.Len(t, got, 1)
	assert.Equal(t, "invited", got[0]["membership_state"])
	assert.Equal(t, u.Email, got[0]["user_email"])
}

// The caller may list memberships but holds no users.read: the list still
// answers 200 with the state, and the emails of other users are omitted.
func TestListProjectMemberships_NoUsersRead_OmitsEmail_MAF1(t *testing.T) {
	t.Parallel()
	w := newMAFWorld(t)
	w.member(t, "maf-other", "active")
	nobody := &models.User{Username: "maf-nobody", UsernameFolded: "maf-nobody", Email: "maf-nobody@example.com", EmailFolded: "maf-nobody@example.com", AccountState: "active"}
	require.NoError(t, w.db.Create(nobody).Error)

	for name, caller := range map[string]uint{"no grants": nobody.ID, "no identity": 0} {
		got := rows(t, w.get(t, "/", w.h.ListProjectMemberships, caller), "memberships")
		require.Len(t, got, 1, name)
		assert.Equal(t, "active", got[0]["membership_state"], name)
		assert.NotContains(t, got[0], "user_email", name)
	}
}

// One batched email lookup: the number of user-table reads must not grow with
// the number of rows.
func TestListProjectMemberships_EmailLookupIsBatched_MAF1(t *testing.T) {
	queries := func(n int) int {
		w := newMAFWorld(t)
		for i := range n {
			w.member(t, fmt.Sprintf("maf-batch-%d-%d", n, i), "invited")
		}
		var mu sync.Mutex
		var count int
		require.NoError(t, w.db.Callback().Query().After("gorm:query").Register(fmt.Sprintf("maf1-count-%d", n), func(d *gorm.DB) {
			if d.Statement.Table == "users" {
				mu.Lock()
				count++
				mu.Unlock()
			}
		}))
		got := rows(t, w.get(t, "/", w.h.ListProjectMemberships, 1), "memberships")
		require.Len(t, got, n)
		for _, row := range got {
			require.NotEmpty(t, row["user_email"])
		}
		mu.Lock()
		defer mu.Unlock()
		return count
	}
	small, large := queries(2), queries(50)
	assert.LessOrEqual(t, large, small, "user-table reads must not grow with rows (2 rows: %d, 50 rows: %d)", small, large)
}

func TestListInvitations_StateAndEmail_MAF1(t *testing.T) {
	t.Parallel()
	w := newMAFWorld(t)
	now := time.Now().UTC()
	exp := now.Add(48 * time.Hour)
	require.NoError(t, w.db.Create(&models.ProjectInvitation{ProjectID: w.projectID, Email: "pending@example.com", Role: "viewer", State: core.InvitationPending, InvitedBy: 1, ExpiresAt: &exp}).Error)
	require.NoError(t, w.db.Create(&models.ProjectInvitation{ProjectID: w.projectID, Email: "revoked@example.com", Role: "viewer", State: core.InvitationRevoked, InvitedBy: 1}).Error)

	got := rows(t, w.get(t, "/", w.h.ListInvitations, 1), "invitations")
	require.Len(t, got, 2)
	byEmail := map[string]map[string]any{}
	for _, row := range got {
		byEmail[row["Email"].(string)] = row
	}
	assert.Equal(t, "pending", byEmail["pending@example.com"]["membership_state"])
	assert.Equal(t, "pending@example.com", byEmail["pending@example.com"]["invitee_email"])
	assert.Equal(t, "revoked", byEmail["revoked@example.com"]["membership_state"])
	assert.Equal(t, "pending", byEmail["pending@example.com"]["State"], "existing State field unchanged")
}

// A pending invitation past its TTL is listed as expired, and the new field says so.
func TestListInvitations_LazyExpiryShowsInState_MAF1(t *testing.T) {
	t.Parallel()
	w := newMAFWorld(t)
	past := time.Now().UTC().Add(-time.Hour)
	require.NoError(t, w.db.Create(&models.ProjectInvitation{ProjectID: w.projectID, Email: "late@example.com", Role: "viewer", State: core.InvitationPending, InvitedBy: 1, ExpiresAt: &past}).Error)

	got := rows(t, w.get(t, "/", w.h.ListInvitations, 1), "invitations")
	require.Len(t, got, 1)
	assert.Equal(t, "expired", got[0]["membership_state"])
}

// The populated response (with the additive fields) matches the OpenAPI schema.
func TestContractMAF1_ListProjectMemberships(t *testing.T) {
	w := newMAFWorld(t)
	w.member(t, "maf-contract-invited", "invited")
	w.member(t, "maf-contract-active", "active")

	req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/projects/1/memberships", nil), "id", fmt.Sprintf("%d", w.projectID)))
	rec := httptest.NewRecorder()
	w.h.ListProjectMemberships(rec, req)

	contracttest.AssertOpenAPIResponse(t, req, rec)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"user_email"`)
}
