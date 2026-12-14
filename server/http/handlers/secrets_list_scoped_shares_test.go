package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #5287: GET /api/v1/secrets?project_id=P lists what the unscoped list shows in P:
// a secret shared with the caller (directly or through a group) and the secrets an
// environment-scoped role reads were missing from the project view while the
// unscoped list and GET both had them.
func TestListSecrets_ProjectViewListsSharesAndNarrowerRoleScopes(t *testing.T) {
	h, db := freshScopedListFixture(t)
	proj := &models.Project{Name: "p5287"}
	other := &models.Project{Name: "p5287-other"}
	require.NoError(t, db.Create(proj).Error)
	require.NoError(t, db.Create(other).Error)
	envA := &models.Environment{Name: "a", ProjectID: proj.ID}
	envB := &models.Environment{Name: "b", ProjectID: proj.ID}
	envO := &models.Environment{Name: "o", ProjectID: other.ID}
	require.NoError(t, db.Create(envA).Error)
	require.NoError(t, db.Create(envB).Error)
	require.NoError(t, db.Create(envO).Error)
	secret := func(name string, env *models.Environment) *models.SecretNode {
		n := &models.SecretNode{Name: name, ProjectID: env.ProjectID, EnvironmentID: env.ID, OwnerID: 99, Type: "static", IsSecret: true}
		require.NoError(t, db.Create(n).Error)
		return n
	}
	direct := secret("shared-direct", envB)
	viaGroup := secret("shared-group", envB)
	otherShared := secret("shared-other-project", envO)
	inA := secret("role-env-a", envA)
	secret("unreadable-b", envB)

	// Tier 3: a project member with no read role, a direct share and a group share in
	// the project, and a direct share in another project.
	sharer := &models.User{ID: 31, Username: "share-recipient", AccountState: "active"}
	require.NoError(t, db.Create(sharer).Error)
	seedACLOnlyMember(t, db, sharer.ID, proj.ID, "member-5287")
	seedACLOnlyMember(t, db, sharer.ID, other.ID, "member-5287-other")
	group := &models.Group{Name: "g5287"}
	require.NoError(t, db.Create(group).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: sharer.ID, GroupID: group.ID}).Error)
	require.NoError(t, db.Create(&models.ShareRecord{SecretID: direct.ID, OwnerID: 99, RecipientID: sharer.ID, Permission: "read"}).Error)
	require.NoError(t, db.Create(&models.ShareRecord{SecretID: viaGroup.ID, OwnerID: 99, RecipientID: group.ID, IsGroup: true, Permission: "read"}).Error)
	require.NoError(t, db.Create(&models.ShareRecord{SecretID: otherShared.ID, OwnerID: 99, RecipientID: sharer.ID, Permission: "read"}).Error)

	// Tier 2: secrets.read on environment a only.
	envReader := &models.User{ID: 32, Username: "env-reader", AccountState: "active"}
	require.NoError(t, db.Create(envReader).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: envReader.ID, RoleID: seedReadRole(t, db, "reader-env-a"), ProjectID: proj.ID, EnvironmentID: envA.ID}).Error)

	names := func(u *models.User, query string) []string {
		w := httptest.NewRecorder()
		h.ListSecrets(w, withUserCtxID2(httptest.NewRequest(http.MethodGet, "/api/v1/secrets"+query, nil), u.ID, u.Username))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var out []string
		for _, s := range decodeListResponse(t, w.Body.Bytes()).Secrets {
			out = append(out, s.Name)
		}
		sort.Strings(out)
		return out
	}
	p := fmt.Sprintf("?project_id=%d", proj.ID)

	assert.Equal(t, []string{"shared-direct", "shared-group", "shared-other-project"}, names(sharer, ""), "precondition: the unscoped list has the shares")
	assert.Equal(t, []string{"shared-direct", "shared-group"}, names(sharer, p), "the project view lists the shares in the project, and only those")
	assert.Equal(t, []string{"shared-direct", "shared-group"}, names(sharer, fmt.Sprintf("%s&environment_id=%d", p, envB.ID)))
	assert.Empty(t, names(sharer, fmt.Sprintf("%s&environment_id=%d", p, envA.ID)))

	assert.Equal(t, []string{inA.Name}, names(envReader, ""), "precondition: the unscoped list has the env-a secret")
	assert.Equal(t, []string{inA.Name}, names(envReader, p), "the project view lists what the environment role reads")
	assert.Empty(t, names(envReader, fmt.Sprintf("%s&environment_id=%d", p, envB.ID)))
}
