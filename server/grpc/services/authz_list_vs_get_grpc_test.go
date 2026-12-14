package services

import (
	"context"
	"fmt"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// TestListVsGet_GRPCSurface is the gRPC surface of the list-vs-get oracle
// (internal/core/authz_list_vs_get_oracle_test.go, INV-CORE-46 corollary (e)), which
// cannot import this package. For every caller tier and every surface (unscoped, a
// project, another project, one environment) it checks that gRPC ListSecrets:
//
//   - lists exactly what core.ListReadableSecrets lists, the HTTP list's definition,
//     so the core oracle's verdicts carry over to gRPC;
//   - lists only rows gRPC GetSecret reads, and only rows in the requested scope;
//   - lists every secret GetSecret reads in scope for a caller with no role scope, and
//     every secret the caller's role reads for a caller with one.
//
// Before #5288 it required secrets.read at the requested scope (global when none was
// named) and then listed only owned, shared and ACL-granted rows: the share and ACL
// recipients and the project reader were refused, and the project reader's scoped
// list omitted the role's secrets.
func TestListVsGet_GRPCSurface(t *testing.T) {
	r := newSecretTestRig(t)
	db := r.db
	require.NoError(t, db.Create(&models.Project{ID: 2, Name: "other"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 2, ProjectID: 2, Name: "other-dev"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 3, ProjectID: 1, Name: "staging"}).Error)
	require.NoError(t, db.Create(&models.Role{ID: 20, Name: "reader"}).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: 20, PermissionID: 1}).Error)
	require.NoError(t, db.Create(&models.Role{ID: 21, Name: "member"}).Error) // grants nothing: project membership only

	admin := authCtx(1, "owner")
	secrets := map[string]uint32{}
	for _, s := range []struct {
		name       string
		proj, envi uint32
	}{{"p1-dev-a", 1, 1}, {"p1-dev-b", 1, 1}, {"p1-stg-a", 1, 3}, {"p1-stg-b", 1, 3}, {"p2-a", 2, 2}, {"p2-b", 2, 2}} {
		sec, err := r.svc.CreateSecret(admin, &pb.CreateSecretRequest{Name: s.name, Value: "v", ProjectId: s.proj, EnvironmentId: s.envi, Type: "password"})
		require.NoError(t, err, s.name)
		secrets[s.name] = sec.GetId()
	}
	// No caller below owns anything: ownership must not mask the decisions under test.
	require.NoError(t, db.Model(&models.SecretNode{}).Where("1 = 1").Update("owner_id", 99).Error)

	type caller struct {
		id    uint
		name  string
		tier3 bool
		// roleReads: secrets the caller's role reads (tier 1/2 must list them).
		roleReads []string
	}
	callers := []caller{
		{10, "global-reader", false, []string{"p1-dev-a", "p1-dev-b", "p1-stg-a", "p1-stg-b", "p2-a", "p2-b"}},
		{11, "project-reader", false, []string{"p1-dev-a", "p1-dev-b", "p1-stg-a", "p1-stg-b"}},
		{12, "env-reader", false, []string{"p1-stg-a", "p1-stg-b"}},
		{13, "share-recipient", true, nil},
		{14, "acl-holder", true, nil},
		{15, "nobody", true, nil},
	}
	for _, c := range callers {
		require.NoError(t, db.Create(&models.User{ID: c.id, Username: c.name, Email: c.name + "@example.com"}).Error)
	}
	require.NoError(t, db.Create(&models.UserRole{UserID: 10, RoleID: 20}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 11, RoleID: 20, ProjectID: 1}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 12, RoleID: 20, ProjectID: 1, EnvironmentID: 3}).Error)
	for _, m := range []struct{ user, project uint }{{13, 1}, {13, 2}, {14, 1}, {15, 1}} {
		require.NoError(t, db.Create(&models.UserRole{UserID: m.user, RoleID: 21, ProjectID: m.project}).Error)
	}
	group := &models.Group{Name: "readers", NameFolded: "readers"}
	require.NoError(t, db.Create(group).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: 13, GroupID: group.ID}).Error)
	require.NoError(t, db.Create(&models.ShareRecord{SecretID: uint(secrets["p1-dev-a"]), OwnerID: 99, RecipientID: 13, Permission: "read"}).Error)
	require.NoError(t, db.Create(&models.ShareRecord{SecretID: uint(secrets["p2-a"]), OwnerID: 99, RecipientID: group.ID, IsGroup: true, Permission: "read"}).Error)
	require.NoError(t, db.Create(&models.SecretACL{SecretID: uint(secrets["p1-stg-b"]), UserID: 14, Permissions: `["secrets.read"]`, GrantedBy: 1}).Error)

	type surface struct {
		name       string
		proj, envi uint32
	}
	surfaces := []surface{{"unscoped", 0, 0}, {"p1", 1, 0}, {"p2", 2, 0}, {"p1/staging", 1, 3}}
	inScope := map[string]map[string]bool{}
	for _, sf := range surfaces {
		inScope[sf.name] = map[string]bool{}
		for name := range secrets {
			p := map[byte]uint32{'1': 1, '2': 2}[name[1]]
			stg := len(name) > 6 && name[3:6] == "stg"
			if sf.proj == 0 || (sf.proj == p && (sf.envi == 0 || stg)) {
				inScope[sf.name][name] = true
			}
		}
	}
	nameOf := map[uint32]string{}
	for n, id := range secrets {
		nameOf[id] = n
	}

	sawTier3Listing := false
	for _, c := range callers {
		ctx := authCtx(c.id, c.name)
		gettable := map[string]bool{}
		for name, id := range secrets {
			_, err := r.svc.GetSecret(ctx, &pb.GetSecretRequest{Id: id})
			gettable[name] = err == nil
		}
		var unscoped map[string]bool
		for _, sf := range surfaces {
			req := &pb.ListSecretsRequest{PageSize: 100}
			filter := &models.SecretListFilter{Page: 1, PageSize: 100}
			if sf.proj != 0 {
				req.ProjectId = proto.Uint32(sf.proj)
				p := uint(sf.proj)
				filter.ProjectID = &p
			}
			if sf.envi != 0 {
				req.EnvironmentId = proto.Uint32(sf.envi)
				e := uint(sf.envi)
				filter.EnvironmentID = &e
			}
			label := fmt.Sprintf("%s %s", c.name, sf.name)
			resp, err := r.svc.ListSecrets(ctx, req)
			require.NoError(t, err, label)
			coreResp, err := r.core.ListReadableSecrets(context.Background(), c.id, c.id, filter)
			require.NoError(t, err, label)

			var got, want []string
			listed := map[string]bool{}
			for _, s := range resp.GetSecrets() {
				got = append(got, nameOf[s.GetId()])
				listed[nameOf[s.GetId()]] = true
			}
			for _, s := range coreResp.Secrets {
				want = append(want, nameOf[uint32(s.ID)])
			}
			sort.Strings(got)
			sort.Strings(want)
			assert.Equal(t, want, got, "%s: gRPC lists what core.ListReadableSecrets (the HTTP list) lists", label)

			for name := range listed {
				assert.True(t, gettable[name], "LEAK %s lists %q but GetSecret refuses", label, name)
				assert.True(t, inScope[sf.name][name], "LEAK %s lists %q outside the scope", label, name)
			}
			for name := range inScope[sf.name] {
				if c.tier3 && gettable[name] {
					assert.True(t, listed[name], "MISS %s (no role scope) cannot find %q that GetSecret reads", label, name)
				}
				if unscoped != nil && unscoped[name] {
					assert.True(t, listed[name], "MISS %s drops %q that the unscoped list shows", label, name)
				}
			}
			for _, name := range c.roleReads {
				if inScope[sf.name][name] {
					assert.True(t, listed[name], "MISS %s does not list %q that the role reads", label, name)
				}
			}
			if c.tier3 && len(listed) > 0 {
				sawTier3Listing = true
			}
			if sf.name == "unscoped" {
				unscoped = listed
			}
		}
	}
	// Non-vacuity: the grants exist and GET honours them, so the tier-3 checks bite.
	require.True(t, sawTier3Listing, "no tier-3 caller lists anything: the world does not exercise shares or ACLs")
}
