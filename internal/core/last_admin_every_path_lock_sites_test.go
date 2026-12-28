package core

// last_admin_every_path_lock_sites_test.go — SCIM-LASTADMIN-PG-1: keeps
// lastAdminPGPaths (last_admin_every_path_cross_replica_postgres_test.go)
// complete. Every function in this package that takes lastAdminGuardLockKey is
// a site that can remove a last-admin route; each must name the entry points
// that reach it, and each of those must be raced in lastAdminPGPaths.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// lastAdminLockSitePaths maps each function that references
// lastAdminGuardLockKey to the lastAdminPGPaths entries that go through it.
// A function with no global-admin removal (none today) would map to an empty
// list with a comment saying why.
var lastAdminLockSitePaths = map[string][]string{
	"SuspendUser":                       {"SuspendUser"},
	"UpdateUser":                        {"UpdateUser"},
	"DeleteUser":                        {"DeleteUser"},
	"MigrateUserToMachine":              {"MigrateUserToMachine"},
	"UpdateSCIMUser":                    {"UpdateSCIMUser"},
	"DeprovisionSCIMUser":               {"DeprovisionSCIMUser"},
	"removeGlobalAdminRoleIfApplicable": {"RemoveUserRole"},
	// replaceUserRoleSet's removal commit; SetProjectMemberRole reaches it
	// only at project scope.
	"narrowUserRoleSet": {"SetUserRoles"},
	// Access-review group revocation reaches it only at project scope.
	"withGroupRoleRemovalGuards": {"RemoveRoleFromGroup"},
	// RemoveProjectMember and the project-scoped group paths reach it too;
	// the global admin routes it guards are removed by these four.
	"withGroupProjectAdminGuardLocks": {"DeleteGroup", "RemoveUserFromGroup", "PatchSCIMGroup", "ReplaceSCIMGroup"},
}

// TestLastAdmin_EveryLockSiteHasACrossReplicaPath derives the set of
// functions that take lastAdminGuardLockKey from this package's source and
// requires it to equal lastAdminLockSitePaths' keys, and every path named
// there to be in lastAdminPGPaths. It does not find a last-admin removal that
// takes no lock at all; that is what the guard tests of INV-CORE-15 are for.
func TestLastAdmin_EveryLockSiteHasACrossReplicaPath(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	var found []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "lastAdminGuardLockKey" {
					found = append(found, fd.Name.Name)
					return false
				}
				return true
			})
		}
	}
	slices.Sort(found)
	found = slices.Compact(found)
	require.NotEmpty(t, found, "no function references lastAdminGuardLockKey: the scan is broken or the key was renamed")

	registered := make([]string, 0, len(lastAdminLockSitePaths))
	for fn := range lastAdminLockSitePaths {
		registered = append(registered, fn)
	}
	sort.Strings(registered)
	require.Equal(t, registered, found,
		"functions taking lastAdminGuardLockKey changed: add the new site to lastAdminLockSitePaths and race its entry points in lastAdminPGPaths")

	raced := map[string]bool{}
	for _, p := range lastAdminPGPaths() {
		raced[p.name] = true
	}
	for fn, paths := range lastAdminLockSitePaths {
		for _, p := range paths {
			require.Truef(t, raced[p], "lock site %s names path %s, which lastAdminPGPaths does not race", fn, p)
		}
	}
}
