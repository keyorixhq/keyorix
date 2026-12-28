package coretests

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// S14: connect.read is held by exactly the admin and system_admin built-in
// roles; no other seeded role carries it.

var s14SeededRoles = []string{
	"admin", "editor", "viewer",
	"system_admin", "system_auditor", "system_viewer",
	"project_admin", "project_developer", "project_viewer", "project_auditor",
}

// s14Holders returns the sorted names of the roles in s14SeededRoles whose
// permission list (as returned by perms) contains connect.read.
func s14Holders(t *testing.T, perms func(role string) []string) []string {
	t.Helper()
	var holders []string
	for _, role := range s14SeededRoles {
		for _, p := range perms(role) {
			if p == "connect.read" {
				holders = append(holders, role)
				break
			}
		}
	}
	sort.Strings(holders)
	return holders
}

func TestS14_ConnectReadHeldOnlyByAdminRoles(t *testing.T) {
	t.Parallel()
	_, st := newBootstrappedCore(t)
	ctx := context.Background()

	real := func(role string) []string {
		r, err := st.GetRoleByName(ctx, role)
		require.NoErrorf(t, err, "role %q must be seeded", role)
		ps, err := st.GetRolePermissions(ctx, r.ID)
		require.NoError(t, err)
		names := make([]string, 0, len(ps))
		for _, p := range ps {
			names = append(names, p.Name)
		}
		return names
	}

	assert.Equal(t, []string{"admin", "system_admin"}, s14Holders(t, real),
		"S14: only admin and system_admin may hold connect.read")
}

// The mutation: a seeded-role table that also gives connect.read to editor must
// be flagged by the same checker, so the assertion above is not vacuous.
func TestS14_ConnectReadHeldOnlyByAdminRoles_RejectsWiderGrant(t *testing.T) {
	t.Parallel()
	wrong := func(role string) []string {
		switch role {
		case "admin", "system_admin", "editor":
			return []string{"connect.read"}
		}
		return nil
	}
	assert.NotEqual(t, []string{"admin", "system_admin"}, s14Holders(t, wrong))

	missing := func(role string) []string {
		if role == "admin" {
			return []string{"connect.read"}
		}
		return nil
	}
	assert.NotEqual(t, []string{"admin", "system_admin"}, s14Holders(t, missing))
}
