package coretests

import (
	"context"
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// S14: connect.read is held by exactly the admin and system_admin built-in
// roles; no other seeded role carries it.

// s14SeededRoles is a floor, not the set checked: the test enumerates every
// role in the bootstrapped store, so a newly seeded built-in role is covered
// without editing this list.
var s14SeededRoles = []string{
	"admin", "editor", "viewer",
	"system_admin", "system_auditor", "system_viewer",
	"project_admin", "project_developer", "project_viewer", "project_auditor",
	"project_agent", "project_agent_static_values", "alert_operator",
}

// s14Holders returns the sorted names of the roles in roles whose permission
// list (as returned by perms) contains connect.read.
func s14Holders(t *testing.T, roles []string, perms func(role string) []string) []string {
	t.Helper()
	var holders []string
	for _, role := range roles {
		if slices.Contains(perms(role), "connect.read") {
			holders = append(holders, role)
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

	var names []string
	require.NoError(t, st.DB().WithContext(ctx).Model(&models.Role{}).Pluck("name", &names).Error)
	require.Subset(t, names, s14SeededRoles, "every known built-in role must be seeded")

	assert.Equal(t, []string{"admin", "system_admin"}, s14Holders(t, names, real),
		"S14: only admin and system_admin may hold connect.read")
}

// The mutation: a seeded-role table that also gives connect.read to editor or
// to an agent role must be flagged by the same checker, so the assertion above
// is not vacuous.
func TestS14_ConnectReadHeldOnlyByAdminRoles_RejectsWiderGrant(t *testing.T) {
	t.Parallel()
	wrong := func(role string) []string {
		switch role {
		case "admin", "system_admin", "editor":
			return []string{"connect.read"}
		}
		return nil
	}
	assert.NotEqual(t, []string{"admin", "system_admin"}, s14Holders(t, s14SeededRoles, wrong))

	agent := func(role string) []string {
		switch role {
		case "admin", "system_admin", "project_agent":
			return []string{"connect.read"}
		}
		return nil
	}
	assert.NotEqual(t, []string{"admin", "system_admin"}, s14Holders(t, s14SeededRoles, agent))

	missing := func(role string) []string {
		if role == "admin" {
			return []string{"connect.read"}
		}
		return nil
	}
	assert.NotEqual(t, []string{"admin", "system_admin"}, s14Holders(t, s14SeededRoles, missing))
}
