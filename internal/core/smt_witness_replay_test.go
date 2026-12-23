package core_test

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testhelper"
	"github.com/stretchr/testify/require"
)

// Replays the solver witnesses of docs/formal/smt-decisions (SMT-DECISION-1) against
// IPInCIDRs and AuthorizePrincipal. Expected verdicts come from the independent
// specification SPEC.md; regenerate with scripts/fuzz/smt-witnesses.sh (needs z3). A
// witness whose expect is null touches an open SPEC question and is logged only.

const smtCoreWitnessFile = "../../docs/formal/smt-decisions/witnesses.json"

type smtRestriction struct {
	Permissions []string `json:"permissions"`
	Project     uint     `json:"project"`
	Environment uint     `json:"environment"`
}

type smtGrant struct {
	User        uint   `json:"user"`
	Group       uint   `json:"group"`
	Machine     uint   `json:"machine"`
	Role        string `json:"role"`
	Project     uint   `json:"project"`
	Environment uint   `json:"environment"`
	Expired     bool   `json:"expired"`
}

type smtCoreWitnesses struct {
	Roles []struct {
		Name        string   `json:"name"`
		Override    bool     `json:"override"`
		Permissions []string `json:"permissions"`
	} `json:"roles"`
	World struct {
		UserGrants    []smtGrant `json:"user_grants"`
		GroupGrants   []smtGrant `json:"group_grants"`
		Memberships   []smtGrant `json:"memberships"`
		MachineGrants []smtGrant `json:"machine_grants"`
	} `json:"world"`
	CIDR []struct {
		ID       string   `json:"id"`
		Rule     string   `json:"rule"`
		Question string   `json:"question"`
		Entries  []string `json:"entries"`
		IP       string   `json:"ip"`
		Expect   *bool    `json:"expect"`
	} `json:"cidr"`
	RBAC []struct {
		ID          string          `json:"id"`
		Rule        string          `json:"rule"`
		Actor       string          `json:"actor"`
		Principal   uint            `json:"principal"`
		Restriction *smtRestriction `json:"restriction"`
		Permission  string          `json:"permission"`
		Project     uint            `json:"project"`
		Environment uint            `json:"environment"`
		Expect      bool            `json:"expect"`
	} `json:"rbac"`
}

func loadSMTCoreWitnesses(t *testing.T) smtCoreWitnesses {
	t.Helper()
	raw, err := os.ReadFile(smtCoreWitnessFile)
	require.NoError(t, err)
	var w smtCoreWitnesses
	require.NoError(t, json.Unmarshal(raw, &w))
	require.NotEmpty(t, w.CIDR)
	require.NotEmpty(t, w.RBAC)
	return w
}

func TestSMTWitnessReplay_IPInCIDRs(t *testing.T) {
	t.Parallel()
	for _, c := range loadSMTCoreWitnesses(t).CIDR {
		got := core.IPInCIDRs(c.IP, c.Entries)
		if c.Expect == nil {
			t.Logf("%s %s (open): IPInCIDRs(%q, %q) = %v", c.ID, c.Question, c.IP, c.Entries, got)
			continue
		}
		if got != *c.Expect {
			t.Errorf("%s rule %s: IPInCIDRs(%q, %q) = %v, SPEC says %v", c.ID, c.Rule, c.IP, c.Entries, got, *c.Expect)
		}
	}
}

// smtWorld writes a SPEC world into the in-memory RBAC helper. Encoding role names map
// to ids: "admin" is the seeded project_admin (structural permission-check override flag; its permission
// set is checked against the witness file), the others are custom roles.
type smtWorld struct {
	h     *testhelper.RBACTestHelper
	roles map[string]uint
}

func newSMTWorld(t *testing.T, w smtCoreWitnesses) *smtWorld {
	t.Helper()
	h := testhelper.NewRBACTestHelper(t)
	require.NoError(t, h.DB.AutoMigrate(&models.MachineIdentity{}, &models.MachineIdentityRole{}))
	sw := &smtWorld{h: h, roles: map[string]uint{}}
	for i, r := range w.Roles {
		if r.Override {
			var seeded []string
			require.NoError(t, h.DB.Raw(`SELECT p.name FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
				WHERE rp.role_id = ?`, testhelper.RoleProjectAdmin).Scan(&seeded).Error)
			slices.Sort(seeded)
			want := slices.Sorted(slices.Values(r.Permissions))
			require.Equal(t, want, seeded, "witness role %q must match project_admin's seeded permissions", r.Name)
			sw.roles[r.Name] = testhelper.RoleProjectAdmin
			continue
		}
		id := uint(41 + i)
		h.CreateProjectRoleWithPermissions(t, "smt-"+r.Name, id, r.Permissions...)
		sw.roles[r.Name] = id
	}
	return sw
}

func smtExpiry(expired bool) *time.Time {
	if !expired {
		return nil
	}
	at := time.Now().Add(-time.Hour)
	return &at
}

func (sw *smtWorld) userGrant(t *testing.T, g smtGrant) {
	t.Helper()
	require.NoError(t, sw.h.DB.Create(&models.UserRole{UserID: g.User, RoleID: sw.roles[g.Role],
		ProjectID: g.Project, EnvironmentID: g.Environment, ExpiresAt: smtExpiry(g.Expired)}).Error)
}

func (sw *smtWorld) groupGrant(t *testing.T, g smtGrant) {
	t.Helper()
	require.NoError(t, sw.h.DB.Create(&models.GroupRole{GroupID: smtGroupBase + g.Group, RoleID: sw.roles[g.Role],
		ProjectID: g.Project, EnvironmentID: g.Environment, ExpiresAt: smtExpiry(g.Expired)}).Error)
}

func (sw *smtWorld) membership(t *testing.T, m smtGrant) {
	t.Helper()
	require.NoError(t, sw.h.DB.Create(&models.UserGroup{UserID: m.User, GroupID: smtGroupBase + m.Group, ProjectID: m.Project}).Error)
}

func (sw *smtWorld) machineGrant(t *testing.T, g smtGrant) {
	t.Helper()
	require.NoError(t, sw.h.DB.Create(&models.MachineIdentityRole{MachineIdentityID: g.Machine, RoleID: sw.roles[g.Role],
		ProjectID: g.Project, EnvironmentID: g.Environment}).Error)
}

const smtGroupBase = 700 // encoding group g is group row 700+g

func TestSMTWitnessReplay_AuthorizePrincipal(t *testing.T) {
	t.Parallel()
	w := loadSMTCoreWitnesses(t)
	sw := newSMTWorld(t, w)
	defer sw.h.Cleanup()
	h := sw.h

	users := map[uint]bool{}
	for _, g := range append(slices.Clone(w.World.UserGrants), w.World.Memberships...) {
		users[g.User] = true
	}
	for _, c := range w.RBAC {
		if c.Actor == "user" {
			users[c.Principal] = true
		}
	}
	for id := range users {
		h.CreateTestUser(t, "smt-user-"+strconv.FormatUint(uint64(id), 10), id)
	}
	groups := map[uint]bool{}
	for _, g := range w.World.GroupGrants {
		groups[g.Group] = true
	}
	for id := range groups {
		h.CreateTestGroup(t, "smt-group-"+strconv.FormatUint(uint64(id), 10), "SMT witness world", smtGroupBase+id)
	}
	machines := map[uint]bool{}
	for _, g := range w.World.MachineGrants {
		machines[g.Machine] = true
	}
	for id := range machines {
		require.NoError(t, h.DB.Create(&models.MachineIdentity{ID: id, ProjectID: 1, Name: "smt-machine", State: "active"}).Error)
	}
	for _, g := range w.World.UserGrants {
		sw.userGrant(t, g)
	}
	for _, g := range w.World.GroupGrants {
		sw.groupGrant(t, g)
	}
	for _, m := range w.World.Memberships {
		sw.membership(t, m)
	}
	for _, g := range w.World.MachineGrants {
		sw.machineGrant(t, g)
	}

	for _, c := range w.RBAC {
		ctx, actor := context.Background(), core.ActorTypeUser
		if c.Actor == "machine" {
			actor = core.ActorTypeMachine
		}
		if r := c.Restriction; r != nil {
			ctx = core.WithPATRestriction(ctx, &core.PATRestriction{Permissions: r.Permissions, ProjectID: r.Project, EnvironmentID: r.Environment})
		}
		got, err := h.CoreService.AuthorizePrincipal(ctx, actor, c.Principal, c.Permission,
			core.Scope{ProjectID: c.Project, EnvironmentID: c.Environment})
		require.NoError(t, err, c.ID)
		if got != c.Expect {
			t.Errorf("%s rule %s: %s %d %+v %q at {%d,%d} = %v, SPEC says %v", c.ID, c.Rule, c.Actor, c.Principal,
				c.Restriction, c.Permission, c.Project, c.Environment, got, c.Expect)
		}
	}
}
