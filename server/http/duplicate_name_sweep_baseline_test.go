// duplicate_name_sweep_baseline_test.go — the create/rename routes that already answered
// 409 on main when the sweep was written (ERRMAP-DUP-NAME-DEC-1), kept in the table so a
// regression on any of them is red. Not in the table on purpose, because a repeat is not an
// error there: POST /secrets/{id}/share and /acl and /groups/{id}/members (upserts, 200/201),
// POST /projects/{id}/invitations, machine identities, rotation policies and SoD policies
// (the schema allows two with one name), bulk-rename (a per-item "skipped" outcome, 200).
package http

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func init() {
	P, U, G := http.MethodPost, http.MethodPut, "/api/v1"
	registerDupCases(
		dupCase{route: "POST /api/v1/projects", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, G + "/projects", map[string]any{"name": dupN(w, "dup proj")}}
		}},
		dupCase{route: "PUT /api/v1/projects/{id}", setup: func(t *testing.T, w *svWorld) dupReq {
			a, b := dupN(w, "dup proj a"), dupN(w, "dup proj b")
			dupCreatedID(t, w, G+"/projects", map[string]any{"name": a})
			id := dupCreatedID(t, w, G+"/projects", map[string]any{"name": b})
			return dupReq{U, fmt.Sprintf("%s/projects/%d", G, id), map[string]any{"name": a}}
		}},
		dupCase{route: "POST /api/v1/projects/{id}/environments", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, fmt.Sprintf("%s/projects/%d/environments", G, w.projID), map[string]any{"name": dupN(w, "dup-env")}}
		}},
		dupCase{route: "POST /api/v1/roles/", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, G + "/roles/", map[string]any{"name": dupN(w, "dup-role"), "description": "d", "permissions": []string{"secrets.read"}}}
		}},
		dupCase{route: "POST /api/v1/groups/", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, G + "/groups/", map[string]any{"name": dupN(w, "dup-group")}}
		}},
		dupCase{route: "POST /api/v1/users/", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			n := dupN(w, "dupu")
			return dupReq{P, G + "/users/", map[string]any{"username": n, "email": n + "@x.io", "display_name": n, "password": svPassword}}
		}},
		dupCase{route: "PUT /api/v1/users/{id} (username)", setup: func(t *testing.T, w *svWorld) dupReq {
			a, b := dupUser(t, w), dupUser(t, w)
			var ua struct{ Username string }
			require.NoError(t, w.a.db.Raw("SELECT username FROM users WHERE id = ?", a).Scan(&ua).Error)
			return dupReq{U, fmt.Sprintf("%s/users/%d", G, b), map[string]any{"username": ua.Username}}
		}},
		dupCase{route: "PUT /api/v1/users/{id} (email)", setup: func(t *testing.T, w *svWorld) dupReq {
			a, b := dupUser(t, w), dupUser(t, w)
			var ua struct{ Email string }
			require.NoError(t, w.a.db.Raw("SELECT email FROM users WHERE id = ?", a).Scan(&ua).Error)
			return dupReq{U, fmt.Sprintf("%s/users/%d", G, b), map[string]any{"email": ua.Email}}
		}},
		dupCase{route: "POST /api/v1/user-roles/", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			rid := dupCreatedID(t, w, G+"/roles/", map[string]any{"name": dupN(w, "dup-role-ur"), "description": "d", "permissions": []string{"secrets.read"}, "assignable_scope": "global"})
			return dupReq{P, G + "/user-roles/", map[string]any{"user_id": dupUser(t, w), "role_id": rid}}
		}},
		dupCase{route: "POST /api/v1/roles/{id}/permissions", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			rid := dupCreatedID(t, w, G+"/roles/", map[string]any{"name": dupN(w, "dup-role-p"), "description": "d", "permissions": []string{"secrets.read"}})
			var p struct{ ID uint }
			require.NoError(t, w.a.db.Raw("SELECT id FROM permissions WHERE name = ?", "secrets.write").Scan(&p).Error)
			return dupReq{P, fmt.Sprintf("%s/roles/%d/permissions", G, rid), map[string]any{"permission_id": p.ID}}
		}},
		dupCase{route: "POST /api/v1/groups/{id}/roles", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			gid := dupCreatedID(t, w, G+"/groups/", map[string]any{"name": dupN(w, "dup-group-gr")})
			rid := dupCreatedID(t, w, G+"/roles/", map[string]any{"name": dupN(w, "dup-role-gr"), "description": "d", "permissions": []string{"secrets.read"}, "assignable_scope": "global"})
			return dupReq{P, fmt.Sprintf("%s/groups/%d/roles", G, gid), map[string]any{"role_id": rid}}
		}},
		dupCase{route: "POST /api/v1/secrets/", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, G + "/secrets/", map[string]any{"name": dupN(w, "dupsec"), "value": "v", "project_id": w.projID, "environment_id": w.envID, "type": "password"}}
		}},
		dupCase{route: "POST /api/v1/projects/{id}/members", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, fmt.Sprintf("%s/projects/%d/members", G, w.projID), map[string]any{"user_id": dupUser(t, w), "role": "project_viewer"}}
		}},
		dupCase{route: "POST /api/v1/projects/{id}/memberships", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, fmt.Sprintf("%s/projects/%d/memberships", G, w.projID), map[string]any{"user_id": dupUser(t, w), "role": "project_viewer"}}
		}},
		dupCase{route: "POST /api/v1/notification-channels", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, G + "/notification-channels", map[string]any{"name": dupN(w, "dupch"), "type": "email", "email": "a@x.io", "events": "secret.expiring"}}
		}},
		// copy and dependencies answer a documented 400 for a repeat that the web UI and the
		// CLI branch on: a client-visible status change, not a 5xx, so left as is (see the
		// report's decision list). The test pins the current answer so it cannot become a 5xx.
		dupCase{route: "POST /api/v1/secrets/{id}/copy", twice: true, want: http.StatusBadRequest, setup: func(t *testing.T, w *svWorld) dupReq {
			id := dupSecretID(t, w, dupN(w, "dupcopysrc"))
			return dupReq{P, fmt.Sprintf("%s/secrets/%d/copy", G, id), map[string]any{"environment_id": w.envID, "name": dupN(w, "dupcopy")}}
		}},
		dupCase{route: "POST /api/v1/secrets/{id}/dependencies", twice: true, want: http.StatusBadRequest, setup: func(t *testing.T, w *svWorld) dupReq {
			a := dupSecretID(t, w, dupN(w, "dupdepa"))
			b := dupSecretID(t, w, dupN(w, "dupdepb"))
			return dupReq{P, fmt.Sprintf("%s/secrets/%d/dependencies", G, a), map[string]any{"depends_on_id": b}}
		}},
	)
}
