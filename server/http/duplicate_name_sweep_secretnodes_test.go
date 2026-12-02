// duplicate_name_sweep_secretnodes_test.go — the secret_nodes and project-restore families
// of the duplicate-name sweep (ERRMAP-DUP-NAME-DEC-1). Secrets and folders are rows of one
// table with one live-row unique index on (project, environment, name): core's CreateSecret
// pre-checks the name (so a repeated secret create was already a 409), but a folder create
// and a restore from the recycle bin have no pre-check and reached the client as a 500; so
// did restoring a deleted project whose name a live project had taken.
//
// Not a case: an environment restore (an environment's name stays reserved while it is in
// the bin, so a live duplicate cannot exist), and a secret rename or move (the name is
// unique per environment whatever the folder, and no route renames a single secret).
package http

import (
	"fmt"
	"net/http"
	"testing"
)

func init() {
	P, D, G := http.MethodPost, http.MethodDelete, "/api/v1"
	registerDupCases(
		dupCase{route: "POST /api/v1/folders/", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, G + "/folders/", map[string]any{"name": dupN(w, "dupfolder"), "project_id": w.projID, "environment_id": w.envID}}
		}},
		dupCase{route: "POST /api/v1/secrets/{id}/restore", setup: func(t *testing.T, w *svWorld) dupReq {
			n := dupN(w, "dupsec-r")
			id := dupSecretID(t, w, n)
			dupOK(t, w, D, fmt.Sprintf("%s/secrets/%d", G, id), nil)
			dupSecretID(t, w, n)
			return dupReq{P, fmt.Sprintf("%s/secrets/%d/restore", G, id), nil}
		}},
		dupCase{route: "POST /api/v1/projects/{id}/restore", setup: func(t *testing.T, w *svWorld) dupReq {
			n := dupN(w, "dup proj r")
			id := dupCreatedID(t, w, G+"/projects", map[string]any{"name": n})
			dupOK(t, w, D, fmt.Sprintf("%s/projects/%d", G, id), nil)
			dupCreatedID(t, w, G+"/projects", map[string]any{"name": n})
			return dupReq{P, fmt.Sprintf("%s/projects/%d/restore", G, id), nil}
		}},
	)
}
