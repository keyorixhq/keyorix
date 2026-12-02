// duplicate_name_sweep_templates_test.go — the template families of the duplicate-name
// sweep (ERRMAP-DUP-NAME-DEC-1 item 1): rejection-reason templates and secret templates.
package http

import (
	"fmt"
	"net/http"
	"testing"
)

func init() {
	registerDupCases(
		dupCase{route: "POST /api/v1/rejection-reason-templates", twice: true,
			setup: func(t *testing.T, w *svWorld) dupReq {
				return dupReq{http.MethodPost, "/api/v1/rejection-reason-templates",
					map[string]any{"name": fmt.Sprintf("dup-rrt-%d", w.seq.Add(1)), "reason": "not needed"}}
			}},
		dupCase{route: "POST /api/v1/secret-templates/", twice: true,
			setup: func(t *testing.T, w *svWorld) dupReq {
				return dupReq{http.MethodPost, "/api/v1/secret-templates/",
					map[string]any{"name": fmt.Sprintf("dup-st-%d", w.seq.Add(1))}}
			}},
		dupCase{route: "PUT /api/v1/secret-templates/{id}",
			setup: func(t *testing.T, w *svWorld) dupReq {
				a, b := fmt.Sprintf("dup-stu-a-%d", w.seq.Add(1)), fmt.Sprintf("dup-stu-b-%d", w.seq.Add(1))
				dupCreatedID(t, w, "/api/v1/secret-templates/", map[string]any{"name": a})
				id := dupCreatedID(t, w, "/api/v1/secret-templates/", map[string]any{"name": b})
				return dupReq{http.MethodPut, fmt.Sprintf("/api/v1/secret-templates/%d", id), map[string]any{"name": a}}
			}},
	)
}
