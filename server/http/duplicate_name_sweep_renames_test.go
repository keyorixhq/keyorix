// duplicate_name_sweep_renames_test.go — the rename and restore routes of the group,
// notification-channel and alert-escalation families (ERRMAP-DUP-NAME-DEC-1): the sentinel
// storage already had for the create was not applied to the update/restore path, or no
// sentinel existed at all, so the unique violation reached the client as a 500.
package http

import (
	"fmt"
	"net/http"
	"testing"
)

func init() {
	P, U, D, G := http.MethodPost, http.MethodPut, http.MethodDelete, "/api/v1"
	channel := func(n string) map[string]any {
		return map[string]any{"name": n, "type": "email", "email": "a@x.io", "events": "secret.expiring"}
	}
	policy := func(n string) map[string]any {
		return map[string]any{"name": n, "min_severity": "high", "escalate_after_minutes": 30, "channel_ids": "1"}
	}
	registerDupCases(
		dupCase{route: "PUT /api/v1/groups/{id}", setup: func(t *testing.T, w *svWorld) dupReq {
			a, b := dupN(w, "dup-group-a"), dupN(w, "dup-group-b")
			dupCreatedID(t, w, G+"/groups/", map[string]any{"name": a})
			id := dupCreatedID(t, w, G+"/groups/", map[string]any{"name": b})
			return dupReq{U, fmt.Sprintf("%s/groups/%d", G, id), map[string]any{"name": a}}
		}},
		dupCase{route: "POST /api/v1/groups/{id}/restore", setup: func(t *testing.T, w *svWorld) dupReq {
			n := dupN(w, "dup-group-r")
			id := dupCreatedID(t, w, G+"/groups/", map[string]any{"name": n})
			dupOK(t, w, D, fmt.Sprintf("%s/groups/%d", G, id), nil)
			dupCreatedID(t, w, G+"/groups/", map[string]any{"name": n})
			return dupReq{P, fmt.Sprintf("%s/groups/%d/restore", G, id), nil}
		}},
		dupCase{route: "PUT /api/v1/notification-channels/{id}", setup: func(t *testing.T, w *svWorld) dupReq {
			a, b := dupN(w, "dupch-a"), dupN(w, "dupch-b")
			dupCreatedID(t, w, G+"/notification-channels", channel(a))
			id := dupCreatedID(t, w, G+"/notification-channels", channel(b))
			return dupReq{U, fmt.Sprintf("%s/notification-channels/%d", G, id), channel(a)}
		}},
		dupCase{route: "POST /api/v1/alert-escalation-policies", twice: true, setup: func(t *testing.T, w *svWorld) dupReq {
			return dupReq{P, G + "/alert-escalation-policies", policy(dupN(w, "dupesc"))}
		}},
		dupCase{route: "PUT /api/v1/alert-escalation-policies/{id}", setup: func(t *testing.T, w *svWorld) dupReq {
			a, b := dupN(w, "dupesc-a"), dupN(w, "dupesc-b")
			dupCreatedID(t, w, G+"/alert-escalation-policies", policy(a))
			id := dupCreatedID(t, w, G+"/alert-escalation-policies", policy(b))
			return dupReq{U, fmt.Sprintf("%s/alert-escalation-policies/%d", G, id), map[string]any{"name": a}}
		}},
	)
}
