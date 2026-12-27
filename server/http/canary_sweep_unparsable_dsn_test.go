package http

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/keyorixhq/keyorix/internal/canary"
)

// driveUnparsableNoSQLDSNs is the malformed-DSN case per real engine that
// FABLE-INFOSEC-LEAK-1 A-2 asked of this oracle (INFOSEC-DSN-REFUSE-1). The
// success-path config above runs on the fake engine, so no driver parser ever saw
// a canary and L-1 (net/url and go-redis quote the password of a DSN they cannot
// parse, as `invalid port ":<password>"`) stayed invisible to the sweep. Here a
// redis and a mongodb admin_dsn with the canary in the password, cut by a raw '/',
// go through the real router to the real engines: the create is refused (400), or,
// if a config is stored, its issue is driven so the parse runs. Every response and
// the log each request produced are scanned as for every other route. A step that
// neither refuses nor reaches the parse is an error, so the case cannot pass vacuously.
func (s *sweep) driveUnparsableNoSQLDSNs() error {
	const create = "POST /api/v1/dynamic-secrets/configs"
	h := http.Header{}
	h.Set("Authorization", "Bearer "+s.w.adminTok)
	h.Set("Content-Type", "application/json")
	for _, c := range []struct{ backend, label, dsn string }{
		{"redis", "dsn-unparsable-redis", "rediss://admin:%s/x@1.1.1.1:6379/0"},
		{"mongodb", "dsn-unparsable-mongodb", "mongodb://admin:%s/x@1.1.1.1:27017/?tls=true"},
	} {
		s.register(canary.New(c.label, canary.Secret, s.seed, false))
		body, err := json.Marshal(map[string]any{
			"name":       s.byLabel["m-stored-name"].Raw + "-unparsable-" + c.backend,
			"project_id": s.w.projAID, "environment_id": s.w.envAID, "backend_type": c.backend,
			"admin_dsn": fmt.Sprintf(c.dsn, s.byLabel[c.label].Raw), "default_ttl_seconds": 3600,
		})
		if err != nil {
			return err
		}
		code := s.run(sweepReq{Method: "POST", Target: "/api/v1/dynamic-secrets/configs", Header: h, Body: body, Principal: "admin", Shape: "unparsable-" + c.backend, Route: create})
		if code == http.StatusBadRequest {
			continue // refused at save: the parse ran and its text was scanned
		}
		if code < 200 || code > 299 {
			return fmt.Errorf("unparsable %s admin_dsn: create returned %d, neither refused (400) nor stored", c.backend, code)
		}
		var resp struct {
			Data struct {
				ID uint `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(s.lastBody, &resp); err != nil || resp.Data.ID == 0 {
			return fmt.Errorf("unparsable %s admin_dsn: stored, but no config id in the reply (%v)", c.backend, err)
		}
		const issue = "POST /api/v1/dynamic-secrets/configs/{id}/issue"
		target := strings.Replace(strings.TrimPrefix(issue, "POST "), "{id}", fmt.Sprint(resp.Data.ID), 1)
		code = s.run(sweepReq{Method: "POST", Target: target, Header: h, Body: []byte(`{}`), Principal: "admin", Shape: "unparsable-" + c.backend, Route: issue})
		if code >= 200 && code <= 299 {
			return fmt.Errorf("unparsable %s admin_dsn: issue returned %d, so the engine never parsed it", c.backend, code)
		}
	}
	return nil
}
