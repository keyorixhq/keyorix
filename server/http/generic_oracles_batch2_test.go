package http

// HANDLER-ORACLE-1 batch 2: ten more REST operations on the generic-oracle
// machinery of generic_oracles_uncovered_test.go (G1 never 5xx, G2 body shape,
// G3 canary, G5 unauthenticated denial), plus two oracles that are not a status
// or shape check:
//
//	G6 read-back     for an op with a read twin: the PUT reply equals the GET that
//	                 follows it, both equal what was sent, and a second GET returns
//	                 the same body (an idempotent read). Needs a stored object, so
//	                 it cannot be satisfied by a handler that answers 200 and does
//	                 nothing.
//	G7 job effect    POST record-hygiene-snapshot twice leaves exactly one snapshot
//	                 row (the table is unique on the date, so a second row cannot
//	                 appear; the check is that the write happened and the rerun
//	                 neither failed nor was dropped): the effect, not the return
//	                 value.
//
// Does NOT verify: that the stored policy or retry values are the ones an operator
// would want (only that what is stored is what was sent and what is read back),
// that the notification jobs deliver anything (the sweep world has one disabled
// channel, so no message leaves the process), the 4xx chosen for a bad id or body,
// or any path the router does not deliver to the handler. SCIM, WebAuthn and SAML
// ops are not in this batch: the sweep world configures none of them, so no
// request can reach their handlers (see docs/fuzzing/handler-oracle-coverage.md).

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

func init() {
	jsonT := []string{"application/json"}
	intS := openapi3.NewIntegerSchema()
	policy := objSchema(
		[]string{"id", "name", "min_severity", "escalate_after_minutes", "channel_ids", "enabled"},
		map[string]*openapi3.Schema{
			"id": intS, "name": openapi3.NewStringSchema(), "min_severity": openapi3.NewStringSchema(),
			"escalate_after_minutes": intS, "channel_ids": openapi3.NewStringSchema(), "enabled": openapi3.NewBoolSchema(),
		})
	retry := objSchema([]string{"channel_id", "max_retries", "retry_backoff_ms"},
		map[string]*openapi3.Schema{"channel_id": intS, "max_retries": intS, "retry_backoff_ms": intS})
	count := func(keys ...string) *openapi3.Schema {
		props := map[string]*openapi3.Schema{}
		for _, k := range keys {
			props[k] = intS
		}
		return objSchema(keys, props)
	}
	for _, o := range []genericOp{
		{route: "PUT /api/v1/alert-escalation-policies/{id}", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: policy},
		{route: "GET /api/v1/alert-escalation-policies/{id}", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: policy},
		{route: "PUT /api/v1/notification-channels/{id}/retry-policy", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: retry},
		{route: "GET /api/v1/notification-channels/{id}/retry-policy", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: retry},
		{route: "POST /api/v1/admin/jobs/record-hygiene-snapshot", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true,
			data: objSchema([]string{"date", "stale_pats", "expired_pats", "stale_machines", "total_pats", "total_machines"},
				map[string]*openapi3.Schema{"date": openapi3.NewStringSchema(), "stale_pats": intS, "expired_pats": intS, "stale_machines": intS, "total_pats": intS, "total_machines": intS})},
		{route: "POST /api/v1/admin/jobs/rotation-reminders", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: count("sent")},
		{route: "POST /api/v1/admin/jobs/expiry-reminders", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: count("sent")},
		{route: "POST /api/v1/admin/jobs/check-read-quotas", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: count("warnings", "criticals", "exhausted", "checked")},
		{route: "POST /api/v1/admin/jobs/compliance-digest", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: objSchema([]string{"sent"}, map[string]*openapi3.Schema{"sent": openapi3.NewBoolSchema()})},
		{route: "POST /api/v1/admin/jobs/anomaly-alerts", outsiderDenied: true, okTypes: jsonT, apiErrEnvelope: true, data: objSchema([]string{"alerted"}, map[string]*openapi3.Schema{"alerted": intS, "failed": intS})},
	} {
		genericOps[o.route] = o
	}
}

// readBackViolations is G6, pure so the red proof can feed it doctored bodies.
// put, get1, get2 are the decoded envelope.data of the PUT reply and of two GETs;
// sent is the request body; keys are the fields compared (each must be present in
// the GET).
func readBackViolations(putRoute, getRoute string, sent, put, get1, get2 map[string]any, keys []string) []string {
	var out []string
	tag := putRoute + " / " + getRoute
	for _, k := range keys {
		g, has := get1[k]
		if !has {
			out = append(out, fmt.Sprintf("G6 read-back: %s: GET has no %q", tag, k))
			continue
		}
		if !reflect.DeepEqual(put[k], g) {
			out = append(out, fmt.Sprintf("G6 read-back: %s: PUT replied %v=%v but the GET that follows says %v", tag, k, put[k], g))
		}
		if want, ok := sent[k]; ok && !reflect.DeepEqual(want, g) {
			out = append(out, fmt.Sprintf("G6 read-back: %s: sent %v=%v but the GET says %v", tag, k, want, g))
		}
		if !reflect.DeepEqual(g, get2[k]) {
			out = append(out, fmt.Sprintf("G6 read-back: %s: two GETs in a row disagree on %v: %v then %v", tag, k, g, get2[k]))
		}
	}
	return out
}

// batch2Counters is the non-vacuity ledger of the last driveGenericBatch2: the
// read-back oracle must have compared at least one field per pair, and the job
// idempotency oracle must have seen the row.
var batch2Counters = struct{ readBackFields, snapshotRows int }{}

// batch2Drive numbers the drives of this process (the tests of this package run serially).
var batch2Drive int

func (s *sweep) envelopeData(body []byte) map[string]any {
	var env struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(body, &env)
	return env.Data
}

// driveGenericBatch2 drives the batch-2 ops once on their success path (real
// ids), runs G6 and G7, and runs the strict outsider denial for each of them.
func (s *sweep) driveGenericBatch2(t *testing.T, admin func(method, target string, body any) sweepReq) {
	t.Helper()
	batch2Counters.readBackFields, batch2Counters.snapshotRows = 0, 0
	// The world outlives a drive (the red/green runs reuse it), so a value or a row
	// left by an earlier drive would hide a dropped write: every drive sends values
	// no earlier drive sent and starts G7 from an empty table.
	batch2Drive++
	n := float64(batch2Drive)
	fail := func(f string) { s.oracleFails = append(s.oracleFails, f) }

	var chanID uint
	if err := s.w.db.Raw("SELECT id FROM notification_channels ORDER BY id LIMIT 1").Scan(&chanID).Error; err != nil || chanID == 0 {
		t.Fatalf("INVALID RUN: the sweep world has no notification channel (id=%d err=%v)", chanID, err)
	}
	cr := admin("POST", "/api/v1/alert-escalation-policies", map[string]any{
		"name": "generic-oracle-policy", "min_severity": "high", "escalate_after_minutes": 30, "channel_ids": fmt.Sprint(chanID)})
	cr.Route = "POST /api/v1/alert-escalation-policies"
	if code := s.run(cr); code != 201 && code != 200 && code != 409 { // 409: an earlier drive in this world seeded it
		t.Fatalf("INVALID RUN: seeding an escalation policy returned %d", code)
	}
	var polID uint
	if err := s.w.db.Raw("SELECT id FROM alert_escalation_policies WHERE name = ?", "generic-oracle-policy").Scan(&polID).Error; err != nil || polID == 0 {
		t.Fatalf("INVALID RUN: escalation policy id=%d err=%v", polID, err)
	}

	// G6: PUT, GET, GET for each pair, with values that differ from the seed.
	type pair struct {
		put, get, target string
		body             map[string]any
		keys             []string
	}
	for _, p := range []pair{
		{"PUT /api/v1/alert-escalation-policies/{id}", "GET /api/v1/alert-escalation-policies/{id}", fmt.Sprintf("/api/v1/alert-escalation-policies/%d", polID),
			map[string]any{"min_severity": "critical", "escalate_after_minutes": 40 + n, "enabled": batch2Drive%2 == 0},
			[]string{"id", "name", "min_severity", "escalate_after_minutes", "channel_ids", "enabled"}},
		{"PUT /api/v1/notification-channels/{id}/retry-policy", "GET /api/v1/notification-channels/{id}/retry-policy", fmt.Sprintf("/api/v1/notification-channels/%d/retry-policy", chanID),
			map[string]any{"max_retries": float64(batch2Drive % 10), "retry_backoff_ms": 2000 + n},
			[]string{"channel_id", "max_retries", "retry_backoff_ms"}},
	} {
		skip := func(route string, code int) {
			fail(fmt.Sprintf("%s [admin/generic-readback] G6 read-back: %s answered %d with a real id, so nothing was read back", route, route, code))
		}
		pr := admin("PUT", p.target, p.body)
		pr.Route = p.put
		if code := s.run(pr); code != 200 {
			skip(p.put, code)
			continue
		}
		putData := s.envelopeData(s.lastBody)
		var gets [2]map[string]any
		bad := false
		for i := range gets {
			gr := admin("GET", p.target, nil)
			gr.Route = p.get
			if code := s.run(gr); code != 200 {
				skip(p.get, code)
				bad = true
				break
			}
			gets[i] = s.envelopeData(s.lastBody)
		}
		if bad {
			continue
		}
		for _, v := range readBackViolations(p.put, p.get, p.body, putData, gets[0], gets[1], p.keys) {
			fail(v)
		}
		batch2Counters.readBackFields += len(p.keys)
	}

	// G7 and the success path of every job op. The hygiene snapshot runs twice.
	if err := s.w.db.Exec("DELETE FROM hygiene_trend_snapshots").Error; err != nil {
		t.Fatalf("INVALID RUN: clearing hygiene snapshots: %v", err)
	}
	count := func() int {
		var n int
		if err := s.w.db.Raw("SELECT COUNT(*) FROM hygiene_trend_snapshots").Scan(&n).Error; err != nil {
			t.Fatalf("INVALID RUN: counting hygiene snapshots: %v", err)
		}
		return n
	}
	for _, route := range []string{
		"POST /api/v1/admin/jobs/record-hygiene-snapshot", "POST /api/v1/admin/jobs/record-hygiene-snapshot",
		"POST /api/v1/admin/jobs/rotation-reminders", "POST /api/v1/admin/jobs/expiry-reminders",
		"POST /api/v1/admin/jobs/check-read-quotas", "POST /api/v1/admin/jobs/compliance-digest", "POST /api/v1/admin/jobs/anomaly-alerts",
	} {
		_, target, _ := strings.Cut(route, " ")
		r := admin("POST", target, nil)
		r.Route = route
		s.run(r)
	}
	batch2Counters.snapshotRows = count()
	if batch2Counters.snapshotRows != 1 {
		fail(fmt.Sprintf("POST /api/v1/admin/jobs/record-hygiene-snapshot [admin/generic-ok] G7 job effect: %d snapshot rows for today after two runs, want exactly 1", batch2Counters.snapshotRows))
	}

	// Strict outsider denial with real ids (the sweep's placeholder ids answer 400 first).
	strict := []struct{ route, target string }{
		{"PUT /api/v1/alert-escalation-policies/{id}", fmt.Sprintf("/api/v1/alert-escalation-policies/%d", polID)},
		{"GET /api/v1/alert-escalation-policies/{id}", fmt.Sprintf("/api/v1/alert-escalation-policies/%d", polID)},
		{"PUT /api/v1/notification-channels/{id}/retry-policy", fmt.Sprintf("/api/v1/notification-channels/%d/retry-policy", chanID)},
		{"GET /api/v1/notification-channels/{id}/retry-policy", fmt.Sprintf("/api/v1/notification-channels/%d/retry-policy", chanID)},
	}
	for route := range genericOps {
		if strings.HasPrefix(route, "POST /api/v1/admin/jobs/") {
			_, target, _ := strings.Cut(route, " ")
			strict = append(strict, struct{ route, target string }{route, target})
		}
	}
	for _, c := range strict {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+s.outsiderTok)
		h.Set("Content-Type", "application/json")
		method, _, _ := strings.Cut(c.route, " ")
		r := sweepReq{Method: method, Target: c.target, Header: h, Body: []byte(`{"max_retries":1,"retry_backoff_ms":1000}`), Principal: "outsider", Shape: "generic-real-id", Route: c.route}
		if code := s.run(r); code != http.StatusForbidden && code != http.StatusUnauthorized {
			fail(fmt.Sprintf("%s [outsider/generic-real-id] G5 unauth denial: outsider got %d with a real id, want 401/403", c.route, code))
		}
	}
}

// TestGenericOracles_Batch2ReadBackRedGreen shows G6 can fail: each doctored
// body set is flagged, the honest one is not, and the honest one compared at
// least one field (non-vacuity).
func TestGenericOracles_Batch2ReadBackRedGreen(t *testing.T) {
	sent := map[string]any{"max_retries": float64(4), "retry_backoff_ms": float64(2500)}
	honest := map[string]any{"channel_id": float64(1), "max_retries": float64(4), "retry_backoff_ms": float64(2500)}
	keys := []string{"channel_id", "max_retries", "retry_backoff_ms"}
	clone := func(m map[string]any, k string, v any) map[string]any {
		o := map[string]any{}
		maps.Copy(o, m)
		if k != "" {
			o[k] = v
		}
		return o
	}
	if v := readBackViolations("PUT x", "GET x", sent, honest, honest, honest, keys); len(v) != 0 {
		t.Fatalf("positive control: honest bodies flagged: %v", v)
	}
	for _, c := range []struct {
		name          string
		put, g1, g2   map[string]any
		wantSubstring string
	}{
		{"PUT reply differs from stored", clone(honest, "max_retries", float64(9)), honest, honest, "PUT replied"},
		{"write dropped (GET shows the old value)", honest, clone(honest, "max_retries", float64(3)), clone(honest, "max_retries", float64(3)), "sent"},
		{"non-idempotent read", honest, honest, clone(honest, "retry_backoff_ms", float64(2501)), "two GETs"},
		{"field missing from GET", honest, map[string]any{"channel_id": float64(1)}, honest, "has no"},
	} {
		v := readBackViolations("PUT x", "GET x", sent, c.put, c.g1, c.g2, keys)
		if len(v) == 0 || !strings.Contains(strings.Join(v, "\n"), c.wantSubstring) {
			t.Errorf("%s: not detected (want %q): %v", c.name, c.wantSubstring, v)
		}
	}
}

// TestGenericOracles_Batch2 drives the ten ops end to end through the real router
// and requires the oracles green, and (non-vacuity) that every op reached a 2xx,
// that G6 compared fields, and that G7 saw its row.
func TestGenericOracles_Batch2(t *testing.T) {
	s := newSweep(t, 13)
	defer s.close()
	s.driveGenericOps(t)
	if len(s.scanFailures) > 0 {
		t.Fatalf("INVALID RUN: %s", strings.Join(s.scanFailures, "; "))
	}
	for _, f := range s.oracleFails {
		t.Errorf("%s", f)
	}
	for _, f := range s.unwaivedSecretHits() {
		t.Errorf("%s", f)
	}
	if batch2Counters.readBackFields < 9 || batch2Counters.snapshotRows != 1 {
		t.Errorf("INVALID RUN: non-vacuity counters fields=%d (want >=9) snapshotRows=%d (want 1)", batch2Counters.readBackFields, batch2Counters.snapshotRows)
	}
	for _, route := range batch2Routes() {
		got2xx := false
		for k := range s.genericSeen[route] {
			got2xx = got2xx || k == "admin/2xx"
		}
		if !got2xx {
			t.Errorf("INVALID RUN: %s never returned a 2xx to admin (%v)", route, s.genericSeen[route])
		}
	}
}

func batch2Routes() []string {
	return []string{
		"PUT /api/v1/alert-escalation-policies/{id}", "GET /api/v1/alert-escalation-policies/{id}",
		"PUT /api/v1/notification-channels/{id}/retry-policy", "GET /api/v1/notification-channels/{id}/retry-policy",
		"POST /api/v1/admin/jobs/record-hygiene-snapshot", "POST /api/v1/admin/jobs/rotation-reminders",
		"POST /api/v1/admin/jobs/expiry-reminders", "POST /api/v1/admin/jobs/check-read-quotas",
		"POST /api/v1/admin/jobs/compliance-digest", "POST /api/v1/admin/jobs/anomaly-alerts",
	}
}

// TestGenericOracles_Batch2PlantedHandlers is the red/green proof of G6 and G7
// against the real router: a handler that violates the law is planted in a
// wrapper (never in product code), the drive must go red naming the op, and the
// same drive without the plant must be green. The G1, G2, G3 and G5 plants of
// TestGenericOracles_RedGreen already cover every op of this batch (it iterates
// genericOps).
func TestGenericOracles_Batch2PlantedHandlers(t *testing.T) {
	s := newSweep(t, 17)
	defer s.close()
	real := s.w.router
	defer func() { s.w.router = real }()
	failures := func() []string { return append(append([]string(nil), s.oracleFails...), s.unwaivedSecretHits()...) }
	reset := func() { s.oracleFails, s.genericSeen = nil, nil; s.hits = map[string]*sweepHitRec{} }

	// answer replaces the handler outright: the request never reaches the real one.
	answer := func(route, body string, only func(*http.Request) bool) http.Handler {
		method, pattern, _ := strings.Cut(route, " ")
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == method && genericPathMatch(pattern, r.URL.Path) && (only == nil || only(r)) {
				if r.Header.Get("Authorization") == "Bearer "+s.w.adminTok {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(body))
					return
				}
			}
			real.ServeHTTP(w, r)
		})
	}
	flip := 0
	drift := plantFor(real, "GET /api/v1/alert-escalation-policies/{id}", func(w http.ResponseWriter, r *http.Request, rec *httptest.ResponseRecorder) {
		var env map[string]any
		if rec.Code == 200 && json.Unmarshal(rec.Body.Bytes(), &env) == nil {
			if d, ok := env["data"].(map[string]any); ok {
				flip++
				d["escalate_after_minutes"] = float64(1000 + flip) // a different value on every read
				b, _ := json.Marshal(env)
				copyRec(w, rec, b)
				return
			}
		}
		copyRec(w, rec, rec.Body.Bytes())
	})
	cases := []struct {
		name, route, want string
		plant             http.Handler
	}{
		{"G6 write dropped: PUT answers the new values, stores nothing",
			"PUT /api/v1/notification-channels/{id}/retry-policy", "G6 read-back",
			answer("PUT /api/v1/notification-channels/{id}/retry-policy", `{"success":true,"data":{"channel_id":1,"max_retries":4,"retry_backoff_ms":2500}}`,
				func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/retry-policy") })},
		{"G6 non-idempotent read", "GET /api/v1/alert-escalation-policies/{id}", "G6 read-back", drift},
		{"G7 job answers 200 and records nothing", "POST /api/v1/admin/jobs/record-hygiene-snapshot", "G7 job effect",
			answer("POST /api/v1/admin/jobs/record-hygiene-snapshot", `{"success":true,"data":{"date":"2026-01-01T00:00:00Z","stale_pats":0,"expired_pats":0,"stale_machines":0,"total_pats":0,"total_machines":0}}`, nil)},
	}

	reset()
	s.driveGenericOps(t)
	if f := failures(); len(f) > 0 {
		t.Fatalf("baseline (no plant) is not green: %v", f)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reset()
			s.w.router = c.plant
			s.driveGenericOps(t)
			s.w.router = real
			found := false
			for _, f := range failures() {
				found = found || (strings.Contains(f, c.want) && strings.Contains(f, c.route))
			}
			if !found {
				t.Fatalf("plant %q not detected (want %q on %s): %v", c.name, c.want, c.route, failures())
			}
			reset()
			s.driveGenericOps(t)
			if f := failures(); len(f) > 0 {
				t.Fatalf("after removing the plant the oracle is still red: %v", f)
			}
		})
	}
}
