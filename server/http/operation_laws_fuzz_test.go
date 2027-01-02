package http

// FuzzKeyorixOperationLaws checks algebraic laws of the operation set against
// the same in-process stack as FuzzKeyorixHTTPAPISequence (real router, auth
// middleware, handlers, core, SQLite), with NO shadow model: each law names two
// operation sequences that must be indistinguishable under an observation
// function, and internal/fuzzutil/laws runs both from a reset state.
//
//   - inverse pairs:   grant then revoke == revoke alone (no residual decision)
//   - idempotence:     grant/revoke/delete/same-value update twice == once
//   - commutation:     operations on different secrets, or different
//     principal/scope pairs, in either order (value, decision and per-object
//     audit order)
//   - frame:           a grant in tenant A never moves a decision in tenant B
//   - purity:          a read changes nothing observable
//   - congruence:      states that are observationally equal stay equal under
//     every later operation (laws.Law.Congruence)
//
// docs/fuzzing/operation-laws.md lists every law, its source and its
// observation function, including the laws that need a process-level harness
// (KEK rotation, backup/restore, export/import) and are not run here.
//
// Operations are applied through the real surfaces: grant/revoke through the
// core (as the sequence fuzzer does), secret create/update/rotate/delete and
// every read over HTTP as the global admin or a fuzz principal.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/laws"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/reachcheck"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	lawGrant  = "grant"
	lawRevoke = "revoke"
	lawCreate = "create"
	lawDelete = "delete"
	lawUpdate = "update"
	lawRotate = "rotate"
	lawRead   = "read"

	lawSlots = 4 // logical secrets s0..s3, all in project A / env prod
)

var lawOpKinds = []string{lawGrant, lawRevoke, lawCreate, lawDelete, lawUpdate, lawRotate, lawRead}

// lawBug plants a violation in the ADAPTER (never in production code) so the
// runner can be shown to find it. lawBugNone is the real system.
type lawBug int

const (
	lawBugNone lawBug = iota
	lawBugNonIdempotentRetry
	lawBugRotateDropsOldVersion
	lawBugRevokeLeavesResidual
)

var lawNameSeq atomic.Int64

type lawObject struct {
	sid  uint
	muts int // successful create/update/rotate/delete calls, each one audit event
}

type lawSlot struct {
	name    string
	live    bool
	objects []lawObject // every secret ever created for this slot, oldest first
}

type lawSystem struct {
	t       fuzzFataler
	w       *apiFuzzWorld
	bug     lawBug
	slots   [lawSlots]lawSlot
	lastOp  laws.Op
	hasLast bool
}

func newLawSystem(t fuzzFataler, w *apiFuzzWorld, bug lawBug) *lawSystem {
	return &lawSystem{t: t, w: w, bug: bug}
}

func lawValue(i int) string { return fmt.Sprintf("LAW-VALUE-%d", ((i%4)+4)%4) }

func (s *lawSystem) cur(slot int) *lawObject {
	sl := &s.slots[slot]
	if len(sl.objects) == 0 {
		return nil
	}
	return &sl.objects[len(sl.objects)-1]
}

func (s *lawSystem) system() laws.System {
	return laws.System{Reset: s.reset, Apply: s.apply}
}

// reset restores the logical baseline: no fuzz-principal grants, no law secrets.
func (s *lawSystem) reset() {
	w := s.w
	// A reset that did not happen would run both sides of a law from a state the
	// law does not assume; end the run as invalid instead of comparing them.
	resetFuzzGrants(s.t, w.db, w.principals[0].id, w.principals[1].id, w.principals[2].id)
	for i := range s.slots {
		for _, o := range s.slots[i].objects {
			if err := w.db.Exec("DELETE FROM secret_versions WHERE secret_node_id = ?", o.sid).Error; err != nil {
				s.t.Fatalf("INVALID RUN: reset: deleting the versions of secret %d: %v", o.sid, err)
			}
			if err := w.db.Exec("DELETE FROM secret_nodes WHERE id = ?", o.sid).Error; err != nil {
				s.t.Fatalf("INVALID RUN: reset: deleting secret %d: %v", o.sid, err)
			}
		}
		s.slots[i] = lawSlot{}
	}
	s.hasLast = false
}

func (s *lawSystem) adminReq(method, target, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.Header.Set("Authorization", "Bearer "+s.w.adminTok)
	rec := httptest.NewRecorder()
	s.w.router.ServeHTTP(rec, req)
	return rec
}

func (s *lawSystem) scopeFor(sel int) core.Scope {
	if ((sel%2)+2)%2 == 1 {
		return core.Scope{ProjectID: s.w.projBID}
	}
	return core.Scope{ProjectID: s.w.projAID}
}

func (s *lawSystem) apply(op laws.Op) {
	defer func() { s.lastOp, s.hasLast = op, true }()
	ctx := context.Background()
	w := s.w
	pi := ((op.A % 3) + 3) % 3
	slot := ((op.A % lawSlots) + lawSlots) % lawSlots
	switch op.Kind {
	case lawGrant:
		_ = w.c.AssignUserRole(ctx, 0, w.principals[pi].id, w.readerRole, s.scopeFor(op.B), false)
	case lawRevoke:
		if s.bug == lawBugRevokeLeavesResidual && pi == 1 {
			return // planted: the revoke is acknowledged but the grant stays
		}
		_ = w.c.RemoveUserRole(ctx, 0, w.principals[pi].id, w.readerRole, s.scopeFor(op.B))
	case lawCreate:
		sl := &s.slots[slot]
		if !sl.live {
			sl.name = fmt.Sprintf("law-%d-s%d", lawNameSeq.Add(1), slot)
		}
		body := fmt.Sprintf(`{"name":%q,"value":%q,"project_id":%d,"environment_id":%d,"type":"password"}`,
			sl.name, lawValue(op.B), w.projAID, w.envAID)
		if rec := s.adminReq(http.MethodPost, "/api/v1/secrets/", body); rec.Code == http.StatusCreated && !sl.live {
			var node models.SecretNode
			if e := w.db.Where("name = ? AND project_id = ?", sl.name, w.projAID).First(&node).Error; e == nil && node.ID != 0 {
				sl.live = true
				sl.objects = append(sl.objects, lawObject{sid: node.ID})
				s.mutated(slot)
			}
		}
	case lawDelete:
		if o := s.cur(slot); o != nil {
			if rec := s.adminReq(http.MethodDelete, fmt.Sprintf("/api/v1/secrets/%d", o.sid), ""); rec.Code == http.StatusNoContent {
				s.slots[slot].live = false
				s.mutated(slot)
			}
		}
	case lawUpdate:
		if o := s.cur(slot); o != nil {
			val := lawValue(op.B)
			if s.bug == lawBugNonIdempotentRetry && s.hasLast && s.lastOp == op {
				val += "-retried" // planted: a repeated identical request is applied as a new one
			}
			body := fmt.Sprintf(`{"value":%q}`, val)
			if rec := s.adminReq(http.MethodPut, fmt.Sprintf("/api/v1/secrets/%d", o.sid), body); rec.Code == http.StatusOK {
				s.mutated(slot)
			}
		}
	case lawRotate:
		if o := s.cur(slot); o != nil {
			body := fmt.Sprintf(`{"new_value":%q}`, lawValue(op.B))
			if rec := s.adminReq(http.MethodPost, fmt.Sprintf("/api/v1/secrets/%d/rotate", o.sid), body); rec.Code == http.StatusOK {
				if s.bug == lawBugRotateDropsOldVersion {
					// planted: rotation loses every version below the new one
					w.db.Exec("DELETE FROM secret_versions WHERE secret_node_id = ? AND version_number < (SELECT MAX(version_number) FROM secret_versions WHERE secret_node_id = ?)", o.sid, o.sid)
				}
				s.mutated(slot)
			}
		}
	case lawRead:
		who, ref := ((op.A%4)+4)%4, s.refFor(op.B)
		_ = s.probe(who, ref)
	}
}

// mutated counts a successful mutation on the slot's current object and waits
// for its audit event: the handlers write audit asynchronously, so without this
// barrier two sequential requests could land their events in either order and
// the per-object audit order would not be observable deterministically.
func (s *lawSystem) mutated(slot int) {
	o := s.cur(slot)
	o.muts++
	deadline := time.Now().Add(10 * time.Second)
	for s.auditClasses(o.sid) < o.muts {
		if time.Now().After(deadline) {
			s.t.Fatalf("AUDIT COMPLETENESS: %d successful mutations of secret %d but fewer audit events after 10s", o.muts, o.sid)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

var lawMutationEvents = []string{"secret.created", "secret.updated", "secret.rotated", "secret.deleted"}

func (s *lawSystem) auditClasses(sid uint) int {
	var n int64
	s.w.db.Model(&models.AuditEvent{}).
		Where("secret_node_id = ? AND event_type IN ?", sid, lawMutationEvents).Count(&n)
	return int(n)
}

func (s *lawSystem) auditOrder(sid uint) string {
	var evs []models.AuditEvent
	s.w.db.Where("secret_node_id = ? AND event_type IN ?", sid, lawMutationEvents).Order("id").Find(&evs)
	names := make([]string, len(evs))
	for i, e := range evs {
		names[i] = strings.TrimPrefix(e.EventType, "secret.")
	}
	return strings.Join(names, ",")
}

// refFor maps an op argument to a probe ref: 0 -> sa, 1 -> sb, 2.. -> slot refs.
func (s *lawSystem) refFor(sel int) string {
	sel = ((sel % (2 + lawSlots)) + 2 + lawSlots) % (2 + lawSlots)
	switch sel {
	case 0:
		return s.w.refA
	case 1:
		return s.w.refB
	}
	return s.slotRef(sel - 2)
}

func (s *lawSystem) slotRef(slot int) string {
	if name := s.slots[slot].name; name != "" {
		return "proja/prod/" + name
	}
	return fmt.Sprintf("proja/prod/law-absent-s%d", slot)
}

// probe reads ref as who (0 admin, 1..3 fuzz principals) and returns the
// decision: the status code, plus the value on a 200.
func (s *lawSystem) probe(who int, ref string) string {
	tok := s.w.adminTok
	if who > 0 {
		tok = s.w.principals[(who-1)%len(s.w.principals)].token
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/value?ref="+ref, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.w.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return fmt.Sprint(rec.Code)
	}
	var resp struct {
		Data struct {
			Value string `json:"value"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		return "200:undecodable"
	}
	return "200:" + resp.Data.Value
}

type lawProbe struct{ label, ref string }

func (s *lawSystem) grid(probes []lawProbe) string {
	var b strings.Builder
	for who := 0; who <= len(s.w.principals); who++ {
		for _, pr := range probes {
			fmt.Fprintf(&b, "%d|%s|%s\n", who, pr.label, s.probe(who, pr.ref))
		}
	}
	return b.String()
}

// allProbes: sa, sb and the four logical slots, labelled by logical name so a
// slot that was created and deleted looks like one that never existed.
func (s *lawSystem) allProbes() []lawProbe {
	ps := []lawProbe{{"sa", s.w.refA}, {"sb", s.w.refB}}
	for i := range s.slots {
		ps = append(ps, lawProbe{fmt.Sprintf("slot%d", i), s.slotRef(i)})
	}
	return ps
}

// Observation functions. Each masks what its laws must not distinguish.

// obsDecisions: per principal (admin + three fuzz principals), per probe secret
// (sa, sb, four slots), the read decision and value. Masks ids, version counters,
// audit rows and the per-run secret names.
func (s *lawSystem) obsDecisions() string { return s.grid(s.allProbes()) }

// obsTenantB: decisions on the project-B secret only.
func (s *lawSystem) obsTenantB() string { return s.grid([]lawProbe{{"sb", s.w.refB}}) }

// obsHistory: the value of version 1 of every secret ever created. Current
// values are not observed: a rotation is supposed to change those.
func (s *lawSystem) obsHistory() string {
	var b strings.Builder
	for i := range s.slots {
		for j, o := range s.slots[i].objects {
			v, err := s.w.c.GetSecretValueByVersion(context.Background(), o.sid, 1)
			if err != nil {
				fmt.Fprintf(&b, "v1|slot%d#%d|err\n", i, j)
				continue
			}
			fmt.Fprintf(&b, "v1|slot%d#%d|%s\n", i, j, v)
		}
	}
	return b.String()
}

// obsAudit: decisions plus, per slot, the mutation audit classes of each of its
// objects in event order. The order ACROSS objects is deliberately not observed.
func (s *lawSystem) obsAudit() string {
	var b strings.Builder
	b.WriteString(s.obsDecisions())
	for i := range s.slots {
		for j, o := range s.slots[i].objects {
			fmt.Fprintf(&b, "audit|slot%d#%d|%s\n", i, j, s.auditOrder(o.sid))
		}
	}
	return b.String()
}

type lawEntry struct {
	law laws.Law
	obs func(*lawSystem) string
}

func op(kind string, a, b int) laws.Op { return laws.Op{Kind: kind, A: a, B: b} }

func pj(p laws.Params) (int, int, int, int) {
	return ((p.A % 3) + 3) % 3, ((p.B % 2) + 2) % 2, ((p.C % 3) + 3) % 3, ((p.D % 2) + 2) % 2
}

func slotOf(i int) int { return ((i % lawSlots) + lawSlots) % lawSlots }

var lawMutators = []string{lawCreate, lawDelete, lawUpdate, lawRotate}

var lawTable = []lawEntry{
	{laws.Law{Name: "grant-revoke-cancel", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		pi, j, _, _ := pj(p)
		return []laws.Op{op(lawRevoke, pi, j)}, []laws.Op{op(lawGrant, pi, j), op(lawRevoke, pi, j)}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "grant-idempotent", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		pi, j, _, _ := pj(p)
		g := op(lawGrant, pi, j)
		return []laws.Op{g}, []laws.Op{g, g}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "revoke-idempotent", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		pi, j, _, _ := pj(p)
		r := op(lawRevoke, pi, j)
		return []laws.Op{r}, []laws.Op{r, r}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "grant-revoke-commute-disjoint", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		pi, j, qi, k := pj(p)
		if pi == qi && j == k {
			return nil, nil, false
		}
		x, y := op(lawGrant, pi, j), op(lawRevoke, qi, k)
		return []laws.Op{x, y}, []laws.Op{y, x}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "create-delete-cancel", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		s := slotOf(p.A)
		return []laws.Op{op(lawDelete, s, 0)}, []laws.Op{op(lawCreate, s, p.B), op(lawDelete, s, 0)}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "delete-idempotent", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		d := op(lawDelete, slotOf(p.A), 0)
		return []laws.Op{d}, []laws.Op{d, d}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "update-same-value-idempotent", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		u := op(lawUpdate, slotOf(p.A), p.B)
		return []laws.Op{u}, []laws.Op{u, u}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "rotate-supersede", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		s := slotOf(p.A)
		return []laws.Op{op(lawRotate, s, p.B), op(lawRotate, s, p.C)}, []laws.Op{op(lawRotate, s, p.C)}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "rotate-keeps-prior-version", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		return []laws.Op{op(lawRotate, slotOf(p.A), p.B)}, nil, true
	}}, (*lawSystem).obsHistory},
	{laws.Law{Name: "different-secrets-commute", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		s, t := slotOf(p.A), slotOf(p.B)
		if s == t {
			return nil, nil, false
		}
		kx, ky := lawMutators[((p.C%4)+4)%4], lawMutators[(((p.C/4)%4)+4)%4]
		x, y := op(kx, s, p.D), op(ky, t, p.D/4)
		return []laws.Op{x, y}, []laws.Op{y, x}, true
	}}, (*lawSystem).obsAudit},
	{laws.Law{Name: "tenant-grant-frame", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		pi, _, _, _ := pj(p)
		kind := lawGrant
		if p.C%2 != 0 {
			kind = lawRevoke
		}
		return nil, []laws.Op{op(kind, pi, 0)}, true // scope 0 = project A; observation = project B only
	}}, (*lawSystem).obsTenantB},
	{laws.Law{Name: "read-is-pure", Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		return nil, []laws.Op{op(lawRead, p.A, p.B)}, true
	}}, (*lawSystem).obsDecisions},
	{laws.Law{Name: "neutral-sequence-congruence", Congruence: true, Pair: func(p laws.Params) ([]laws.Op, []laws.Op, bool) {
		pi, j, _, _ := pj(p)
		s := slotOf(p.B)
		switch ((p.C % 3) + 3) % 3 {
		case 0:
			return nil, []laws.Op{op(lawGrant, pi, j), op(lawRevoke, pi, j)}, true
		case 1:
			return nil, []laws.Op{op(lawCreate, s, p.D), op(lawDelete, s, 0)}, true
		}
		return nil, []laws.Op{op(lawRead, p.A, p.D)}, true
	}}, (*lawSystem).obsDecisions},
}

func lawIndex(name string) int {
	for i, e := range lawTable {
		if e.law.Name == name {
			return i
		}
	}
	panic("unknown law " + name)
}

// decodeLawProgram: byte 0 picks the law, bytes 1-4 its params, byte 5 the tail
// length (0..3), then 4 bytes per operation (kind, A, B, C), at most 20 ops; the
// last tail-length operations are the tail, the rest the base.
func decodeLawProgram(data []byte) (idx int, p laws.Params, base, tail []laws.Op) {
	get := func(i int) int {
		if i < len(data) {
			return int(int8(data[i]))
		}
		return 0
	}
	idx = get(0)
	if idx < 0 {
		idx = -idx
	}
	idx %= len(lawTable)
	p = laws.Params{A: get(1), B: get(2), C: get(3), D: get(4)}
	tailLen := get(5) & 3
	var ops []laws.Op
	for i := 6; i+3 < len(data) && len(ops) < 20; i += 4 {
		ops = append(ops, laws.Op{Kind: lawOpKinds[int(data[i])%len(lawOpKinds)], A: int(data[i+1]), B: int(data[i+2]), C: int(data[i+3])})
	}
	if tailLen > len(ops) {
		tailLen = len(ops)
	}
	return idx, p, ops[:len(ops)-tailLen], ops[len(ops)-tailLen:]
}

func lawStates() []string {
	var s []string
	for _, e := range lawTable {
		s = append(s, "laws.applied."+e.law.Name)
	}
	return s
}

func runLawInstance(t testing.TB, w *apiFuzzWorld, bug lawBug, idx int, p laws.Params, base, tail []laws.Op) (*laws.Failure, bool) {
	// Both sides of a law dial from httptest's one address. A budget spent by an
	// earlier input answers every op 429 on both sides, and the law then holds
	// without anything having been checked.
	resetTokenAuthFailureBudgets()
	sys := newLawSystem(t, w, bug)
	defer sys.reset()
	e := lawTable[idx]
	return laws.Check(sys.system(), func() string { return e.obs(sys) }, e.law, base, tail, p)
}

// lawSeed encodes one law instance for the corpus.
func lawSeed(law string, p laws.Params, tailLen int, ops ...laws.Op) []byte {
	b := []byte{byte(lawIndex(law)), byte(p.A), byte(p.B), byte(p.C), byte(p.D), byte(tailLen)}
	for _, o := range ops {
		k := 0
		for i, name := range lawOpKinds {
			if name == o.Kind {
				k = i
			}
		}
		b = append(b, byte(k), byte(o.A), byte(o.B), byte(o.C))
	}
	return b
}

func FuzzKeyorixOperationLaws(f *testing.F) {
	w := buildAPIFuzzWorldSQLite(f)
	f.Cleanup(i18n.ResetForTesting)
	reachcheck.Declare("operation-laws", lawStates()...)

	// One seed per law; each base puts the system in a state where the law bites.
	mk := func(s, v int) laws.Op { return op(lawCreate, s, v) }
	f.Add(lawSeed("grant-revoke-cancel", laws.Params{A: 0, B: 0}, 1, op(lawGrant, 1, 0), op(lawRead, 1, 2)))
	f.Add(lawSeed("grant-idempotent", laws.Params{A: 1, B: 0}, 0, mk(0, 1)))
	f.Add(lawSeed("revoke-idempotent", laws.Params{A: 0, B: 1}, 0, op(lawGrant, 0, 1)))
	f.Add(lawSeed("grant-revoke-commute-disjoint", laws.Params{A: 0, B: 0, C: 1, D: 0}, 0, op(lawGrant, 1, 0)))
	f.Add(lawSeed("create-delete-cancel", laws.Params{A: 0, B: 2}, 1, mk(1, 0), op(lawGrant, 0, 0)))
	f.Add(lawSeed("delete-idempotent", laws.Params{A: 0}, 0, mk(0, 1)))
	f.Add(lawSeed("update-same-value-idempotent", laws.Params{A: 0, B: 2}, 0, mk(0, 1)))
	f.Add(lawSeed("rotate-supersede", laws.Params{A: 0, B: 1, C: 2}, 0, mk(0, 0)))
	f.Add(lawSeed("rotate-keeps-prior-version", laws.Params{A: 0, B: 3}, 0, mk(0, 1)))
	f.Add(lawSeed("different-secrets-commute", laws.Params{A: 0, B: 1, C: 2 + 4*3, D: 5}, 0, mk(0, 0), mk(1, 1)))
	f.Add(lawSeed("tenant-grant-frame", laws.Params{A: 0, C: 0}, 0, op(lawGrant, 0, 1)))
	f.Add(lawSeed("read-is-pure", laws.Params{A: 1, B: 0}, 0, op(lawGrant, 0, 0)))
	f.Add(lawSeed("neutral-sequence-congruence", laws.Params{A: 0, B: 1, C: 1, D: 0}, 1, op(lawGrant, 1, 0), op(lawRead, 0, 3)))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		idx, p, base, tail := decodeLawProgram(data)
		if only := os.Getenv("KEYORIX_LAWS_ONLY"); only != "" { // survey mode: spend the whole budget on one law
			idx = lawIndex(only)
		}
		fail, applied := runLawInstance(t, w, lawBugNone, idx, p, base, tail)
		if applied {
			reachcheck.Reached("laws.applied." + lawTable[idx].law.Name)
		}
		if fail != nil {
			t.Fatalf("%s", fail)
		}
	})
}
