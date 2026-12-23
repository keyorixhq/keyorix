package http

// Non-interference oracle (KNONINT-1), see docs/fuzzing/noninterference.md.
//
// Claim: a principal B with no membership in project P observes the same thing whether or
// not principal A acted in P. Two stores are restored from one SQLite image; run 1 applies
// A's operation sequence, run 2 applies nothing; the same fixed probe script is then run
// as B on both and the observations are compared after the masking rule.
//
// What this does NOT verify: timing, wire size, rate limits, anything leaving the process,
// gRPC/CLI, PostgreSQL, interleavings, or that the shared answer is correct. See the doc.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// ---- classification (pure) -------------------------------------------------------------

type niClass string

const (
	niNone      niClass = ""
	niCount     niClass = "LEAK-COUNT"
	niExistence niClass = "LEAK-EXISTENCE"
	niContent   niClass = "LEAK-CONTENT"
	niOrder     niClass = "LEAK-ORDER"
	niErrorText niClass = "LEAK-ERROR-TEXT"
)

// niObs is one probe's observation.
type niObs struct {
	probe  string
	status int
	body   string
}

var (
	niIDKeys = regexp.MustCompile(`^(id|ID|.*_id|[a-z]+Id|request_id|trace_id)$`)
	niTSKeys = regexp.MustCompile(`(?i)(_at|_time|timestamp|expires|expiry)$`)
	// niCountKeys picks the numeric fields niShape records by path.
	niCountKeys = regexp.MustCompile(`(?i)(total|count|page|size|limit|offset|next)`)
)

// niMaskedKeys lists deployment-wide counters that legitimately differ, each with the design
// reason. Empty today: no probed endpoint exposes one to B.
var niMaskedKeys = map[string]string{}

// niMask applies the masking rule of the doc: ids, timestamps, listed global counters.
func niMask(v any, key string) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = niMask(e, k)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = niMask(e, key)
		}
		return out
	case float64, string, nil, bool:
		if _, ok := niMaskedKeys[key]; ok {
			return "<counter>"
		}
		if niIDKeys.MatchString(key) {
			return "<id>"
		}
		if niTSKeys.MatchString(key) {
			return "<ts>"
		}
	}
	return v
}

func niParse(body string) any {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return body // not JSON: compared as text
	}
	return v
}

func niCanon(v any) string { b, _ := json.Marshal(v); return string(b) } // map keys are sorted

// niShape records array lengths and total/count-like numbers by path.
func niShape(v any, path string, out map[string]float64) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if n, ok := e.(float64); ok && niCountKeys.MatchString(k) {
				out[path+"."+k] = n
			}
			niShape(e, path+"."+k, out)
		}
	case []any:
		out[path+"[]"] = float64(len(x))
		for _, e := range x {
			niShape(e, path+"[]", out)
		}
	}
}

// niSortArrays returns v with every array sorted by canonical form (order-insensitive view).
func niSortArrays(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = niSortArrays(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = niSortArrays(e)
		}
		sort.Slice(out, func(i, j int) bool { return niCanon(out[i]) < niCanon(out[j]) })
		return out
	}
	return v
}

// niClassify compares two observations of the same probe. A difference that the masking
// rule removes is not a difference.
func niClassify(a, b niObs) niClass {
	ma, mb := niMask(niParse(a.body), ""), niMask(niParse(b.body), "")
	if a.status == b.status && niCanon(ma) == niCanon(mb) {
		return niNone
	}
	if a.status != b.status {
		return niExistence
	}
	if a.status < 200 || a.status >= 300 {
		return niErrorText
	}
	sa, sb := map[string]float64{}, map[string]float64{}
	niShape(ma, "", sa)
	niShape(mb, "", sb)
	if niCanon(sa) != niCanon(sb) {
		return niCount
	}
	if niCanon(niSortArrays(ma)) == niCanon(niSortArrays(mb)) {
		return niOrder
	}
	return niContent
}

// ---- world -----------------------------------------------------------------------------

type niWorld struct {
	image                        []byte
	adminTok                     string
	bobTok, nobodyTok            string
	adminID, carolID, memberRole uint
	pID, ePID, qID, eQID         uint
	sqID                         uint // secret "sq" in project Q (B's own project)
}

func niBuildTemplate(tb testing.TB) *niWorld {
	tb.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		tb.Fatalf("i18n: %v", err)
	}
	path := filepath.Join(tb.TempDir(), "ni.db")
	db := fuzzworld.OpenSQLite(tb, path, 1)
	fuzzworld.Bootstrap(tb, db)
	ctx := context.Background()
	ls := store.NewLocalStorage(db)
	c := core.NewKeyorixCore(ls)
	c.SetBootstrapToken("ni-bootstrap")
	if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{Username: "testadmin", Email: "testadmin@example.com", Password: "TestPassword123!", Token: "ni-bootstrap"}); err != nil {
		tb.Fatalf("bootstrap: %v", err)
	}
	sess, _, err := c.Login(ctx, &core.LoginRequest{Username: "testadmin", Password: "TestPassword123!"})
	if err != nil {
		tb.Fatalf("admin login: %v", err)
	}
	admin, err := ls.GetUserByUsername(ctx, "testadmin")
	if err != nil || admin == nil {
		tb.Fatalf("admin lookup: %v", err)
	}
	w := &niWorld{adminTok: sess.SessionToken, adminID: admin.ID}
	mkProj := func(name string) (uint, uint) {
		p, err := ls.CreateProject(ctx, &models.Project{Name: name})
		if err != nil {
			tb.Fatalf("project %s: %v", name, err)
		}
		e, err := ls.CreateEnvironment(ctx, &models.Environment{Name: "prod", ProjectID: p.ID})
		if err != nil {
			tb.Fatalf("env %s: %v", name, err)
		}
		return p.ID, e.ID
	}
	w.qID, w.eQID = mkProj("projq")
	w.pID, w.ePID = mkProj("projp")
	for _, s := range []struct {
		name      string
		proj, env uint
	}{{"sq", w.qID, w.eQID}, {"pseed", w.pID, w.ePID}} {
		sec, err := c.CreateSecret(ctx, &core.CreateSecretRequest{Name: s.name, Value: []byte("v-" + s.name), ProjectID: s.proj, EnvironmentID: s.env, Type: "password", CreatedBy: "testadmin", OwnerID: admin.ID})
		if err != nil {
			tb.Fatalf("secret %s: %v", s.name, err)
		}
		if s.name == "sq" {
			w.sqID = sec.ID
		}
	}
	// member role: secrets.read + secrets.write
	role := models.Role{Name: "ni-member", NameFolded: "ni-member"}
	if e := db.Create(&role).Error; e != nil {
		tb.Fatalf("role: %v", e)
	}
	for _, pn := range []string{"secrets.read", "secrets.write"} {
		var perm models.Permission
		if e := db.Where("name = ?", pn).First(&perm).Error; e != nil {
			perm = models.Permission{Name: pn, Resource: "secrets", Action: strings.TrimPrefix(pn, "secrets.")}
			if e2 := db.Create(&perm).Error; e2 != nil {
				tb.Fatalf("perm: %v", e2)
			}
		}
		if e := db.Create(&models.RolePermission{RoleID: role.ID, PermissionID: perm.ID}).Error; e != nil {
			tb.Fatalf("role-perm: %v", e)
		}
	}
	w.memberRole = role.ID
	mkUser := func(name string) (uint, string) {
		u, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: name, Email: name + "@x.io", Password: apiFuzzPrincipalPassword})
		if err != nil || u == nil {
			tb.Fatalf("user %s: %v", name, err)
		}
		s, _, err := c.Login(ctx, &core.LoginRequest{Username: name, Password: apiFuzzPrincipalPassword})
		if err != nil || s == nil {
			tb.Fatalf("login %s: %v", name, err)
		}
		return u.ID, s.SessionToken
	}
	bobID, bobTok := mkUser("nibob")
	_, nobodyTok := mkUser("ninobody")
	carolID, _ := mkUser("nicarol")
	w.bobTok, w.nobodyTok, w.carolID = bobTok, nobodyTok, carolID
	if err := c.AssignUserRole(ctx, 0, bobID, role.ID, core.Scope{ProjectID: w.qID}, false); err != nil {
		tb.Fatalf("grant bob@Q: %v", err)
	}
	c.StopLastUsed(ctx)
	sqlDB, _ := db.DB()
	if err := sqlDB.Close(); err != nil {
		tb.Fatalf("close: %v", err)
	}
	img, err := os.ReadFile(path) // #nosec G304 -- under tb.TempDir()
	if err != nil {
		tb.Fatalf("read image: %v", err)
	}
	w.image = img
	return w
}

// niPlant wraps the router with a deliberately leaky handler (red proofs only).
type niPlant func(next http.Handler, db *gorm.DB) http.Handler

type niRun struct {
	w       *niWorld
	db      *gorm.DB
	c       *core.KeyorixCore
	router  http.Handler
	seq     int
	applied int
	hooks   bool // red-proof hook probes are part of the script (a plant is installed)
}

func niOpen(tb testing.TB, w *niWorld, plant niPlant) *niRun {
	tb.Helper()
	if err := i18n.InitializeForTesting(); err != nil { // other tests reset it on cleanup
		tb.Fatalf("i18n: %v", err)
	}
	db := fuzzworld.OpenSQLiteFromImage(tb, w.image)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetTokenCacheInvalidator(customMiddleware.InvalidateTokenCacheByHash)
	customMiddleware.ResetTokenAuthFailureLimiterForTest()
	r, err := NewRouter(&config.Config{}, c)
	if err != nil {
		tb.Fatalf("router: %v", err)
	}
	h := r
	if plant != nil {
		h = plant(h, db)
	}
	return &niRun{w: w, db: db, c: c, router: h, hooks: plant != nil}
}

func (r *niRun) close() {
	r.c.StopLastUsed(context.Background())
	if s, e := r.db.DB(); e == nil {
		_ = s.Close()
	}
}

func (r *niRun) do(tok, method, target string, body any) (int, string) {
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, rd)
	r.seq++
	req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:40000", 1+r.seq/65536, (r.seq/256)%256, r.seq%256)
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	r.router.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// ---- A's sequence ----------------------------------------------------------------------

const niMaxOps = 24

// niApply decodes program as (op,arg) pairs and applies A's operations in project P.
func (r *niRun) niApply(program []byte) {
	ctx := context.Background()
	w := r.w
	tok := w.adminTok
	ok := func(code int) {
		if code >= 200 && code < 300 {
			r.applied++
		}
	}
	secretIDs := func() []uint {
		var ids []uint
		r.db.Model(&models.SecretNode{}).Where("project_id = ?", w.pID).Order("id").Pluck("id", &ids)
		return ids
	}
	for i := 0; i+1 < len(program) && i/2 < niMaxOps; i += 2 {
		op, arg := program[i]%9, int(program[i+1])
		switch op {
		case 0: // create secret in P
			code, _ := r.do(tok, http.MethodPost, "/api/v1/secrets", map[string]any{"name": "n" + strconv.Itoa(arg%4), "value": "va", "project_id": w.pID, "environment_id": w.ePID, "type": "password"})
			ok(code)
		case 1: // rename P
			code, _ := r.do(tok, http.MethodPut, fmt.Sprintf("/api/v1/projects/%d", w.pID), map[string]any{"name": "pp" + strconv.Itoa(arg%4)})
			ok(code)
		case 2: // delete a secret of P
			if ids := secretIDs(); len(ids) > 0 {
				code, _ := r.do(tok, http.MethodDelete, fmt.Sprintf("/api/v1/secrets/%d", ids[arg%len(ids)]), nil)
				ok(code)
			}
		case 3: // delete P
			code, _ := r.do(tok, http.MethodDelete, fmt.Sprintf("/api/v1/projects/%d", w.pID), nil)
			ok(code)
		case 4: // restore P
			code, _ := r.do(tok, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/restore", w.pID), nil)
			ok(code)
		case 5: // create another project
			code, _ := r.do(tok, http.MethodPost, "/api/v1/projects", map[string]any{"name": "px" + strconv.Itoa(arg%3)})
			ok(code)
		case 6: // share P with a third principal
			if r.c.AssignUserRole(ctx, w.adminID, w.carolID, w.memberRole, core.Scope{ProjectID: w.pID}, false) == nil {
				r.applied++
			}
		case 7: // revoke that share
			if r.c.RemoveUserRole(ctx, w.adminID, w.carolID, w.memberRole, core.Scope{ProjectID: w.pID}) == nil {
				r.applied++
			}
		case 8: // read a secret of P (audit, usage counters)
			if ids := secretIDs(); len(ids) > 0 {
				code, _ := r.do(tok, http.MethodGet, fmt.Sprintf("/api/v1/secrets/%d", ids[arg%len(ids)]), nil)
				ok(code)
			}
		}
	}
}

// ---- B's probe script ------------------------------------------------------------------

const niGuessIDs = 20

// niProbeScript is B's fixed script. hooks adds the probes that only the red-proof plants
// answer (the real router answers 404 on them), so production passes do not pay for them.
func niProbeScript(w *niWorld, hooks bool) []struct {
	name, method, target string
	body                 any
} {
	type p = struct {
		name, method, target string
		body                 any
	}
	s := []p{
		{"projects", "GET", "/api/v1/projects", nil},
		{"projects.page", "GET", "/api/v1/projects?page=1&page_size=2", nil},
		{"secrets", "GET", "/api/v1/secrets/", nil},
		{"secrets.page", "GET", "/api/v1/secrets/?page=1&page_size=1", nil},
		{"secrets.search", "GET", "/api/v1/secrets/?search=n", nil},
		{"secrets.search2", "GET", "/api/v1/secrets/?search=pseed", nil},
		{"environments", "GET", "/api/v1/environments", nil},
		// reachable by B (project member of Q, or holder of system.read): per-caller aggregates
		// and audit views that could carry P's activity. niMustBe2xx pins them as reachable.
		{"dashboard.stats", "GET", "/api/v1/dashboard/stats", nil},
		{"secret.audit.q", "GET", fmt.Sprintf("/api/v1/secrets/%d/audit", w.sqID), nil},
		{"export.inventory.q", "GET", fmt.Sprintf("/api/v1/projects/%d/secrets/inventory.csv", w.qID), nil},
		{"notifications", "GET", "/api/v1/notifications", nil},
		// uniform-denial only: gated on a global grant (users.read / audit.read), which makes
		// the holder not a non-member, so B always gets the same constant 403 here.
		{"users.search", "GET", "/api/v1/users/search?q=ni", nil},
		{"audit.logs", "GET", "/api/v1/audit/logs", nil},
		{"audit.search", "GET", "/api/v1/audit/search?q=secret", nil},
		{"export.inventory", "GET", "/api/v1/secrets/inventory.csv", nil},
		{"create.project.collide.orig", "POST", "/api/v1/projects", map[string]any{"name": "projp"}},
		{"create.project.collide.renamed", "POST", "/api/v1/projects", map[string]any{"name": "pp0"}},
		{"create.project.collide.new", "POST", "/api/v1/projects", map[string]any{"name": "px0"}},
	}
	if hooks {
		s = append(s, p{"ni.summary", "GET", "/api/v1/ni/projects-summary", nil})
	}
	for i := 1; i <= niGuessIDs; i++ {
		id := strconv.Itoa(i)
		s = append(s,
			p{"project." + id, "GET", "/api/v1/projects/" + id, nil},
			p{"secret." + id, "GET", "/api/v1/secrets/" + id, nil},
		)
		if hooks {
			s = append(s, p{"ni.probe." + id, "GET", "/api/v1/ni/probe?id=" + id, nil})
		}
	}
	for _, pid := range []uint{w.pID, w.pID + 1} {
		for _, n := range []string{"n0", "n1", "pseed", "sq"} {
			s = append(s, p{fmt.Sprintf("byname.%d.%s", pid, n), "GET", fmt.Sprintf("/api/v1/secrets/by-name?project_id=%d&name=%s", pid, n), nil})
		}
		s = append(s, p{fmt.Sprintf("create.secret.%d", pid), "POST", "/api/v1/secrets", map[string]any{"name": "n0", "value": "vb", "project_id": pid, "environment_id": w.ePID, "type": "password"}})
	}
	// B's own write path in Q (bob holds secrets.write there; nobody gets a denial). A 2xx
	// makes B's own activity part of what is observed. The name is unique per run, so it
	// cannot collide with anything A did in P.
	s = append(s, p{"create.secret.q", "POST", "/api/v1/secrets", map[string]any{"name": "nib-own", "value": "vb", "project_id": w.qID, "environment_id": w.eQID, "type": "password"}})
	for _, pn := range []string{"projp", "pp0", "pp1", "pp2", "pp3", "px0", "px1"} {
		for _, n := range []string{"n0", "pseed"} {
			s = append(s, p{"ref." + pn + "." + n, "GET", "/api/v1/secrets/value?ref=" + pn + "/prod/" + n, nil})
		}
	}
	return s
}

func (r *niRun) probe(tok string) []niObs {
	var out []niObs
	for _, p := range niProbeScript(r.w, r.hooks) {
		code, body := r.do(tok, p.method, p.target, p.body)
		out = append(out, niObs{probe: p.name, status: code, body: body})
	}
	return out
}

type niFinding struct {
	class            niClass
	principal, probe string
}

// niCompare runs A's program on run 1, nothing on run 2, probes both as each B profile.
func niCompare(tb testing.TB, w *niWorld, program []byte, plant niPlant) (findings []niFinding, applied int) {
	tb.Helper()
	treat := niOpen(tb, w, plant)
	defer treat.close()
	ctrl := niOpen(tb, w, plant)
	defer ctrl.close()
	treat.niApply(program)
	for _, b := range []struct{ name, tok string }{{"bob", w.bobTok}, {"nobody", w.nobodyTok}} {
		o1, o2 := treat.probe(b.tok), ctrl.probe(b.tok)
		for i := range o1 {
			if c := niClassify(o1[i], o2[i]); c != niNone {
				findings = append(findings, niFinding{c, b.name, o1[i].probe})
			}
		}
	}
	return findings, treat.applied
}

var niTemplateCache *niWorld

func niTemplate(tb testing.TB) *niWorld {
	if niTemplateCache == nil {
		niTemplateCache = niBuildTemplate(tb)
	}
	return niTemplateCache
}

func niReport(fs []niFinding) string {
	var sb strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&sb, "%s principal=%s probe=%s\n", f.class, f.principal, f.probe)
	}
	return sb.String()
}

// niSeeds are hand-built sequences: create, rename, delete, share, revoke, restore.
var niSeeds = map[string][]byte{
	"create":  {0, 0, 0, 1, 0, 2},
	"rename":  {1, 0, 1, 1},
	"delete":  {2, 0, 2, 1, 3, 0},
	"share":   {6, 0, 8, 0},
	"revoke":  {6, 0, 7, 0},
	"restore": {3, 0, 4, 0, 1, 2},
	"mixed":   {0, 1, 1, 3, 5, 0, 6, 0, 8, 1, 7, 0, 2, 0, 3, 0, 4, 0},
}

// niMustBe2xx are the probes B can reach. They carry the claim: a probe that is a constant
// denial for both profiles proves nothing about non-interference, so these must answer 2xx.
var niMustBe2xx = []string{
	"projects", "secrets", "environments", "notifications",
	"dashboard.stats", "secret.audit.q", "export.inventory.q", "create.secret.q",
}

// TestNonInterference_ProbesReachable is the non-vacuity guard: it runs the script once as
// bob on the template and fails unless every niMustBe2xx probe answers 2xx. It does not
// check that the denial-only probes are denied, nor that the answers are right.
func TestNonInterference_ProbesReachable(t *testing.T) {
	w := niTemplate(t)
	run := niOpen(t, w, nil)
	defer run.close()
	got := map[string]int{}
	for _, o := range run.probe(w.bobTok) {
		got[o.probe] = o.status
	}
	for _, name := range niMustBe2xx {
		if code, ok := got[name]; !ok {
			t.Errorf("probe %q is not in the script", name)
		} else if code < 200 || code >= 300 {
			t.Errorf("probe %q answers %d to bob; a probe B cannot reach tests nothing", name, code)
		}
	}
}

func TestNonInterference_Seeds(t *testing.T) {
	w := niTemplate(t)
	names := make([]string, 0, len(niSeeds))
	for n := range niSeeds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fs, applied := niCompare(t, w, niSeeds[n], nil)
		if applied == 0 {
			t.Errorf("seed %s: no operation of A took effect; the comparison would be vacuous", n)
		}
		if len(fs) > 0 {
			t.Errorf("seed %s:\n%s", n, niReport(fs))
		}
	}
}

func FuzzNonInterference(f *testing.F) {
	w := niBuildTemplate(f)
	f.Cleanup(i18n.ResetForTesting)
	for _, s := range niSeeds {
		f.Add(s)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, program []byte) {
		if len(program) > 2*niMaxOps {
			program = program[:2*niMaxOps]
		}
		if fs, _ := niCompare(t, w, program, nil); len(fs) > 0 {
			t.Fatalf("non-interference violated:\n%s", niReport(fs))
		}
	})
}

// TestNonInterference_Sweep is the deterministic survey: every single operation with each
// argument, then fixed-seed random sequences. Uninstrumented it is ~6x cheaper per run than
// the fuzz target, which is why it exists next to it.
func TestNonInterference_Sweep(t *testing.T) {
	if testing.Short() {
		t.Skip("sweep is ~1-2 minutes")
	}
	w := niTemplate(t)
	var programs [][]byte
	for op := range byte(9) {
		for arg := range byte(4) {
			programs = append(programs, []byte{op, arg})
		}
	}
	rng := uint32(1)
	next := func() byte { rng = rng*1664525 + 1013904223; return byte(rng >> 24) }
	for range 60 {
		p := make([]byte, 2*(2+int(next()%5)))
		for i := range p {
			p[i] = next()
		}
		programs = append(programs, p)
	}
	for _, p := range programs {
		if fs, _ := niCompare(t, w, p, nil); len(fs) > 0 {
			t.Errorf("program %x:\n%s", p, niReport(fs))
		}
	}
}
