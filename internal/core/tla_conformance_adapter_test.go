package core

// tla_conformance_adapter_test.go — the adapter of TestTLAConformance: model action ->
// real call, and the abstraction function real state -> model variables. The mapping
// table is docs/fuzzing/tla-conformance.md; in short:
//
//	AuditFlip / PendingFlip  toggle the audit log / pending_audit_events refusing writes
//	                         (store hooks on LogAuditEvent / CreatePendingAuditEvent,
//	                         inside and outside transactions)
//	CommitOwed(r)            a revocation through runOwedAuditMutation: delete r's user's
//	                         sessions, owe 2 rows (users.go's revocation shape)
//	QueueLate(r)             let queueOwedRowsLate's transaction run
//	Evict(r)                 pass the point where the caller evicts its auth cache
//	SettleRow(r)             let the next appendOwedAudit transaction of settle() run
//	WidenOrWrite(r)          withAuditedMutation: create a session for r's user, 1 row
//	BreakGlass(r)            ActivateBreakGlass for r's user (2 rows)
//	Retry(r)                 the client may call again (no real call)
//	List(w) / Write(w)       one BackfillPendingAuditEvents pass of replica w, stopped
//	                         after its list and before its claim+append transaction
//	Crash                    runtime.Goexit of every request and replica parked inside
//	                         the owed-audit path (the in-process kill -9 of the other
//	                         crash tests); committed rows stay, memory is gone
//
// Each request and replica runs on its own goroutine and parks at a gate: a store hook
// before the WithTransaction of appendOwedAudit / queueOwedRowsLate (found by the
// caller's frame), or a point in the driver (evict, settled). A step releases exactly
// one goroutine and waits until it parks again or ends, so only one runs at a time and
// no transaction is open while a goroutine is parked.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

type tlaProcKey struct{}

// tlaProc is a request or backfill replica goroutine that parks at gates.
type tlaProc struct {
	ev      chan string // gate name when parked, "" when the goroutine ended
	resume  chan bool   // true: go on; false: die (runtime.Goexit)
	at      string      // where it is parked; "" once ended
	refused bool        // an append transaction of this goroutine was refused by the audit log
	evicted bool
	listed  *models.PendingAuditEvent // the record a replica's pass listed
	err     error
}

func (p *tlaProc) gate(at string) {
	p.ev <- at
	if !<-p.resume {
		runtime.Goexit()
	}
}

type tlaReq struct {
	kind    string
	user    *models.User
	pc      string // for the synchronous kinds, and "crashed"
	p       *tlaProc
	evicted bool
}

type tlaWorld struct {
	t               *testing.T
	f               *ctaReview
	c               *KeyorixCore
	auditUp, pendUp atomic.Bool
	flips, crashes  int
	reqs            []*tlaReq
	wks             []*tlaProc
	watermark       uint
	id              string
	gateWait        time.Duration
}

var tlaWorldSeq atomic.Int64

func newTLAWorld(t *testing.T, f *ctaReview, kinds []string, replicas int) *tlaWorld {
	t.Helper()
	w := &tlaWorld{t: t, f: f, wks: make([]*tlaProc, replicas), gateWait: 20 * time.Second,
		id: strconv.FormatInt(tlaWorldSeq.Add(1), 10)}
	w.auditUp.Store(true)
	w.pendUp.Store(true)
	// Init: nothing owed. Left-over records of an earlier trace on this database go.
	require.NoError(t, f.dbA.Exec("DELETE FROM pending_audit_events").Error)
	viewer, err := f.setup.Storage().GetRoleByName(f.ctx, "project_viewer")
	require.NoError(t, err)
	for r, kind := range kinds {
		u := &models.User{Username: fmt.Sprintf("tla-%s-r%d", w.id, r+1), Email: fmt.Sprintf("tla-%s-r%d@example.com", w.id, r+1), DisplayName: "tla", IsActive: true}
		require.NoError(t, f.setupDB.Create(u).Error)
		switch kind {
		case "revoke": // the session the revocation ends
			_, err := f.setup.Storage().CreateSession(f.ctx, &models.Session{UserID: u.ID, SessionToken: "tla-" + w.id + "-revoke", CreatedAt: time.Now()})
			require.NoError(t, err)
		case "breakglass":
			require.NoError(t, f.setup.Storage().AssignRole(f.ctx, u.ID, viewer.ID, Scope{ProjectID: f.projectID}))
		}
		w.reqs = append(w.reqs, &tlaReq{kind: kind, user: u, pc: "start"})
	}
	require.NoError(t, f.dbA.Model(&models.AuditEvent{}).Select("COALESCE(MAX(id), 0)").Scan(&w.watermark).Error)
	tlaLogReset()

	inner := hooked(localstore.NewLocalStorage(f.dbA), &storeHooks{
		WrapTx: true,
		LogAuditEvent: func(next storage.Storage, ctx context.Context, e *models.AuditEvent) error {
			if !w.auditUp.Load() {
				return errors.New("tla-conform: the audit log refuses writes")
			}
			return next.LogAuditEvent(ctx, e)
		},
		CreatePendingAuditEvent: func(next storage.Storage, ctx context.Context, p *models.PendingAuditEvent) error {
			if !w.pendUp.Load() {
				return errors.New("tla-conform: pending_audit_events refuses writes")
			}
			return next.CreatePendingAuditEvent(ctx, p)
		},
		// One record per backfill pass, so a pass is exactly the model's List + Write.
		ListPendingAuditEvents: func(next storage.Storage, ctx context.Context, after uint, _ int) ([]*models.PendingAuditEvent, error) {
			out, err := next.ListPendingAuditEvents(ctx, after, 1)
			if p, ok := ctx.Value(tlaProcKey{}).(*tlaProc); ok && len(out) > 0 {
				p.listed = out[0]
			}
			return out, err
		},
	})
	gated := hooked(inner, &storeHooks{
		WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
			p, ok := ctx.Value(tlaProcKey{}).(*tlaProc)
			if ok {
				if site := tlaTxSite(); site != "" {
					p.gate(site)
				}
			}
			err := next.WithTransaction(ctx, fn)
			if ok && errors.Is(err, errOwedAuditRefused) {
				p.refused = true
			}
			return err
		},
	})
	w.c = NewKeyorixCore(gated)
	w.c.SetBreakGlassPolicy(BreakGlassPolicy{Enabled: true, EmergencyRole: "project_developer", DefaultTTL: time.Hour, MaxTTL: 4 * time.Hour})
	t.Cleanup(w.stopAll)
	return w
}

// tlaTxSite names the owed-audit transaction a WithTransaction call opens, from the
// calling frames: "append" (appendOwedAudit), "queue" (queueOwedRowsLate) or "".
func tlaTxSite() string {
	pcs := make([]uintptr, 6)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	for {
		fr, more := frames.Next()
		switch {
		case strings.HasSuffix(fr.Function, ".appendOwedAudit"):
			return "append"
		case strings.HasSuffix(fr.Function, ".queueOwedRowsLate"):
			return "queue"
		}
		if !more {
			return ""
		}
	}
}

// start runs body on a new gated goroutine and waits until it parks or ends.
func (w *tlaWorld) start(body func(ctx context.Context, p *tlaProc)) *tlaProc {
	p := &tlaProc{ev: make(chan string), resume: make(chan bool)}
	ctx := context.WithValue(context.Background(), tlaProcKey{}, p)
	go func() {
		defer func() { p.ev <- "" }()
		body(ctx, p)
	}()
	w.await(p)
	return p
}

func (w *tlaWorld) await(p *tlaProc) {
	select {
	case p.at = <-p.ev:
	case <-time.After(w.gateWait):
		w.t.Fatalf("a request or replica neither parked nor ended within %s", w.gateWait)
	}
}

func (w *tlaWorld) release(p *tlaProc) {
	require.NotEmpty(w.t, p.at, "released a goroutine that is not parked")
	p.resume <- true
	w.await(p)
}

func (w *tlaWorld) kill(p *tlaProc) {
	if p == nil || p.at == "" {
		return
	}
	p.resume <- false
	w.await(p)
	require.Empty(w.t, p.at, "a goroutine survived runtime.Goexit")
}

func (w *tlaWorld) stopAll() {
	for _, q := range w.reqs {
		if q.p != nil {
			w.kill(q.p)
		}
	}
	for _, p := range w.wks {
		w.kill(p)
	}
}

func tlaTag(r, i int) string { return fmt.Sprintf("tla-conform r%d row %d", r, i) }

var tlaAct = regexp.MustCompile(`^([A-Za-z]+)(?:\((\w+)\))?$`)

// do performs one model action on the real system.
func (w *tlaWorld) do(act string) {
	w.t.Helper()
	m := tlaAct.FindStringSubmatch(act)
	require.NotNil(w.t, m, "action %q", act)
	name, arg := m[1], m[2]
	var q *tlaReq
	var r, wi int
	if n, err := strconv.Atoi(arg); err == nil {
		r, q = n, w.reqs[n-1]
	} else if strings.HasPrefix(arg, "w") {
		wi, _ = strconv.Atoi(arg[1:])
		wi--
	}
	ctx := context.Background()
	switch name {
	case "AuditFlip":
		w.auditUp.Store(!w.auditUp.Load())
		w.flips++
	case "PendingFlip":
		w.pendUp.Store(!w.pendUp.Load())
		w.flips++
	case "Crash":
		for _, q := range w.reqs {
			if q.p != nil && q.p.at != "" {
				w.kill(q.p)
				q.pc = "crashed"
			}
		}
		for i, p := range w.wks {
			w.kill(p)
			w.wks[i] = nil
		}
		w.crashes++
	case "CommitOwed":
		q.p = w.start(func(ctx context.Context, p *tlaProc) { w.revoke(ctx, p, r, q.user.ID) })
	case "QueueLate", "Evict":
		w.release(q.p)
	case "SettleRow":
		w.release(q.p)
		// A refused append ends settle() in the same call: the model's one step.
		if q.p.at == "settled" && q.p.refused {
			w.release(q.p)
		}
	case "WidenOrWrite":
		q.pc = "done"
		if err := w.widen(ctx, r, q.user.ID); err != nil {
			q.pc = "failed"
		}
	case "BreakGlass":
		_, err := w.c.ActivateBreakGlass(ctx, w.f.projectID, q.user.ID, "production outage, paging incident commander now", "")
		switch {
		case err == nil:
			q.pc = "done"
		case errors.Is(err, ErrBreakGlassUnrecordable):
			q.pc = "refused"
		default:
			q.pc = "error: " + err.Error()
		}
	case "Retry":
		q.pc = "start"
	case "List":
		w.wks[wi] = w.start(func(ctx context.Context, p *tlaProc) { _, p.err = w.c.BackfillPendingAuditEvents(ctx) })
	case "Write":
		w.release(w.wks[wi])
	default:
		w.t.Fatalf("no real call is mapped to model action %q", act)
	}
	for i, p := range w.wks {
		if p != nil && p.at == "" {
			w.wks[i] = nil
		}
	}
}

// revoke is users.go's revocation shape: change + owed rows in one transaction, the
// auth-cache eviction, then settle.
func (w *tlaWorld) revoke(ctx context.Context, p *tlaProc, r int, uid uint) {
	settle, err := w.c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := tx.DeleteSessionsForUserExcept(ctx, uid, 0); err != nil {
			return err
		}
		for i := 1; i <= 2; i++ {
			w.c.writeAuditEventFullOn(ctx, tgt, EventUserCredentialsRevoked, &uid, nil, nil, "", tlaTag(r, i))
		}
		return nil
	})
	if err != nil {
		p.err = err
		return
	}
	p.gate("evict")
	p.evicted = true
	settle()
	p.gate("settled")
}

// widen is a fail-closed grant: the change and its row in one transaction, or nothing.
func (w *tlaWorld) widen(ctx context.Context, r int, uid uint) error {
	return w.c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if _, err := tx.CreateSession(ctx, &models.Session{UserID: uid, SessionToken: fmt.Sprintf("tla-%s-widen-%d", w.id, r), CreatedAt: time.Now()}); err != nil {
			return err
		}
		w.c.writeAuditEventFullOn(ctx, tgt, EventUserCredentialsRevoked, &uid, nil, nil, "", tlaTag(r, 1))
		return nil
	})
}

var tlaTagRE = regexp.MustCompile(`tla-conform r(\d+) row (\d+)`)

// rowOf maps an audit event to its model row: by the tag in the description, or, for
// break-glass, by event type and user (role.assigned is row 1, break_glass.activated
// row 2, the order auditBreakGlassActivationOn writes them). An unmapped event is
// {-1, -1}, which no model state contains.
func (w *tlaWorld) rowOf(eventType, desc string, userID *uint) tlaRow {
	if m := tlaTagRE.FindStringSubmatch(desc); m != nil {
		r, _ := strconv.Atoi(m[1])
		i, _ := strconv.Atoi(m[2])
		return tlaRow{r, i}
	}
	for r, q := range w.reqs {
		if q.kind != "breakglass" || userID == nil || *userID != q.user.ID {
			continue
		}
		switch eventType {
		case EventRoleAssigned:
			return tlaRow{r + 1, 1}
		case EventBreakGlassActivated:
			return tlaRow{r + 1, 2}
		}
	}
	return tlaRow{-1, -1}
}

func (w *tlaWorld) recOf(p *models.PendingAuditEvent, acts map[uint]int) tlaRecObs {
	var e models.AuditEvent
	if err := json.Unmarshal([]byte(p.Event), &e); err != nil {
		return tlaRecObs{Row: tlaRow{-1, -1}}
	}
	return tlaRecObs{Row: w.rowOf(e.EventType, e.Description, e.UserID), BG: acts[p.BreakGlassActivationID]}
}

// observe is the abstraction function: real state -> the model's variables.
func (w *tlaWorld) observe() tlaObs {
	w.t.Helper()
	db := w.f.dbA
	o := tlaObs{AuditUp: w.auditUp.Load(), PendingUp: w.pendUp.Load(), Flips: w.flips, Crashes: w.crashes}
	acts := map[uint]int{}
	for r, q := range w.reqs {
		var applied, inForce, degraded, settled bool
		switch q.kind {
		case "revoke":
			applied = w.count(db.Model(&models.Session{}).Where("user_id = ?", q.user.ID)) == 0
		case "widen":
			applied = w.count(db.Model(&models.Session{}).Where("user_id = ?", q.user.ID)) > 0
		case "breakglass":
			var a []models.BreakGlassActivation
			require.NoError(w.t, db.Where("user_id = ?", q.user.ID).Find(&a).Error)
			if applied = len(a) > 0; applied {
				acts[a[0].ID] = r + 1
				degraded, settled = a[0].Degraded, a[0].AuditSettledAt != nil
			}
		}
		pc := q.pc
		if q.kind == "revoke" && q.p != nil && pc != "crashed" {
			switch q.p.at {
			case "":
				pc = "done"
				if q.p.err != nil {
					pc = "error: " + q.p.err.Error()
				}
			case "append", "settled":
				pc = "settle"
			default:
				pc = q.p.at
			}
			q.evicted = q.p.evicted
		}
		// A narrowing is in force once its cache eviction ran, or once the process
		// restarted (cold cache) after it committed.
		inForce = q.kind == "revoke" && applied && (q.evicted || pc == "crashed")
		o.PC = append(o.PC, pc)
		o.Applied = append(o.Applied, applied)
		o.InForce = append(o.InForce, inForce)
		o.BGDegraded = append(o.BGDegraded, degraded)
		o.BGSettled = append(o.BGSettled, settled)
	}
	var events []models.AuditEvent
	require.NoError(w.t, db.Where("id > ?", w.watermark).Order("id ASC").Find(&events).Error)
	for _, e := range events {
		o.Chain = append(o.Chain, w.rowOf(e.EventType, e.Description, e.UserID))
	}
	var pend []*models.PendingAuditEvent
	require.NoError(w.t, db.Order("id ASC").Find(&pend).Error)
	for _, p := range pend {
		o.Pending = append(o.Pending, w.recOf(p, acts))
	}
	for _, p := range w.wks {
		wk := tlaWkObs{St: "idle"}
		if p != nil && p.at == "append" && p.listed != nil {
			wk = tlaWkObs{St: "listed", Rec: w.recOf(p.listed, acts)}
		} else if p != nil {
			wk.St = "parked at " + p.at
		}
		o.Wk = append(o.Wk, wk)
	}
	o.Lost, o.Risk = tlaLoggedRows()
	return o
}

func (w *tlaWorld) count(q *gorm.DB) int64 {
	var n int64
	require.NoError(w.t, q.Count(&n).Error)
	return n
}

// notes is extra context for a mismatch report: errors the real calls returned.
func (w *tlaWorld) notes() string {
	var b strings.Builder
	for r, q := range w.reqs {
		if q.p != nil && q.p.err != nil {
			fmt.Fprintf(&b, "request %d: %v\n", r+1, q.p.err)
		}
	}
	for i, p := range w.wks {
		if p != nil && p.err != nil {
			fmt.Fprintf(&b, "replica w%d: %v\n", i+1, p.err)
		}
	}
	return b.String()
}

// The log capture: lostLogged and riskLogged are the rows named in the SECURITY lines
// "... NOT queued for backfill ..." and "... commits without its pending record ...".
// The global logger is shared, so the tests that use it do not run in parallel.
var tlaLog struct {
	sync.Mutex
	b strings.Builder
}

type tlaLogWriter struct{}

func (tlaLogWriter) Write(p []byte) (int, error) {
	tlaLog.Lock()
	defer tlaLog.Unlock()
	return tlaLog.b.Write(p)
}

func tlaCaptureLog() (restore func()) {
	prev := log.Writer()
	log.SetOutput(tlaLogWriter{})
	return func() { log.SetOutput(prev) }
}

func tlaLogReset() {
	tlaLog.Lock()
	defer tlaLog.Unlock()
	tlaLog.b.Reset()
}

func tlaLoggedRows() (lost, risk []tlaRow) {
	tlaLog.Lock()
	text := tlaLog.b.String()
	tlaLog.Unlock()
	add := func(set []tlaRow, line string) []tlaRow {
		if m := tlaTagRE.FindStringSubmatch(line); m != nil {
			r, _ := strconv.Atoi(m[1])
			i, _ := strconv.Atoi(m[2])
			if row := (tlaRow{r, i}); !slices.Contains(set, row) {
				set = append(set, row)
			}
		}
		return set
	}
	for line := range strings.SplitSeq(text, "\n") {
		switch {
		case strings.Contains(line, "NOT queued for backfill"):
			lost = add(lost, line)
		case strings.Contains(line, "commits without its pending record"):
			risk = add(risk, line)
		}
	}
	cmp := func(a, b tlaRow) int {
		if a[0] != b[0] {
			return a[0] - b[0]
		}
		return a[1] - b[1]
	}
	slices.SortFunc(lost, cmp)
	slices.SortFunc(risk, cmp)
	return lost, risk
}
