// concurrent_pairs_linearizable_test.go — the pair registers of
// FuzzConcurrentOpsLinearizable: operation pairs whose order matters (create vs
// create on a unique key, delete vs read/list, approve vs reject, revoke vs use),
// run concurrently on the same state and checked with internal/fuzzutil/linearize
// against a sequential model. The inventory and the invariant of each pair are in
// docs/fuzzing/race-oracle.md.
//
// Each register reuses the harness's world (clWorld), its program decoder
// (decodeCLProgram: goroutine count, GOMAXPROCS from {2, 4, NumCPU}, per-op
// Gosched) and its backends (SQLite with the production pool, Postgres when
// KEYORIX_TEST_PG_DSN is set). After the goroutines finish, every register records
// final-state probes, ordered after every operation, so the final state is held to
// the same model as the concurrent results.
//
// TestConcurrentPairsLinearizable runs every register over deterministic seeded
// schedules (KEYORIX_CP_SCHEDULES, default 4; KEYORIX_CP_SECONDS caps each register,
// default and maximum 60); the fuzz target picks one register per input.
package http

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded PCG for reproducible test schedules, not a secret
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anishathalye/porcupine"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/linearize"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// cpFixture is the per-world state the pair registers share: principals created
// once per world, and the key, id and credentials of the current iteration.
type cpFixture struct {
	reqUser, reqDupUser, patUser uint
	key                          string
	id, patID                    uint
	session, pat                 string
}

var (
	cpFixtures sync.Map // *clWorld -> *cpFixture
	cpSeq      atomic.Int64
)

const cpPassword = "Xk7#Qp2$Rn5@Wv9!"

func cpFixtureFor(t testing.TB, w *clWorld) *cpFixture {
	t.Helper()
	if v, ok := cpFixtures.Load(w); ok {
		return v.(*cpFixture)
	}
	ctx := context.Background()
	mk := func(name string) uint {
		u, err := w.c.CreateUser(ctx, &core.CreateUserRequest{Username: name, Email: name + "@x.io", Password: cpPassword})
		if err != nil || u == nil {
			t.Fatalf("[%s] create user %s: %v", w.backend, name, err)
		}
		return u.ID
	}
	fx := &cpFixture{reqUser: mk("cpreq"), reqDupUser: mk("cpreqdup"), patUser: mk("cppat")}
	if err := w.c.AssignUserRole(ctx, 0, fx.patUser, w.readerRole, core.Scope{ProjectID: w.projIDs[0]}, false); err != nil {
		t.Fatalf("[%s] grant pat user: %v", w.backend, err)
	}
	cpFixtures.Store(w, fx)
	return fx
}

// pairRegister is one operation pair. prepare resets the register's state for an
// iteration; op runs the operation sel picks and records it; probe records the
// final-state probes. ops run on many goroutines, so they record outcomes and
// never call t.Fatal.
type pairRegister struct {
	name    string
	model   func() porcupine.Model
	prepare func(t testing.TB, w *clWorld, fx *cpFixture)
	op      func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, gi int, sel byte)
	probe   func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int)
	// knownOpen, when set, names one known-open shape: a violating history it
	// accepts is logged instead of failed. It must accept that shape only.
	knownOpen *cpKnownOpen
}

// cpKnownOpen is a narrowly fingerprinted known-open shape: a violating history
// is tolerated only when model explains it (and so explains nothing beyond it).
type cpKnownOpen struct {
	shape string
	model porcupine.Model
}

var pairRegisters = []*pairRegister{
	{name: "user-create-dup", model: func() porcupine.Model { return linearize.SetModel(false) },
		prepare: func(_ testing.TB, _ *clWorld, fx *cpFixture) { fx.key = fmt.Sprintf("cpu%d", cpSeq.Add(1)) },
		op: func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, gi int, sel byte) {
			if sel%2 == 1 {
				cpProbeUser(w, fx, rec, gi)
				return
			}
			email := fmt.Sprintf("%s-%d@x.io", fx.key, cpSeq.Add(1)) // distinct: only the username is contended
			rec.Do(fx.key, gi, linearize.SetCreate, func() (any, bool) {
				_, err := w.c.CreateUser(context.Background(), &core.CreateUserRequest{Username: fx.key, Email: email, Password: cpPassword})
				return cpCreated(err, errors.Is(err, core.ErrUserAlreadyExists)), true
			})
		},
		probe: cpProbeUser},
	{name: "secret-create-dup", model: func() porcupine.Model { return linearize.SetModel(false) },
		prepare: func(_ testing.TB, _ *clWorld, fx *cpFixture) { fx.key = fmt.Sprintf("cps%d", cpSeq.Add(1)) },
		op: func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, gi int, sel byte) {
			if sel%2 == 1 {
				cpProbeSecretList(w, fx, rec, gi)
				return
			}
			rec.Do(fx.key, gi, linearize.SetCreate, func() (any, bool) {
				_, err := w.c.CreateSecret(context.Background(), &core.CreateSecretRequest{
					Name: fx.key, Value: []byte("v"), ProjectID: w.projIDs[1], EnvironmentID: w.envIDs[1],
					Type: "password", CreatedBy: "cladmin", OwnerID: w.adminID,
				})
				// core's name check answers ErrSecretAlreadyExists; a create that passed the
				// check and lost at the unique index answers the storage sentinel.
				return cpCreated(err, errors.Is(err, core.ErrSecretAlreadyExists) || errors.Is(err, storage.ErrDuplicateSecretName)), true
			})
		},
		probe: cpProbeSecretList},
	{name: "secret-delete-read-list", model: func() porcupine.Model { return linearize.SetModel(true) },
		prepare: func(t testing.TB, w *clWorld, fx *cpFixture) {
			fx.key = fmt.Sprintf("cpd%d", cpSeq.Add(1))
			sec, err := w.c.CreateSecret(context.Background(), &core.CreateSecretRequest{
				Name: fx.key, Value: []byte("v"), ProjectID: w.projIDs[1], EnvironmentID: w.envIDs[1],
				Type: "password", CreatedBy: "cladmin", OwnerID: w.adminID,
			})
			if err != nil {
				t.Fatalf("[%s] create secret %s: %v", w.backend, fx.key, err)
			}
			fx.id = sec.ID
		},
		op: func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, gi int, sel byte) {
			switch sel % 3 {
			case 0:
				rec.Do(fx.key, gi, linearize.SetDelete, func() (any, bool) {
					err := w.c.DeleteSecret(context.Background(), fx.id)
					switch {
					case err == nil:
						return "deleted", true
					case errors.Is(err, storage.ErrSecretNotFound):
						return "absent", true
					}
					return linearize.Unexpected(err), true
				})
			case 1:
				cpProbeSecretRead(w, fx, rec, gi)
			default:
				cpProbeSecretList(w, fx, rec, gi)
			}
		},
		probe: func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int) {
			cpProbeSecretRead(w, fx, rec, client)
			cpProbeSecretList(w, fx, rec, client)
		}},
	{name: "access-request-approve-reject", model: linearize.DecisionModel,
		prepare: func(t testing.TB, w *clWorld, fx *cpFixture) {
			cpClearRequests(t, w, fx.reqUser)
			if err := w.db.Exec("DELETE FROM user_roles WHERE user_id = ?", fx.reqUser).Error; err != nil {
				t.Fatalf("[%s] reset requester grants: %v", w.backend, err)
			}
			req, err := w.c.RequestProjectAccess(context.Background(), w.projIDs[0], fx.reqUser, "cl-fuzz-reader", "cp")
			if err != nil {
				t.Fatalf("[%s] request access: %v", w.backend, err)
			}
			fx.id = req.ID
		},
		op: func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, gi int, sel byte) {
			ctx := context.Background()
			switch sel % 3 {
			case 0:
				rec.Do("request", gi, linearize.DecideApprove, func() (any, bool) {
					_, err := w.c.ApproveAccessRequestWithExpiry(ctx, w.projIDs[0], fx.id, w.adminID, 0, "", 0)
					return cpDecided(err), true
				})
			case 1:
				rec.Do("request", gi, linearize.DecideReject, func() (any, bool) {
					_, err := w.c.RejectAccessRequest(ctx, w.projIDs[0], fx.id, w.adminID, 0, "cp")
					return cpDecided(err), true
				})
			default:
				cpProbeGrant(w, fx, rec, gi)
			}
		},
		probe: func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int) {
			cpProbeGrant(w, fx, rec, client)
			rec.Do("request", client, linearize.DecideState, func() (any, bool) {
				var state string
				if err := w.db.Table("access_requests").Where("id = ?", fx.id).Pluck("state", &state).Error; err != nil {
					return linearize.Unexpected(err), true
				}
				return state, true
			})
		}},
	{name: "access-request-create-dup", model: func() porcupine.Model { return linearize.SetModel(false) },
		prepare: func(t testing.TB, w *clWorld, fx *cpFixture) { cpClearRequests(t, w, fx.reqDupUser) },
		op: func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, gi int, sel byte) {
			if sel%2 == 1 {
				cpProbePending(w, fx, rec, gi)
				return
			}
			rec.Do("pending", gi, linearize.SetCreate, func() (any, bool) {
				_, err := w.c.RequestProjectAccess(context.Background(), w.projIDs[1], fx.reqDupUser, "cl-fuzz-reader", "cp")
				return cpCreated(err, err != nil && strings.Contains(err.Error(), "already have a pending access request")), true
			})
		},
		probe: cpProbePending,
		// Known-open: the one-pending-request rule is a read followed by an insert,
		// so concurrent requests can each pass the read. Tolerated as exactly that
		// shape (every create succeeds or answers the duplicate refusal, the count
		// grows by the creates that succeeded); remove when the rule is enforced
		// at the insert (#5781).
		knownOpen: &cpKnownOpen{shape: "#5781 concurrent requests each pass the one-pending check", model: cpCountingModel()}},
	{name: "pat-revoke-use", model: linearize.RevocableModel,
		prepare: cpPreparePAT,
		op: func(w *clWorld, fx *cpFixture, rec *linearize.Recorder, gi int, sel byte) {
			if sel%2 == 1 {
				cpUsePAT(w, fx, rec, gi)
				return
			}
			rec.Do("pat", gi, linearize.Revoke, func() (any, bool) {
				req := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/tokens/"+strconv.FormatUint(uint64(fx.patID), 10), nil)
				req.Header.Set("Authorization", "Bearer "+fx.session)
				out := httptest.NewRecorder()
				w.router.ServeHTTP(out, req)
				switch out.Code {
				case http.StatusOK, http.StatusNoContent:
					return "revoked", true
				case http.StatusNotFound:
					return "absent", true
				}
				return fmt.Sprintf("unexpected: status %d", out.Code), true
			})
		},
		probe: cpUsePAT},
}

// cpCreated maps a create's error to the Set model's outcomes.
func cpCreated(err error, duplicate bool) string {
	switch {
	case err == nil:
		return "created"
	case duplicate:
		return "exists"
	}
	return linearize.Unexpected(err)
}

// cpDecided maps an approve or reject result. Only the not-pending refusals
// (checked before the write, or lost to a concurrent decision inside it) count
// as "refused": the model then demands the request was already decided, so a
// refusal while it was still pending is reported, not hidden. Any other error
// (a DB fault, SQLITE_BUSY) is unexpected.
func cpDecided(err error) string {
	switch {
	case err == nil:
		return "ok"
	case strings.Contains(err.Error(), "only a pending request can be"),
		strings.Contains(err.Error(), "concurrently withdrawn or resolved"),
		strings.Contains(err.Error(), "is no longer pending"):
		return "refused"
	}
	return linearize.Unexpected(err)
}

// cpCountingModel is the known-open fingerprint for duplicate creates: the state
// is the row count; a create may succeed at any count (the tolerated shape) and
// adds one, a refusal needs a row, and a probe must report the exact count.
func cpCountingModel() porcupine.Model {
	return porcupine.Model{
		Init: func() any { return 0 },
		Step: func(state, input, output any) (bool, any) {
			n, out := state.(int), output.(string)
			if input.(linearize.SetOp) == linearize.SetCreate {
				switch out {
				case "created":
					return true, n + 1
				case "exists":
					return n > 0, n
				}
				return false, n
			}
			want := map[int]string{0: "absent", 1: "present"}[n]
			if n > 1 {
				want = fmt.Sprintf("unexpected: %d rows", n)
			}
			return out == want, n
		},
		DescribeOperation: func(in, out any) string { return fmt.Sprintf("%v -> %v", in, out) },
	}
}

// cpCount maps a row count to the Set model's probe outcomes.
func cpCount(n int64, err error) string {
	switch {
	case err != nil:
		return linearize.Unexpected(err)
	case n == 0:
		return "absent"
	case n == 1:
		return "present"
	}
	return fmt.Sprintf("unexpected: %d rows", n)
}

func cpProbeUser(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int) {
	rec.Do(fx.key, client, linearize.SetProbe, func() (any, bool) {
		var n int64
		err := w.db.Model(&models.User{}).Where("username = ?", fx.key).Count(&n).Error
		return cpCount(n, err), true
	})
}

func cpProbeSecretList(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int) {
	rec.Do(fx.key, client, linearize.SetProbe, func() (any, bool) {
		search := fx.key
		list, _, err := w.c.ListSecrets(context.Background(), &storage.SecretFilter{
			ProjectID: &w.projIDs[1], EnvironmentID: &w.envIDs[1], Search: &search, PageSize: 100,
		})
		var n int64
		for _, s := range list {
			if s.Name == fx.key {
				n++
			}
		}
		return cpCount(n, err), true
	})
}

func cpProbeSecretRead(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int) {
	rec.Do(fx.key, client, linearize.SetProbe, func() (any, bool) {
		_, err := w.c.GetSecret(context.Background(), fx.id)
		switch {
		case err == nil:
			return "present", true
		case errors.Is(err, storage.ErrSecretNotFound):
			return "absent", true
		}
		return linearize.Unexpected(err), true
	})
}

func cpProbeGrant(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int) {
	rec.Do("request", client, linearize.DecideGrant, func() (any, bool) {
		val, err := w.c.GetSecretValueWithPermissionCheck(context.Background(), w.secretIDs[0], fx.reqUser)
		if err != nil && len(val) != 0 {
			return "unexpected: plaintext returned with a denial", true
		}
		return cpPick(err == nil, "granted", "denied"), true
	})
}

func cpProbePending(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int) {
	rec.Do("pending", client, linearize.SetProbe, func() (any, bool) {
		var n int64
		err := w.db.Model(&models.AccessRequest{}).
			Where("user_id = ? AND project_id = ? AND state = ? AND secret_id IS NULL", fx.reqDupUser, w.projIDs[1], core.AccessRequestPending).
			Count(&n).Error
		return cpCount(n, err), true
	})
}

// cpClearRequests withdraws a user's pending requests directly, like the
// harness's own user_roles reset: an iteration that decided nothing leaves one.
func cpClearRequests(t testing.TB, w *clWorld, userID uint) {
	t.Helper()
	if err := w.db.Exec("UPDATE access_requests SET state = ? WHERE user_id = ? AND state = ?",
		core.AccessRequestWithdrawn, userID, core.AccessRequestPending).Error; err != nil {
		t.Fatalf("[%s] clear pending requests: %v", w.backend, err)
	}
}

// cpPreparePAT mints a session and a fresh PAT for the PAT user and proves the
// PAT reads the secret before the goroutines start (positive control; the read
// also fills the auth cache, so the concurrent uses exercise the cache-hit path).
func cpPreparePAT(t testing.TB, w *clWorld, fx *cpFixture) {
	t.Helper()
	ctx := context.Background()
	if fx.session == "" {
		sess, _, err := w.c.Login(ctx, &core.LoginRequest{Username: "cppat", Password: cpPassword})
		if err != nil || sess == nil {
			t.Fatalf("[%s] pat user login: %v", w.backend, err)
		}
		fx.session = sess.SessionToken
	}
	if fx.patID != 0 {
		_, _ = w.c.RevokeOwnPAT(ctx, fx.patUser, fx.patID) // a previous iteration's token may still be live
	}
	res, err := w.c.CreateOwnPAT(ctx, fx.patUser, fmt.Sprintf("cp-%d", cpSeq.Add(1)), nil, nil, 0, 0, nil)
	if err != nil {
		t.Fatalf("[%s] create PAT: %v", w.backend, err)
	}
	fx.patID, fx.pat = res.Token.ID, res.PlainToken
	if rec := clSessionRead(w.router, w.refs[0], fx.pat); rec.Code != http.StatusOK {
		t.Fatalf("[%s] positive control: fresh PAT read answered %d: %s", w.backend, rec.Code, rec.Body.String())
	}
}

func cpUsePAT(w *clWorld, fx *cpFixture, rec *linearize.Recorder, client int) {
	rec.Do("pat", client, linearize.Use, func() (any, bool) {
		out := clSessionRead(w.router, w.refs[0], fx.pat)
		switch out.Code {
		case http.StatusOK:
			return "allowed", true
		case http.StatusUnauthorized, http.StatusForbidden:
			if strings.Contains(out.Body.String(), "init-") || strings.Contains(out.Body.String(), "base-") {
				return "unexpected: plaintext in a denial", true
			}
			return "denied", true
		}
		return fmt.Sprintf("unexpected: status %d", out.Code), true
	})
}

func cpPick(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

// pairRegisterFor picks the register a fuzz input drives (program[1]%3 already
// picks GOMAXPROCS, so the quotient keeps the two choices independent).
func pairRegisterFor(program []byte) *pairRegister {
	return pairRegisters[int(program[1]/3)%len(pairRegisters)]
}

// runPairIteration runs one schedule of reg on w and checks the history.
func runPairIteration(t testing.TB, w *clWorld, reg *pairRegister, goroutines [][]clOp) {
	t.Helper()
	fx := cpFixtureFor(t, w)
	reg.prepare(t, w, fx)
	rec := linearize.NewRecorder()
	var wg sync.WaitGroup
	for gi, ops := range goroutines {
		wg.Go(func() {
			for _, op := range ops {
				if op.yield {
					runtime.Gosched()
				}
				reg.op(w, fx, rec, gi, op.kind)
			}
		})
	}
	wg.Wait()
	reg.probe(w, fx, rec, len(goroutines))
	for _, key := range rec.Keys() {
		h := rec.History(key)
		clRecordHistoryStat(len(h))
		switch v, report := linearize.Check(reg.model(), h, 5*time.Second); v {
		case linearize.Violation:
			if ko := reg.knownOpen; ko != nil {
				if kv, _ := linearize.Check(ko.model, h, 5*time.Second); kv == linearize.Linearizable {
					t.Logf("KNOWN-OPEN: register %q (%s): %s", reg.name, w.backend, ko.shape)
					continue
				}
			}
			t.Fatalf("NOT LINEARIZABLE: register %q (%s) — %s", reg.name, w.backend, report)
		case linearize.Inconclusive:
			t.Logf("register %q (%s): %s (not a failure)", reg.name, w.backend, report)
		}
	}
}

func cpEnvInt(name string, def, maxV int) int {
	n, err := strconv.Atoi(os.Getenv(name))
	if err != nil || n <= 0 {
		return def
	}
	return min(n, maxV)
}

// TestConcurrentPairsLinearizable runs every pair register over deterministic
// schedules: program bytes from a PCG seeded by the register's index, decoded by
// the harness's own decodeCLProgram (so GOMAXPROCS varies over {2, 4, NumCPU}).
func TestConcurrentPairsLinearizable(t *testing.T) {
	worlds := []*clWorld{buildLinearizabilityWorldSQLite(t)}
	if pg := buildLinearizabilityWorldPostgres(t); pg != nil {
		worlds = append(worlds, pg)
	}
	schedules := cpEnvInt("KEYORIX_CP_SCHEDULES", 4, 1<<20)
	budget := time.Duration(cpEnvInt("KEYORIX_CP_SECONDS", 60, 60)) * time.Second
	for ri, reg := range pairRegisters {
		t.Run(reg.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(0x6c696e, uint64(ri)))
			began, ran := time.Now(), 0
			for ; ran < schedules && time.Since(began) < budget; ran++ {
				program := make([]byte, 2+4*(4+rng.IntN(20)))
				for i := range program {
					program[i] = byte(rng.Uint32())
				}
				goroutines, gomaxprocs := decodeCLProgram(program, clMaxGoroutines, clMaxOpsPerGoroutine)
				func() {
					// Deferred so a t.Fatalf in an iteration still restores it
					// before the next register runs.
					defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(gomaxprocs))
					for _, w := range worlds {
						runPairIteration(t, w, reg, goroutines)
					}
				}()
			}
			t.Logf("register=%s schedules=%d elapsed=%s", reg.name, ran, time.Since(began).Round(time.Millisecond))
		})
	}
}
