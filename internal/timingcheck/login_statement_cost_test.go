//go:build timingcheck

package timingcheck

// LOGINTIME2: per-statement cost of the failed-login bookkeeping, on SQLite in-memory
// and (TIMING_PG_DSN) on PostgreSQL. See docs/fuzzing/login-timing-analysis.md,
// section "Per-statement cost", for the commands and the table this fills.
//
// Opt-in like TestTimingCheck: build tag `timingcheck` AND TIMING_CHECK=1. Without the
// env var the measurement test skips; the file does not exist in a normal build.
//
// Parameters (env):
//
//	TIMING_CHECK=1       required
//	TIMING_N             samples per arm (default 2000)
//	TIMING_WARMUP        discarded calls per arm before sampling (default 200)
//	TIMING_SEED          schedule + bootstrap seed, decimal (default 20261218, recorded)
//	TIMING_BOOT          bootstrap resamples (default 2000)
//	TIMING_N_BCRYPT12    samples of the cost-12 bcrypt compare (default 30)
//	TIMING_PLANT_US      microseconds of planted work in the positive control (default 200)
//	TIMING_PG_DSN        PostgreSQL server to measure on (optional). The DSN's database name
//	                     must contain "timing" or "test"; the test creates a throwaway
//	                     database from it (pgdsn.IsolatedDatabase) and drops it on cleanup.
//	TIMING_OUT           JSON report path (default login-statement-cost.json)
//
// What this measures, and what it does NOT:
//
//   - Two kinds of numbers. (a) "whole call" arms are timed around
//     core.VerifyPasswordCredentials on a core with NOTHING installed between gorm and the
//     driver: these carry the A-minus-B verdict. (b) "attributed" arms run the same call on a
//     second core whose connection pool is wrapped to timestamp every statement, BEGIN and
//     COMMIT. The wrapper costs two clock reads per operation (the report records the timer
//     cost), so (b) attributes time to statements; it is not used for the A-minus-B verdict.
//   - A QueryContext timing ends when the driver returns the result set handle, not after the
//     rows are scanned. Scan, gorm callbacks and the shard mutex land in the reported "gap"
//     items instead (gap = end of one statement to start of the next). The gap before BEGIN
//     contains the real-hash bcrypt compare, which is why it is labelled so.
//   - It does not measure HTTP, TLS, network position of a remote attacker, concurrency, a
//     production-sized users table, locked accounts, MFA/SSO users or the async audit write.
//   - The PostgreSQL leg shows the cost on the machine and network path of THIS run (usually
//     loopback or LAN, local fsync or not, shared_buffers warm); it is not a statement about
//     any deployment. synchronous_commit and the server's settings are recorded, not changed.
//   - Controls: the null control (A against A, a second arm of the same class) shows the
//     harness does not invent a difference; the positive control (A plus a planted busy-wait of
//     known length) shows it finds one and sizes it. Passing them does not validate the
//     per-statement attribution.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

const stmtCostReportVersion = 1

// ---- DSN guard ----

// checkTimingDSN refuses a DSN whose database name does not contain "timing" or "test".
// The test creates and drops a database derived from it, so a DSN naming a real
// database is never acceptable even though only the derived database is dropped.
func checkTimingDSN(dsn string) error {
	name := strings.ToLower(pgdsn.DatabaseName(dsn))
	if name == "" {
		return fmt.Errorf("TIMING_PG_DSN names no database (use dbname=... or a /dbname path)")
	}
	if !strings.Contains(name, "timing") && !strings.Contains(name, "test") {
		return fmt.Errorf("TIMING_PG_DSN database %q: refusing, the name must contain \"timing\" or \"test\"", name)
	}
	return nil
}

// TestStmtCost_DSNGuard is the red/green check of the guard (runs under the tag without
// TIMING_CHECK; touches no database).
func TestStmtCost_DSNGuard(t *testing.T) {
	for _, ok := range []string{
		"postgres://u:p@localhost:5432/keyorix_timing?sslmode=disable",
		"host=localhost port=5432 dbname=KeyorixTest user=u password=p sslmode=disable",
		"postgresql://u@h/test",
	} {
		if err := checkTimingDSN(ok); err != nil {
			t.Errorf("guard refused an acceptable DSN %q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"postgres://u:p@localhost:5432/keyorix?sslmode=disable",
		"host=localhost dbname=production user=u",
		"postgres://u:p@localhost:5432/postgres",
		"postgres://u:p@localhost:5432/",
		"host=localhost user=u",
		"",
	} {
		if err := checkTimingDSN(bad); err == nil {
			t.Errorf("guard accepted %q", bad)
		}
	}
}

// ---- statistics ----

type itemStat struct {
	Name   string  `json:"name"`
	N      int     `json:"n"`
	Median float64 `json:"median_ns"`
	Mean   float64 `json:"mean_ns"`
	P90    float64 `json:"p90_ns"`
	P99    float64 `json:"p99_ns"`
}

func summarise(name string, v []float64) itemStat {
	s := slices.Clone(v)
	slices.Sort(s)
	st := itemStat{Name: name, N: len(s)}
	if len(s) == 0 {
		return st
	}
	st.Median, st.P90, st.P99 = quantile(s, 50), quantile(s, 90), quantile(s, 99)
	st.Mean = meanOf(s)
	return st
}

func meanOf(v []float64) float64 {
	var sum float64
	for _, x := range v {
		sum += x
	}
	return sum / float64(len(v))
}

// diffStat compares arm A with arm B (A minus B). The bootstrap resamples each arm
// independently (with replacement) and takes the 2.5th and 97.5th percentile of the
// resampled difference. DetectableEffect* come from the existing harness (Floor).
type diffStat struct {
	Name           string     `json:"name"`
	ArmA           string     `json:"arm_a"`
	ArmB           string     `json:"arm_b"`
	N              int        `json:"n_per_arm"`
	MeanDiff       float64    `json:"mean_diff_ns"`
	MeanDiffCI95   [2]float64 `json:"mean_diff_ci95_ns"`
	MedianDiff     float64    `json:"median_diff_ns"`
	MedianDiffCI95 [2]float64 `json:"median_diff_ci95_ns"`
	WelchT         float64    `json:"welch_t_max_crop"`
	Verdict        string     `json:"verdict"`
	FloorNs        float64    `json:"detectable_effect_ns"`
	FloorBestCrop  float64    `json:"detectable_effect_best_crop_ns"`
	Bootstrap      int        `json:"bootstrap_resamples"`
}

func bootstrapDiff(a, b []float64, resamples int, rng *rand.Rand) (meanCI, medCI [2]float64) {
	if resamples <= 0 || len(a) == 0 || len(b) == 0 {
		return
	}
	ra, rb := make([]float64, len(a)), make([]float64, len(b))
	means, meds := make([]float64, resamples), make([]float64, resamples)
	for i := range resamples {
		for j := range ra {
			ra[j] = a[rng.IntN(len(a))]
		}
		for j := range rb {
			rb[j] = b[rng.IntN(len(b))]
		}
		means[i] = meanOf(ra) - meanOf(rb)
		slices.Sort(ra)
		slices.Sort(rb)
		meds[i] = quantile(ra, 50) - quantile(rb, 50)
	}
	slices.Sort(means)
	slices.Sort(meds)
	return [2]float64{quantile(means, 2.5), quantile(means, 97.5)}, [2]float64{quantile(meds, 2.5), quantile(meds, 97.5)}
}

func compare(name, armA, armB string, a, b []float64, cfg Config, boot int, rng *rand.Rand) diffStat {
	an := Analyze(a, b, nil)
	d := diffStat{Name: name, ArmA: armA, ArmB: armB, N: len(a), Bootstrap: boot,
		MeanDiff: meanOf(a) - meanOf(b), MedianDiff: an.MedianDif, WelchT: an.Max.WelchT,
		Verdict: Classify(an, cfg)}
	d.MeanDiffCI95, d.MedianDiffCI95 = bootstrapDiff(a, b, boot, rng)
	d.FloorNs, d.FloorBestCrop, _ = Floor(an, cfg)
	return d
}

// ---- timing pool (attribution) ----

type timedOp struct {
	name       string
	start, end time.Time
}

// opCollector holds the operations of ONE call. The measured call is synchronous and the
// arms run one at a time, so no locking is needed; the collector is only read after the
// call returns.
type opCollector struct{ ops []timedOp }

type timedPool struct {
	inner gorm.ConnPool
	col   *opCollector
}

func (p *timedPool) record(q string, fn func()) {
	t0 := time.Now()
	fn()
	p.col.ops = append(p.col.ops, timedOp{name: classify(q), start: t0, end: time.Now()})
}

func (p *timedPool) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return p.inner.PrepareContext(ctx, q)
}
func (p *timedPool) ExecContext(ctx context.Context, q string, a ...any) (res sql.Result, err error) {
	p.record(q, func() { res, err = p.inner.ExecContext(ctx, q, a...) })
	return
}
func (p *timedPool) QueryContext(ctx context.Context, q string, a ...any) (rows *sql.Rows, err error) {
	p.record(q, func() { rows, err = p.inner.QueryContext(ctx, q, a...) })
	return
}
func (p *timedPool) QueryRowContext(ctx context.Context, q string, a ...any) (row *sql.Row) {
	p.record(q, func() { row = p.inner.QueryRowContext(ctx, q, a...) })
	return
}

func (p *timedPool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	b, ok := p.inner.(gorm.TxBeginner)
	if !ok {
		panic("timedPool: inner pool cannot begin a transaction")
	}
	t0 := time.Now()
	tx, err := b.BeginTx(ctx, opts)
	p.col.ops = append(p.col.ops, timedOp{name: "begin", start: t0, end: time.Now()})
	if err != nil {
		return nil, err
	}
	return &timedTx{p: &timedPool{inner: tx, col: p.col}, tx: tx}, nil
}

// timedTx must NOT expose BeginTx (see txRecorder in login_structure_test.go): a pool
// that can begin is treated by gorm as "not yet in a transaction" and would nest one where
// production (a *sql.Tx) does not. It therefore wraps a timedPool by field, not by embedding.
type timedTx struct {
	p  *timedPool
	tx gorm.TxCommitter
}

func (t *timedTx) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return t.p.PrepareContext(ctx, q)
}
func (t *timedTx) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return t.p.ExecContext(ctx, q, a...)
}
func (t *timedTx) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	return t.p.QueryContext(ctx, q, a...)
}
func (t *timedTx) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	return t.p.QueryRowContext(ctx, q, a...)
}
func (t *timedTx) Commit() error {
	t0 := time.Now()
	err := t.tx.Commit()
	t.p.col.ops = append(t.p.col.ops, timedOp{name: "commit", start: t0, end: time.Now()})
	return err
}
func (t *timedTx) Rollback() error {
	t0 := time.Now()
	err := t.tx.Rollback()
	t.p.col.ops = append(t.p.col.ops, timedOp{name: "rollback", start: t0, end: time.Now()})
	return err
}

// ---- worlds ----

var (
	wantShapeA = []string{"read users", "begin", "read users", "write users", "commit"}
	wantShapeB = []string{"read users"}
)

type world struct {
	backend string
	plain   *core.KeyorixCore // whole-call arms: nothing between gorm and the driver
	attr    *core.KeyorixCore // attributed arms: pool wrapped by timedPool
	col     *opCollector
	info    map[string]string
}

func lockoutCore(db *gorm.DB) *core.KeyorixCore {
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	// Same shape as newCore in targets_inproc_test.go: enabled, unreachable MaxAttempts.
	c.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: math.MaxInt32, Window: 24 * time.Hour,
		BaseCooldown: time.Minute, MaxCooldown: time.Hour,
	})
	return c
}

func seedAdmin(t *testing.T, c *core.KeyorixCore) {
	t.Helper()
	c.SetBootstrapToken("timing-bootstrap-token")
	if _, err := c.BootstrapSystem(context.Background(), &core.BootstrapRequest{
		Username: "timingadmin", Email: "timingadmin@example.com",
		Password: "TimingPassword123!", Token: "timing-bootstrap-token",
	}); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
}

func installTimedPool(db *gorm.DB, col *opCollector) {
	tp := &timedPool{inner: db.ConnPool, col: col}
	db.ConnPool = tp
	db.Statement.ConnPool = tp
}

var silentGorm = func() *gorm.Config {
	return &gorm.Config{
		Logger:      logger.Default.LogMode(logger.Silent),
		QueryFields: true,
		NowFunc:     func() time.Time { return time.Now().UTC() },
	}
}

func sqliteWorld(t *testing.T) *world {
	t.Helper()
	mk := func() *core.KeyorixCore {
		db := sqlitetest.OpenWithDialector(t, "kxstmtcost_", sqlitedialect.Open, silentGorm())
		if err := db.AutoMigrate(models.AllTestModels()...); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		c := lockoutCore(db)
		seedAdmin(t, c)
		return c
	}
	w := &world{backend: "sqlite-memory", col: &opCollector{}, info: map[string]string{
		"dialect": "internal/storage/sqlitedialect (modernc), shared-cache in-memory, one connection",
	}}
	w.plain = mk()
	// The attributed core needs its *gorm.DB to wrap: build it explicitly.
	db := sqlitetest.OpenWithDialector(t, "kxstmtcost_", sqlitedialect.Open, silentGorm())
	if err := db.AutoMigrate(models.AllTestModels()...); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	w.attr = lockoutCore(db)
	seedAdmin(t, w.attr)
	installTimedPool(db, w.col)
	return w
}

func pgWorld(t *testing.T, dsn string) *world {
	t.Helper()
	if err := checkTimingDSN(dsn); err != nil {
		t.Fatalf("%v", err)
	}
	dbDSN := pgdsn.IsolatedDatabase(t, dsn, "kxtiming") // dropped (WITH FORCE) on cleanup
	if name := pgdsn.DatabaseName(dbDSN); !strings.Contains(name, "timing") {
		t.Fatalf("throwaway database %q does not carry the timing marker: refusing", name)
	}
	open := func() *gorm.DB {
		db, err := gorm.Open(postgres.Open(dbDSN), silentGorm())
		if err != nil {
			t.Fatalf("open postgres: %v", err)
		}
		sqlDB, err := db.DB()
		if err != nil {
			t.Fatalf("sql.DB: %v", err)
		}
		// Production pool shape (factory_pool.go): 25 connections, kept warm.
		sqlDB.SetMaxOpenConns(storage.DefaultPostgresMaxOpenConns)
		sqlDB.SetMaxIdleConns(storage.DefaultPostgresMaxOpenConns)
		t.Cleanup(func() { _ = sqlDB.Close() }) // runs before the DROP registered earlier
		return db
	}
	db1 := open()
	if err := storage.MigrateExisting(db1); err != nil { // the production schema path
		t.Fatalf("production schema bootstrap: %v", err)
	}
	w := &world{backend: "postgres", col: &opCollector{}, info: map[string]string{}}
	w.plain = lockoutCore(db1)
	seedAdmin(t, w.plain)
	db2 := open() // same database, own pool, wrapped
	w.attr = lockoutCore(db2)
	installTimedPool(db2, w.col)
	for _, q := range []struct{ k, sql string }{
		{"server_version", "SHOW server_version"},
		{"synchronous_commit", "SHOW synchronous_commit"},
		{"fsync", "SHOW fsync"},
		{"wal_level", "SHOW wal_level"},
	} {
		var v string
		if err := db1.Raw(q.sql).Scan(&v).Error; err == nil {
			w.info[q.k] = v
		}
	}
	w.info["pool"] = fmt.Sprintf("%d open / %d idle per gorm.DB", storage.DefaultPostgresMaxOpenConns, storage.DefaultPostgresMaxOpenConns)
	return w
}

// ---- interleaved sampling ----

type arm struct {
	name string
	do   func() // the timed work; the arm times itself so that a planted spin counts
	// after, when set, runs UNTIMED after each timed call (attribution bookkeeping).
	after func(ns float64)
	out   []float64
}

// runArms warms every arm up, then draws n samples per arm in one uniformly random
// order (the schedule is a shuffled multiset, seeded), timing each with the monotonic clock.
func runArms(arms []*arm, n, warmup int, rng *rand.Rand) {
	for range warmup {
		for _, a := range arms {
			a.do()
			if a.after != nil {
				a.after(0)
			}
		}
	}
	for _, a := range arms {
		a.out = make([]float64, 0, n)
	}
	sched := make([]int, 0, n*len(arms))
	for i := range arms {
		for range n {
			sched = append(sched, i)
		}
	}
	rng.Shuffle(len(sched), func(i, j int) { sched[i], sched[j] = sched[j], sched[i] })
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	runtime.GC()
	for _, i := range sched {
		a := arms[i]
		t0 := time.Now()
		a.do()
		ns := float64(time.Since(t0).Nanoseconds())
		a.out = append(a.out, ns)
		if a.after != nil {
			a.after(ns)
		}
	}
}

// plantedSpin busy-waits for d, the known extra work of the positive control.
func plantedSpin(d time.Duration) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		sink++
	}
}

// ---- report ----

type controlResult struct {
	Kind     string   `json:"kind"`
	Diff     diffStat `json:"diff"`
	PlantedN float64  `json:"planted_ns,omitempty"`
	Pass     bool     `json:"pass"`
	Why      string   `json:"why"`
}

type backendReport struct {
	Backend        string             `json:"backend"`
	Info           map[string]string  `json:"info,omitempty"`
	Items          []itemStat         `json:"items"`
	Diffs          []diffStat         `json:"diffs"`
	ControlNull    controlResult      `json:"control_null"`
	ControlPos     controlResult      `json:"control_positive"`
	ShapeMismatch  map[string]int     `json:"attribution_shape_mismatches,omitempty"`
	AttrOverhead   float64            `json:"attribution_overhead_note_ns_per_op"`
	OutcomeProblem []string           `json:"outcome_problems,omitempty"`
	Extra          map[string]float64 `json:"extra,omitempty"`
}

type stmtCostReport struct {
	Version     int             `json:"report_version"`
	StartedAt   time.Time       `json:"started_at"`
	FinishedAt  time.Time       `json:"finished_at"`
	Environment Environment     `json:"environment"`
	Params      map[string]any  `json:"params"`
	Common      []itemStat      `json:"common_items"`
	Backends    []backendReport `json:"backends"`
	ControlsOK  bool            `json:"controls_ok"`
	Failures    []string        `json:"control_failures,omitempty"`
}

// ---- the test ----

func TestStmtCost_FailedLoginBookkeeping(t *testing.T) {
	if os.Getenv("TIMING_CHECK") != "1" {
		t.Skip("opt-in: set TIMING_CHECK=1 (and build with -tags timingcheck); see docs/fuzzing/login-timing-analysis.md \"Per-statement cost\"")
	}
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	log.SetOutput(io.Discard)
	n := envInt(t, "TIMING_N", 2000)
	warmup := envInt(t, "TIMING_WARMUP", 200)
	seedN := envInt(t, "TIMING_SEED", 20261218)
	boot := envInt(t, "TIMING_BOOT", 2000)
	n12 := envInt(t, "TIMING_N_BCRYPT12", 30)
	plantUS := envInt(t, "TIMING_PLANT_US", 200)
	if n < 100 || plantUS <= 0 {
		t.Fatalf("TIMING_N=%d (need >= 100), TIMING_PLANT_US=%d (need > 0)", n, plantUS)
	}
	out := os.Getenv("TIMING_OUT")
	if out == "" {
		out = "login-statement-cost.json"
	}
	pgDSN := os.Getenv("TIMING_PG_DSN")
	if pgDSN != "" {
		if err := checkTimingDSN(pgDSN); err != nil {
			t.Fatalf("%v", err)
		}
	}
	seed := [2]uint64{uint64(seedN), uint64(seedN) * 0x9e3779b97f4a7c15} // #nosec G115 -- seed value, not a size
	rng := rand.New(rand.NewPCG(seed[0], seed[1]))                       // #nosec G404 -- seed-reproducible schedule for a measurement harness
	cfg := Config{Warmup: warmup, Seed: seed}

	rep := &stmtCostReport{
		Version: stmtCostReportVersion, StartedAt: time.Now().UTC(), Environment: CollectEnvironment(),
		Params: map[string]any{
			"n_per_arm": n, "warmup": warmup, "seed": seedN, "bootstrap": boot, "n_bcrypt12": n12,
			"planted_us": plantUS, "postgres": pgDSN != "", "t_strong": 10.0, "t_weak": 4.5,
		},
	}

	// bcrypt compare, alone, at MinCost and at cost 12 (backend independent).
	rep.Common = append(rep.Common,
		bcryptItem(t, "bcrypt compare, MinCost", bcrypt.MinCost, n, warmup),
		bcryptItem(t, "bcrypt compare, cost 12", 12, n12, 2))

	core.SetBcryptCostForTesting(bcrypt.MinCost) // whole-call arms: cost as in the existing harness
	rep.Backends = append(rep.Backends, measureBackend(t, sqliteWorld(t), n, warmup, boot, plantUS, cfg, rng))
	if pgDSN != "" {
		rep.Backends = append(rep.Backends, measureBackend(t, pgWorld(t, pgDSN), n, warmup, boot, plantUS, cfg, rng))
	} else {
		t.Log("TIMING_PG_DSN unset: PostgreSQL leg not run")
	}

	rep.ControlsOK = true
	for _, b := range rep.Backends {
		for _, c := range []controlResult{b.ControlNull, b.ControlPos} {
			if !c.Pass {
				rep.ControlsOK = false
				rep.Failures = append(rep.Failures, fmt.Sprintf("%s %s: %s", b.Backend, c.Kind, c.Why))
			}
		}
		rep.Failures = append(rep.Failures, b.OutcomeProblem...)
	}
	rep.FinishedAt = time.Now().UTC()
	if b, err := json.MarshalIndent(rep, "", "  "); err != nil {
		t.Fatalf("marshal: %v", err)
	} else if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
		t.Fatalf("write %s: %v", out, err)
	}
	printStmtCost(rep)
	t.Logf("wrote %s", out)
	if !rep.ControlsOK || len(rep.Failures) > 0 {
		t.Errorf("controls or outcome checks failed, results not valid: %v", rep.Failures)
	}
}

func bcryptItem(t *testing.T, name string, cost, n, warmup int) itemStat {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte("TimingPassword123!"), cost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	wrong := []byte("definitely-wrong-password")
	for range warmup {
		_ = bcrypt.CompareHashAndPassword(h, wrong)
	}
	v := make([]float64, 0, n)
	for range n {
		t0 := time.Now()
		_ = bcrypt.CompareHashAndPassword(h, wrong)
		v = append(v, float64(time.Since(t0).Nanoseconds()))
	}
	return summarise(name, v)
}

func measureBackend(t *testing.T, w *world, n, warmup, boot, plantUS int, cfg Config, rng *rand.Rand) backendReport {
	t.Helper()
	ctx := context.Background()
	br := backendReport{Backend: w.backend, Info: w.info, ShapeMismatch: map[string]int{}}
	fmt.Fprintf(os.Stderr, "[stmtcost] %s: whole-call arms (n=%d per arm)\n", w.backend, n)

	failed := func(c *core.KeyorixCore, user string) bool {
		_, err := c.VerifyPasswordCredentials(ctx, user, "definitely-wrong-password")
		return err != nil
	}
	bad := map[string]int{}
	whole := func(name string, user string, extra func()) *arm {
		a := &arm{name: name}
		a.do = func() {
			if !failed(w.plain, user) {
				bad[name]++
			}
			if extra != nil {
				extra()
			}
		}
		return a
	}
	planted := time.Duration(plantUS) * time.Microsecond
	armA := whole("A existing user", "timingadmin", nil)
	armB := whole("B missing user", "no-such-user-timing", nil)
	armA2 := whole("A2 existing user (null-control twin)", "timingadmin", nil)
	armP := whole("P existing user + planted spin", "timingadmin", func() { plantedSpin(planted) })
	runArms([]*arm{armA, armB, armA2, armP}, n, warmup, rng)
	for _, a := range []*arm{armA, armB, armA2, armP} {
		if bad[a.name] > 0 {
			br.OutcomeProblem = append(br.OutcomeProblem, fmt.Sprintf("%s %s: %d wrong-password logins did not fail", w.backend, a.name, bad[a.name]))
		}
		br.Items = append(br.Items, summarise("whole call: "+a.name, a.out))
	}
	br.Diffs = append(br.Diffs, compare("whole call A minus B", armA.name, armB.name, armA.out, armB.out, cfg, boot, rng))

	// Controls. Null: A against its twin, same class. Positive: A+planted against A.
	nd := compare("null control", armA.name, armA2.name, armA.out, armA2.out, cfg, boot, rng)
	br.ControlNull = controlResult{Kind: "null (A vs A)", Diff: nd, Pass: nd.Verdict != VerdictLeak,
		Why: fmt.Sprintf("verdict %s, mean diff %+.0f ns", nd.Verdict, nd.MeanDiff)}
	pd := compare("positive control", armP.name, armA.name, armP.out, armA.out, cfg, boot, rng)
	plantedNs := float64(planted.Nanoseconds())
	sized := math.Abs(pd.MeanDiff-plantedNs) <= 0.3*plantedNs
	br.ControlPos = controlResult{Kind: "positive (A+planted vs A)", Diff: pd, PlantedN: plantedNs,
		Pass: pd.Verdict == VerdictLeak && sized,
		Why: fmt.Sprintf("verdict %s, mean diff %+.0f ns vs planted %.0f ns (must be leak_detected and within 30%%)",
			pd.Verdict, pd.MeanDiff, plantedNs)}

	// Attributed arms.
	fmt.Fprintf(os.Stderr, "[stmtcost] %s: attributed arms\n", w.backend)
	phases := map[string][]float64{}
	add := func(k string, d time.Duration) { phases[k] = append(phases[k], float64(d.Nanoseconds())) }
	var armAttrA, armAttrB *arm
	collect := func(user string, want []string, side string) *arm {
		a := &arm{name: "attributed " + side}
		a.do = func() {
			w.col.ops = w.col.ops[:0]
			_ = failed(w.attr, user)
		}
		a.after = func(ns float64) {
			ops := w.col.ops
			names := make([]string, len(ops))
			for i, o := range ops {
				names[i] = o.name
			}
			if !eq(names, want) {
				br.ShapeMismatch[side]++
				return
			}
			if ns == 0 { // warm-up call: shape checked, nothing recorded
				return
			}
			phases[side+"/call total"] = append(phases[side+"/call total"], ns)
			add(side+"/user lookup", ops[0].end.Sub(ops[0].start))
			if side == "A" {
				add(side+"/BEGIN", ops[1].end.Sub(ops[1].start))
				add(side+"/lock-read (SELECT users)", ops[2].end.Sub(ops[2].start))
				add(side+"/UPDATE users (4 columns)", ops[3].end.Sub(ops[3].start))
				add(side+"/COMMIT", ops[4].end.Sub(ops[4].start))
				add(side+"/tx envelope (BEGIN start to COMMIT end)", ops[4].end.Sub(ops[1].start))
				add(side+"/gap lookup to BEGIN (includes real-hash bcrypt compare)", ops[1].start.Sub(ops[0].end))
				add(side+"/gap BEGIN to lock-read (gorm, mutex)", ops[2].start.Sub(ops[1].end))
				add(side+"/gap lock-read to UPDATE (scan, logic)", ops[3].start.Sub(ops[2].end))
				add(side+"/gap UPDATE to COMMIT", ops[4].start.Sub(ops[3].end))
			}
		}
		return a
	}
	armAttrA = collect("timingadmin", wantShapeA, "A")
	armAttrB = collect("no-such-user-timing", wantShapeB, "B")
	runArms([]*arm{armAttrA, armAttrB}, n, warmup, rng)
	order := []string{
		"A/call total", "A/user lookup", "A/BEGIN", "A/lock-read (SELECT users)", "A/UPDATE users (4 columns)", "A/COMMIT",
		"A/tx envelope (BEGIN start to COMMIT end)",
		"A/gap lookup to BEGIN (includes real-hash bcrypt compare)", "A/gap BEGIN to lock-read (gorm, mutex)",
		"A/gap lock-read to UPDATE (scan, logic)", "A/gap UPDATE to COMMIT",
		"B/call total", "B/user lookup",
	}
	for _, k := range order {
		br.Items = append(br.Items, summarise("attributed "+k, phases[k]))
	}
	for side, c := range br.ShapeMismatch {
		br.OutcomeProblem = append(br.OutcomeProblem, fmt.Sprintf("%s attributed %s: %d calls had an unexpected operation shape (excluded from the items)", w.backend, side, c))
	}
	br.AttrOverhead, _ = timerCost()
	br.Extra = map[string]float64{
		"tx_envelope_share_of_A_minus_B_mean": ratio(meanOf(phases["A/tx envelope (BEGIN start to COMMIT end)"]), br.Diffs[0].MeanDiff),
	}
	return br
}

func ratio(a, b float64) float64 {
	if b == 0 {
		return math.NaN()
	}
	return a / b
}

func printStmtCost(r *stmtCostReport) {
	w := os.Stderr
	fmt.Fprintf(w, "\ncontrols ok: %v\n", r.ControlsOK)
	for _, it := range r.Common {
		fmt.Fprintf(w, "  %-70s n=%-6d median %10.0f mean %10.0f p90 %10.0f p99 %10.0f ns\n", it.Name, it.N, it.Median, it.Mean, it.P90, it.P99)
	}
	for _, b := range r.Backends {
		fmt.Fprintf(w, "\n== %s ==\n", b.Backend)
		for _, it := range b.Items {
			fmt.Fprintf(w, "  %-70s n=%-6d median %10.0f mean %10.0f p90 %10.0f p99 %10.0f ns\n", it.Name, it.N, it.Median, it.Mean, it.P90, it.P99)
		}
		for _, d := range append(append([]diffStat{}, b.Diffs...), b.ControlNull.Diff, b.ControlPos.Diff) {
			fmt.Fprintf(w, "  %-28s mean diff %+9.0f ns (95%% CI %+.0f..%+.0f) median diff %+9.0f ns (CI %+.0f..%+.0f) t=%.1f %s floor %.0f ns\n",
				d.Name, d.MeanDiff, d.MeanDiffCI95[0], d.MeanDiffCI95[1], d.MedianDiff, d.MedianDiffCI95[0], d.MedianDiffCI95[1], d.WelchT, d.Verdict, d.FloorNs)
		}
		fmt.Fprintf(w, "  null control pass=%v (%s); positive control pass=%v (%s)\n", b.ControlNull.Pass, b.ControlNull.Why, b.ControlPos.Pass, b.ControlPos.Why)
	}
}
