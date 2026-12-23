package faultops

// crashpoint_harness_test.go: CRASHPOINT-1, systematic crash-point enumeration at
// the storage layer. See docs/fuzzing/crashpoint.md for the operations, the
// invariants and what this does NOT cover.
//
// MECHANISM. A recording gorm.ConnPool wrapper (cpPool) sits under a real
// production-shaped SQLite FILE store (storage.NewStorageFactory, WAL,
// synchronous=FULL) and logs every MUTATING statement and every COMMIT of one
// operation: verb, SQL digest, argument digest (sha256 only, never the bytes).
// After each such call it takes a crash image: a byte copy of the database file
// and its -wal (and the key directory, for the key operations) while the writer
// is still alive. That is what a process killed right after call k leaves on
// disk: committed WAL frames survive, an open transaction's frames do not count.
// The cut is then "reopened": the image is booted by the production factory
// (migrations included) as a new store instance on the copy, and the recovery
// invariants run against it.
//
// This is NOT a replay of the first k calls against a fresh store. It is the
// state a real k-th-call death leaves behind, recovered by the real engine, so
// the engine's own rollback and WAL recovery are exercised instead of modelled.
// The recorded log is still the enumeration index: image k is "after call k".
//
// WRITE-ORDERING RELAXATION (SQLite). Production commits on a synchronous=FULL
// connection: SQLite's documentation does not permit a committed transaction to
// vanish on that setting, and a WAL's frames are checksummed in sequence, so a
// non-prefix loss ("drop write 3 but keep 4") is not a state SQLite permits
// either. The one documented loss is synchronous=NORMAL in WAL mode (the
// read-audit batches of audit_durability standard, factory_sqlite_wal_sync.go):
// the log may lose a SUFFIX of frames, recovery then stops at the last valid
// commit frame. cpTruncateWAL implements exactly that: the WAL of an image is
// cut back by j frames, at frame granularity, so a cut can land inside a
// transaction. Dropping an arbitrary subset is skipped on purpose.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// cpCall is one recorded mutating call. Image is the index of its crash image.
type cpCall struct {
	Seq        int
	Kind       string // "write" or "commit"
	Verb       string
	SQLDigest  string
	ArgsDigest string
	InTx       bool
	Image      int
}

func (c cpCall) String() string {
	return fmt.Sprintf("#%d %s %s sql=%s args=%s tx=%v", c.Seq, c.Kind, c.Verb, c.SQLDigest, c.ArgsDigest, c.InTx)
}

func cpDigest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

func cpIsWrite(q string) bool {
	u := strings.ToUpper(strings.TrimSpace(q))
	for _, w := range []string{"INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER", "DROP"} {
		if strings.HasPrefix(u, w) {
			return true
		}
	}
	return false
}

func cpVerb(q string) string {
	f := strings.Fields(q)
	if len(f) == 0 {
		return ""
	}
	return strings.ToUpper(f[0])
}

// cpRecorder owns the log and the images of one operation.
type cpRecorder struct {
	mu      sync.Mutex
	armed   bool
	dbPath  string
	keyDir  string // optional: copied into every image
	imgRoot string
	calls   []cpCall
	pending *cpCall // a write whose effect is imaged lazily, see flush
	images  int
	tb      testing.TB
}

// flush images the previous write. It runs at the start of the next pool call and
// at the end of the operation, because a write issued through Query (RETURNING)
// is only stepped when its rows are read, so imaging right after the call could
// precede its effect.
func (r *cpRecorder) flush() {
	if r.pending == nil {
		return
	}
	p := r.pending
	r.pending = nil
	p.Image = r.snapshot()
	r.calls = append(r.calls, *p)
}

func (r *cpRecorder) snapshot() int {
	n := r.images
	r.images++
	dir := filepath.Join(r.imgRoot, fmt.Sprintf("img%04d", n))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		r.tb.Fatalf("crashpoint: mkdir image: %v", err)
	}
	cpCopy(r.tb, r.dbPath, filepath.Join(dir, "db.sqlite"), false)
	cpCopy(r.tb, r.dbPath+"-wal", filepath.Join(dir, "db.sqlite-wal"), true)
	if r.keyDir != "" {
		cpCopyDir(r.tb, r.keyDir, filepath.Join(dir, "keys"))
	}
	return n
}

func (r *cpRecorder) note(kind, q string, args []any, inTx bool) {
	r.flush()
	r.pending = &cpCall{
		Seq: len(r.calls) + 1, Kind: kind, Verb: cpVerb(q), SQLDigest: cpDigest(q),
		ArgsDigest: cpDigest(fmt.Sprint(args...)), InTx: inTx,
	}
}

// Finish images the last pending write and stops recording.
func (r *cpRecorder) Finish() []cpCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flush()
	r.armed = false
	out := make([]cpCall, len(r.calls))
	copy(out, r.calls)
	return out
}

func cpCopy(tb testing.TB, src, dst string, optional bool) {
	in, err := os.Open(src)
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return
		}
		tb.Fatalf("crashpoint: open %s: %v", filepath.Base(src), err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		tb.Fatalf("crashpoint: create image file: %v", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		tb.Fatalf("crashpoint: copy %s: %v", filepath.Base(src), err)
	}
	if err := out.Close(); err != nil {
		tb.Fatalf("crashpoint: close image file: %v", err)
	}
}

func cpCopyDir(tb testing.TB, src, dst string) {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		tb.Fatalf("crashpoint: mkdir: %v", err)
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		tb.Fatalf("crashpoint: read key dir: %v", err)
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		cpCopy(tb, filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()), true)
	}
}

// ---- the recording ConnPool ------------------------------------------------

type cpConn struct {
	r     *cpRecorder
	inner gorm.ConnPool
	inTx  bool
}

func (c *cpConn) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return c.inner.PrepareContext(ctx, q)
}

func (c *cpConn) before(q string, args []any) {
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	if !c.r.armed {
		return
	}
	c.r.flush()
	if cpIsWrite(q) {
		c.r.note("write", q, args, c.inTx)
	}
}

func (c *cpConn) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	c.before(q, args)
	res, err := c.inner.ExecContext(ctx, q, args...)
	// An Exec has taken effect when it returns: image NOW, not at the next call, so
	// a non-database step between two calls (a key file rename) is not folded in.
	c.r.mu.Lock()
	if c.r.armed {
		c.r.flush()
	}
	c.r.mu.Unlock()
	return res, err
}

func (c *cpConn) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	c.before(q, args)
	return c.inner.QueryContext(ctx, q, args...)
}

func (c *cpConn) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	c.before(q, args)
	return c.inner.QueryRowContext(ctx, q, args...)
}

// cpRoot must NOT implement gorm.TxCommitter (see ioRoot).
type cpRoot struct{ *cpConn }

func (r *cpRoot) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	// production wraps the pool (gatedSQLitePool, a ConnPoolBeginner); a bare *sql.DB
	// is a TxBeginner. Both are handled.
	if b, ok := r.inner.(gorm.ConnPoolBeginner); ok {
		tx, err := b.BeginTx(ctx, opts)
		if err != nil {
			return nil, err
		}
		cm, ok := tx.(gorm.TxCommitter)
		if !ok {
			return nil, errors.New("cpPool: the wrapped transaction cannot commit")
		}
		return &cpTx{cpConn: &cpConn{r: r.r, inner: tx, inTx: true}, tx: cm}, nil
	}
	b, ok := r.inner.(gorm.TxBeginner)
	if !ok {
		return nil, errors.New("cpPool: the wrapped pool cannot begin a transaction")
	}
	tx, err := b.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &cpTx{cpConn: &cpConn{r: r.r, inner: tx, inTx: true}, tx: tx}, nil
}

func (r *cpRoot) GetDBConn() (*sql.DB, error) {
	if g, ok := r.inner.(gorm.GetDBConnector); ok {
		return g.GetDBConn()
	}
	if d, ok := r.inner.(*sql.DB); ok {
		return d, nil
	}
	return nil, gorm.ErrInvalidDB
}

type cpTx struct {
	*cpConn
	tx gorm.TxCommitter
}

func (t *cpTx) Commit() error {
	t.r.mu.Lock()
	if t.r.armed {
		t.r.flush()
	}
	t.r.mu.Unlock()
	err := t.tx.Commit()
	t.r.mu.Lock()
	if t.r.armed && err == nil {
		t.r.note("commit", "COMMIT", nil, true)
		t.r.flush() // image before whatever the caller does next (key file promotion)
	}
	t.r.mu.Unlock()
	return err
}

func (t *cpTx) Rollback() error { return t.tx.Rollback() }

// ---- the world -------------------------------------------------------------

type cpWorld struct {
	t      *testing.T
	path   string
	cfg    *config.Config
	ls     *store.LocalStorage
	core   *core.KeyorixCore
	rec    *cpRecorder
	imgDir string
	orig   gorm.ConnPool
}

// cpOpenAt boots a store on path through the production factory: the same open,
// pragma and migration path a server start takes.
func cpOpenAt(t testing.TB, path, durability string) (*store.LocalStorage, *config.Config) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = path
	cfg.Storage.Database.AuditDurability = durability
	st, err := storage.NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		return nil, cfg
	}
	ls, ok := st.(*store.LocalStorage)
	if !ok {
		t.Fatalf("crashpoint: factory returned %T, want *store.LocalStorage", st)
	}
	return ls, cfg
}

// cpClose closes a store; a close error after a recovered open is not a finding.
func cpClose(ls *store.LocalStorage) {
	if ls != nil {
		_ = ls.Close()
	}
}

var cpI18nOnce sync.Once

// newCPWorld builds a fresh file-backed world (not yet recording) with a
// bootstrapped admin, project 1 and environment 1.
func newCPWorld(t *testing.T) *cpWorld { return newCPWorldAt(t, "") }

// newCPWorldAt is newCPWorld at a storage.database.audit_durability level ("" is
// the default, strict: every commit synchronous=FULL).
func newCPWorldAt(t *testing.T, durability string) *cpWorld {
	t.Helper()
	cpI18nOnce.Do(func() {
		if err := i18n.InitializeForTesting(); err != nil {
			t.Fatalf("i18n: %v", err)
		}
	})
	path := sqlitetest.FactoryPath(t, "crashpoint")
	if tpl := cpTemplateFor(t, durability); tpl != "" {
		cpCopy(t, tpl, path, false) // a bootstrapped, migrated, checkpointed database
	}
	ls, cfg := cpOpenAt(t, path, durability)
	if ls == nil {
		t.Fatal("crashpoint: initial open failed")
	}
	t.Cleanup(func() { cpClose(ls) })
	c := core.NewKeyorixCore(ls)
	c.SetBootstrapToken("crashpoint-bootstrap")
	if cpTemplateFor(t, durability) == "" {
		if _, err := c.BootstrapSystem(context.Background(), &core.BootstrapRequest{
			Username: "cpadmin", Email: "cpadmin@example.com",
			Password: "CrashPointAdmin123!", Token: "crashpoint-bootstrap",
		}); err != nil {
			t.Fatalf("BootstrapSystem: %v", err)
		}
		cpPublishTemplate(t, ls, path, durability)
	}
	return &cpWorld{t: t, path: path, cfg: cfg, ls: ls, core: c, imgDir: t.TempDir()}
}

// StartRecording installs the recording pool; only calls after this are logged.
// keyDir, when non-empty, is imaged together with the database.
func (w *cpWorld) StartRecording(keyDir string) {
	w.t.Helper()
	db := w.ls.DB()
	w.orig = db.ConnPool
	w.rec = &cpRecorder{dbPath: w.path, keyDir: keyDir, imgRoot: w.imgDir, tb: w.t, armed: true}
	root := &cpRoot{&cpConn{r: w.rec, inner: w.orig}}
	db.Config.ConnPool = root
	db.Statement.ConnPool = root
	w.t.Cleanup(func() {
		db.Config.ConnPool = w.orig
		db.Statement.ConnPool = w.orig
	})
}

// StopRecording returns the call log; every call has an image.
func (w *cpWorld) StopRecording() []cpCall {
	return w.rec.Finish()
}

// ImagePaths returns the database image path and key directory of image n.
func (w *cpWorld) ImagePaths(n int) (dbPath, keyDir string) {
	d := filepath.Join(w.imgDir, fmt.Sprintf("img%04d", n))
	return filepath.Join(d, "db.sqlite"), filepath.Join(d, "keys")
}

// cpImageID is a content hash of an image: cuts that leave the same bytes are
// the same crash state, so the reopen and the invariants run once per state.
func cpImageID(dbPath string) string {
	h := sha256.New()
	for _, p := range []string{dbPath, dbPath + "-wal"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		_, _ = io.Copy(h, f)
		_ = f.Close()
		h.Write([]byte{0})
	}
	if k := filepath.Join(filepath.Dir(dbPath), "keys"); true {
		ents, _ := os.ReadDir(k)
		for _, e := range ents {
			b, _ := os.ReadFile(filepath.Join(k, e.Name()))
			h.Write([]byte(e.Name()))
			h.Write(b)
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// cpTruncateWAL copies image n to a new directory with its -wal cut back by j
// frames (the SQLite-documented loss of a synchronous=NORMAL WAL: a suffix).
// Returns the new database path and how many frames the WAL had.
func cpTruncateWAL(t testing.TB, dbPath string, j int) (string, int) {
	t.Helper()
	dir := t.TempDir()
	dst := filepath.Join(dir, "db.sqlite")
	cpCopy(t, dbPath, dst, false)
	wal, err := os.ReadFile(dbPath + "-wal")
	if err != nil || len(wal) < 32 {
		return dst, 0
	}
	page := int(binary.BigEndian.Uint32(wal[8:12]))
	if page == 0 {
		return dst, 0
	}
	frame := 24 + page
	frames := (len(wal) - 32) / frame
	keep := max(frames-j, 0)
	if err := os.WriteFile(dst+"-wal", wal[:32+keep*frame], 0o600); err != nil {
		t.Fatalf("crashpoint: write truncated wal: %v", err)
	}
	return dst, frames
}

// cpReopen boots a new store instance on an image through the production factory.
// A nil store with a non-nil error means the boot REFUSED (reported, not a crash).
func cpReopen(t testing.TB, dbPath string) (*store.LocalStorage, error) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = dbPath
	s, err := storage.NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		return nil, err
	}
	ls, ok := s.(*store.LocalStorage)
	if !ok {
		t.Fatalf("crashpoint: factory returned %T", s)
	}
	return ls, nil
}

// cpStore is only here to keep the corestorage import honest for invariant files.
var _ corestorage.Storage = (*store.LocalStorage)(nil)

// cpTemplates caches, per durability level, a bootstrapped database file so a
// fuzz input does not pay for the admin's password hash and the fresh-install
// migrations again (both dominate a world's cost under coverage instrumentation).
// The first world of a level builds it the slow way and publishes a checkpointed
// copy; every later world starts from that copy. The directory outlives the test
// that built it on purpose; TestMain removes every template directory through
// cpRemoveTemplates once the package's tests have finished.
var (
	cpTemplateMu   sync.Mutex
	cpTemplatePath = map[string]string{}
	cpTemplateDirs []string
)

// cpRemoveTemplates deletes every template directory cpPublishTemplate created.
// It is called from TestMain, after m.Run.
func cpRemoveTemplates() {
	cpTemplateMu.Lock()
	defer cpTemplateMu.Unlock()
	for _, d := range cpTemplateDirs {
		_ = os.RemoveAll(d)
	}
	cpTemplateDirs = nil
	cpTemplatePath = map[string]string{}
}

// cpTemplateFor returns the template path for level, or "" when none exists yet
// (the caller then bootstraps and calls cpPublishTemplate).
func cpTemplateFor(t testing.TB, durability string) string {
	cpTemplateMu.Lock()
	defer cpTemplateMu.Unlock()
	return cpTemplatePath[durability]
}

// cpPublishTemplate checkpoints ls (so the file alone holds the state) and copies
// it as the template of durability.
func cpPublishTemplate(t testing.TB, ls *store.LocalStorage, path, durability string) {
	t.Helper()
	if err := ls.DB().Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error; err != nil {
		t.Fatalf("crashpoint: checkpoint template: %v", err)
	}
	dir, err := os.MkdirTemp("", "crashpoint-template-*")
	if err != nil {
		t.Fatalf("crashpoint: template dir: %v", err)
	}
	dst := filepath.Join(dir, "template.sqlite")
	cpCopy(t, path, dst, false)
	cpTemplateMu.Lock()
	cpTemplatePath[durability] = dst
	cpTemplateDirs = append(cpTemplateDirs, dir)
	cpTemplateMu.Unlock()
}
