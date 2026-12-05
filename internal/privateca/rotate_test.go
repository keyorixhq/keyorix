package privateca

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Replace makes memStore a RotationStore: all of it or nothing, deletes only
// while the row is unchanged.
func (m *memStore) Replace(_ context.Context, del, ins []*CARow) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range del {
		got, ok := m.rows[r.ID]
		if !ok || !bytes.Equal(got.RootCertDER, r.RootCertDER) || !bytes.Equal(got.IssuerCertDER, r.IssuerCertDER) {
			return ErrRowChanged
		}
	}
	for _, r := range ins {
		if _, ok := m.rows[r.ID]; ok && !containsID(del, r.ID) {
			return errors.New("duplicate id " + r.ID)
		}
	}
	for _, r := range del {
		delete(m.rows, r.ID)
	}
	for _, r := range ins {
		c := *r
		m.rows[r.ID] = &c
	}
	return nil
}

func containsID(rows []*CARow, id string) bool {
	for _, r := range rows {
		if r.ID == id {
			return true
		}
	}
	return false
}

func (e *env) rdeps() RotateDeps {
	return RotateDeps{Store: e.store, Sealer: e.sealer, DataDirs: []string{e.data}, Now: e.clock.Now}
}

// newExportPC is the private_ca settings with a fresh export file for a new root.
func newExportPC(t *testing.T, cfg *config.Config) config.PrivateCAConfig {
	pc := cfg.Server.Certificates.PrivateCA
	pc.RootKeyExportPath = filepath.Join(filepath.Dir(pc.RootKeyExportPath), "root2.key")
	return pc
}

func rootFP(t *testing.T, s Store, id string) string {
	t.Helper()
	r, err := s.Load(context.Background(), id)
	if err != nil || r == nil {
		t.Fatalf("row %s: %v %v", id, r, err)
	}
	return localca.Fingerprint(r.RootCertDER)
}

// TestRotation_StageThenActivate: staging keeps the current CA served and
// publishes both roots; activation serves the new CA, drops the old row (and
// its issuer key) and publishes only the new root.
func TestRotation_StageThenActivate(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	o1, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	r1 := o1.Status.RootFingerprint
	pc := newExportPC(t, cfg)

	pl, err := PlanRotation(context.Background(), e.rdeps(), RotateStage, pc, cfg.Server.Certificates.Names)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pc.RootKeyExportPath); !os.IsNotExist(err) {
		t.Fatalf("a plan must write nothing, the export exists: %v", err)
	}
	if err := pl.Commit(context.Background(), e.rdeps()); err != nil {
		t.Fatal(err)
	}
	pl.Wipe()
	r2 := rootFP(t, e.store, PendingID)
	if rootFP(t, e.store, ActiveID) != r1 || r2 == r1 {
		t.Fatal("staging must keep the active CA and add a different pending one")
	}
	if pub, _ := PublishedRoots(context.Background(), e.store); len(pub) != 2 || localca.Fingerprint(pub[1]) != r2 {
		t.Fatalf("published roots while staged: %d", len(pub))
	}
	if o, err := Open(context.Background(), cfg, e.deps()); err != nil || o.Status.RootFingerprint != r1 {
		t.Fatalf("a staged rotation must not change what the server serves: %v", err)
	}

	act, err := PlanActivation(context.Background(), e.rdeps())
	if err != nil {
		t.Fatal(err)
	}
	if err := act.Commit(context.Background(), e.rdeps()); err != nil {
		t.Fatal(err)
	}
	if rootFP(t, e.store, ActiveID) != r2 {
		t.Fatal("activation must make the staged CA active")
	}
	if p, _ := e.store.Load(context.Background(), PendingID); p != nil {
		t.Fatal("activation must remove the pending row")
	}
	for id, r := range e.store.rows {
		if localca.Fingerprint(r.RootCertDER) == r1 {
			t.Fatalf("the replaced CA's row %s (and its issuer key) must be gone", id)
		}
	}
	if pub, _ := PublishedRoots(context.Background(), e.store); len(pub) != 1 || localca.Fingerprint(pub[0]) != r2 {
		t.Fatal("after activation only the new root is published")
	}
	o2, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatalf("the server must start on the activated CA: %v", err)
	}
	if o2.Status.RootFingerprint != r2 || o2.Created {
		t.Fatalf("served root %s, want %s", o2.Status.RootFingerprint, r2)
	}
	if err := served(t, o2.Source).VerifyHostname("10.20.0.5"); err != nil {
		t.Fatal(err)
	}
}

// TestRotation_RefusalsChangeNothing: a second stage, a one-step rotation next
// to a staged one, an export path that exists, and a missing passphrase all
// refuse with the store and the disk untouched.
func TestRotation_RefusalsChangeNothing(t *testing.T) {
	e := newEnv(t)
	cfg, export := testCfg(t)
	if _, err := Open(context.Background(), cfg, e.deps()); err != nil {
		t.Fatal(err)
	}
	names := cfg.Server.Certificates.Names

	// The first CA's export path is taken: never overwritten.
	before, _ := os.ReadFile(export)
	if _, err := PlanRotation(context.Background(), e.rdeps(), RotateStage, cfg.Server.Certificates.PrivateCA, names); err == nil || !IsExportError(err) || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("an existing export path must be refused as an export error: %v", err)
	}
	if after, _ := os.ReadFile(export); !bytes.Equal(before, after) {
		t.Fatal("the first root's export was changed")
	}
	pc := newExportPC(t, cfg)
	t.Setenv(PassphraseEnv, "")
	if _, err := PlanRotation(context.Background(), e.rdeps(), RotateStage, pc, names); err == nil || !IsExportError(err) {
		t.Fatalf("no passphrase must be refused: %v", err)
	}
	t.Setenv(PassphraseEnv, testPassphrase)

	pl, err := PlanRotation(context.Background(), e.rdeps(), RotateStage, pc, names)
	if err != nil {
		t.Fatal(err)
	}
	if err := pl.Commit(context.Background(), e.rdeps()); err != nil {
		t.Fatal(err)
	}
	snapshot := len(e.store.rows)
	pc3 := pc
	pc3.RootKeyExportPath = filepath.Join(filepath.Dir(pc.RootKeyExportPath), "root3.key")
	for _, k := range []RotationKind{RotateStage, RotateNow} {
		if _, err := PlanRotation(context.Background(), e.rdeps(), k, pc3, names); err == nil || !strings.Contains(err.Error(), "already staged") {
			t.Fatalf("kind %d next to a staged rotation: %v", k, err)
		}
	}
	if len(e.store.rows) != snapshot {
		t.Fatal("a refused rotation changed the store")
	}
	if _, err := os.Stat(pc3.RootKeyExportPath); !os.IsNotExist(err) {
		t.Fatal("a refused rotation left an export file")
	}
}

// TestRotation_CompromisedDropsCurrentAndStaged: a compromise rotation leaves
// only the new CA: the current and the staged CA (both had issuer keys on the
// compromised box) are gone and not published.
func TestRotation_CompromisedDropsCurrentAndStaged(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	if _, err := Open(context.Background(), cfg, e.deps()); err != nil {
		t.Fatal(err)
	}
	pc := newExportPC(t, cfg)
	names := cfg.Server.Certificates.Names
	pl, _ := PlanRotation(context.Background(), e.rdeps(), RotateStage, pc, names)
	if err := pl.Commit(context.Background(), e.rdeps()); err != nil {
		t.Fatal(err)
	}
	pc.RootKeyExportPath = filepath.Join(filepath.Dir(pc.RootKeyExportPath), "root3.key")
	cp, err := PlanRotation(context.Background(), e.rdeps(), RotateCompromised, pc, names)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Commit(context.Background(), e.rdeps()); err != nil {
		t.Fatal(err)
	}
	if len(e.store.rows) != 1 || rootFP(t, e.store, ActiveID) != localca.Fingerprint(cp.New.RootCertDER) {
		t.Fatalf("rows after a compromise rotation: %d", len(e.store.rows))
	}
	if pub, _ := PublishedRoots(context.Background(), e.store); len(pub) != 1 {
		t.Fatal("a compromise rotation must publish only the new root")
	}
}

// TestRotation_CommitRefusesAChangedRow: a row replaced between plan and commit
// refuses the commit, keeps the store and removes the new export (no CA exists
// for it).
func TestRotation_CommitRefusesAChangedRow(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	if _, err := Open(context.Background(), cfg, e.deps()); err != nil {
		t.Fatal(err)
	}
	pc := newExportPC(t, cfg)
	pl, err := PlanRotation(context.Background(), e.rdeps(), RotateNow, pc, cfg.Server.Certificates.Names)
	if err != nil {
		t.Fatal(err)
	}
	e.store.rows[ActiveID].IssuerCertDER = append([]byte(nil), pl.New.IssuerCertDER...) // someone else changed it
	if err := pl.Commit(context.Background(), e.rdeps()); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("want ErrRowChanged, got %v", err)
	}
	if _, err := os.Stat(pc.RootKeyExportPath); !os.IsNotExist(err) {
		t.Fatal("the export of a CA that was never stored must be removed")
	}
}

// TestRotation_DiscardWritesNoExport: with root_key: discard the new root key
// is written nowhere.
func TestRotation_DiscardWritesNoExport(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	if _, err := Open(context.Background(), cfg, e.deps()); err != nil {
		t.Fatal(err)
	}
	pc := config.PrivateCAConfig{RootKey: config.CertRootKeyDiscard}
	pl, err := PlanRotation(context.Background(), e.rdeps(), RotateStage, pc, cfg.Server.Certificates.Names)
	if err != nil {
		t.Fatal(err)
	}
	if pl.p.export != nil || pl.New.RootKeyExportPath != "" || pl.New.RootKeyMode != "discard" {
		t.Fatalf("discard plan: export %d bytes, path %q, mode %q", len(pl.p.export), pl.New.RootKeyExportPath, pl.New.RootKeyMode)
	}
	if err := pl.Commit(context.Background(), e.rdeps()); err != nil {
		t.Fatal(err)
	}
}

// TestGormStore_Replace_AtomicAndCompareAndSwap: on a real SQLite file a
// Replace whose delete no longer matches (the row changed) or whose insert
// fails (duplicate id) changes nothing; a matching one deletes and inserts in
// one transaction.
func TestGormStore_Replace_AtomicAndCompareAndSwap(t *testing.T) {
	db := openSQLite(t, filepath.Join(t.TempDir(), "keyorix.db"))
	if err := db.AutoMigrate(&models.TLSCA{}); err != nil {
		t.Fatal(err)
	}
	storeCfg := &config.Config{}
	storeCfg.Storage.Type = "local"
	checkReplace(t, &GormStore{DB: db, Cfg: storeCfg})
}

// TestGormStore_Postgres_Replace is the same on PostgreSQL (bytea comparison in
// the delete, one transaction); pg-gated.
func TestGormStore_Postgres_Replace(t *testing.T) {
	db, storeCfg := openPG(t)
	if err := db.Migrator().DropTable(&models.TLSCA{}); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.TLSCA{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Migrator().DropTable(&models.TLSCA{}) })
	checkReplace(t, &GormStore{DB: db, Cfg: storeCfg})
}

func checkReplace(t *testing.T, gs *GormStore) {
	t.Helper()
	e := newEnv(t)
	db := gs.DB
	cfg, _ := testCfg(t)
	d := e.deps()
	d.Store = gs
	if _, err := Open(context.Background(), cfg, d); err != nil {
		t.Fatal(err)
	}
	cur, _ := gs.Load(context.Background(), ActiveID)
	stale := *cur
	stale.IssuerCertDER = []byte("not the stored issuer")
	next := *cur
	next.ID = PendingID
	if err := gs.Replace(context.Background(), []*CARow{&stale}, []*CARow{&next}); !errors.Is(err, ErrRowChanged) {
		t.Fatalf("stale delete: %v", err)
	}
	dup := *cur // inserting "active" again without deleting it fails
	if err := gs.Replace(context.Background(), []*CARow{}, []*CARow{&next, &dup}); err == nil {
		t.Fatal("a duplicate insert must fail")
	}
	var n int64
	db.Model(&models.TLSCA{}).Count(&n)
	if n != 1 {
		t.Fatalf("a failed Replace must change nothing, %d rows", n)
	}
	if err := gs.Replace(context.Background(), []*CARow{cur}, []*CARow{&next}); err != nil {
		t.Fatal(err)
	}
	if a, _ := gs.Load(context.Background(), ActiveID); a != nil {
		t.Fatal("the active row must be deleted")
	}
	if p, _ := gs.Load(context.Background(), PendingID); p == nil || !bytes.Equal(p.IssuerKeySealed, cur.IssuerKeySealed) {
		t.Fatal("the pending row must be inserted as given")
	}
}
