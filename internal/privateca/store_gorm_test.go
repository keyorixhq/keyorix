package privateca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// openSQLite opens an independent connection to the SQLite file at path, with
// the dialect and DSN options production uses.
func openSQLite(t *testing.T, path string) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(path+"?_foreign_keys=1&_busy_timeout=10000&_journal_mode=WAL&_txlock=immediate"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	return db
}

// openPG opens an independent connection to KEYORIX_TEST_PG_DSN (skips without it).
func openPG(t *testing.T) (*gorm.DB, *config.Config) {
	t.Helper()
	dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("KEYORIX_TEST_PG_DSN not set -- skipping the Postgres private-CA store test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	cfg := &config.Config{}
	cfg.Storage.Type = "postgres"
	cfg.Storage.Database.DSN = dsn
	return db, cfg
}

// twoStarts runs Open on n independent connections at once (each its own
// *gorm.DB, like separate replicas) and returns the fingerprints and errors.
func twoStarts(t *testing.T, cfg *config.Config, e *env, dbs []*gorm.DB, storeCfg *config.Config) ([]string, []error) {
	fps, errs := make([]string, len(dbs)), make([]error, len(dbs))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, db := range dbs {
		wg.Go(func() {
			d := e.deps()
			d.Store = &GormStore{DB: db, Cfg: storeCfg}
			<-start
			o, err := Open(context.Background(), cfg, d)
			errs[i] = err
			if err == nil {
				fps[i] = o.Status.RootFingerprint
			}
		})
	}
	close(start)
	wg.Wait()
	return fps, errs
}

func countRows(t *testing.T, db *gorm.DB) int64 {
	var n int64
	if err := db.Model(&models.TLSCA{}).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// TestGormStore_SQLite_CreateOnceRestartAndConcurrentStarts: on SQLite the CA
// row is created once and reused on restart; two processes starting at once on
// one file never put two CAs in use: the loser of the race (if any) refuses
// to start rather than serve another CA. (A real SQLite server also holds the
// exclusive key-directory lock for its life, so a second server cannot start.)
func TestGormStore_SQLite_CreateOnceRestartAndConcurrentStarts(t *testing.T) {
	e := newEnv(t)
	path := filepath.Join(t.TempDir(), "keyorix.db")
	db := openSQLite(t, path)
	if err := db.AutoMigrate(&models.TLSCA{}); err != nil {
		t.Fatal(err)
	}
	storeCfg := &config.Config{}
	storeCfg.Storage.Type = "sqlite"
	cfg, _ := testCfg(t)

	fps, errs := twoStarts(t, cfg, e, []*gorm.DB{db, openSQLite(t, path)}, storeCfg)
	var used []string
	for i := range fps {
		if errs[i] == nil {
			used = append(used, fps[i])
		}
	}
	if len(used) == 0 {
		t.Fatalf("no start succeeded: %v", errs)
	}
	for _, fp := range used {
		if fp != used[0] {
			t.Fatalf("two CAs in use: %v", used)
		}
	}
	if n := countRows(t, db); n != 1 {
		t.Fatalf("%d tls_ca rows, want 1", n)
	}
	t.Setenv(PassphraseEnv, "")
	d := e.deps()
	d.Store = &GormStore{DB: openSQLite(t, path), Cfg: storeCfg}
	o, err := Open(context.Background(), cfg, d)
	if err != nil || o.Created || o.Status.RootFingerprint != used[0] {
		t.Fatalf("restart: err=%v created=%v", err, o != nil && o.Created)
	}
	scanRow(t, db, e, o)
}

// TestGormStore_Postgres_TwoReplicasCreateOneCA: two replicas with independent
// connections starting at once on one PostgreSQL database create exactly one CA
// under the key-initialisation advisory lock; both start and serve their own
// leaf from it; one tls.ca_created record.
func TestGormStore_Postgres_TwoReplicasCreateOneCA(t *testing.T) {
	db1, storeCfg := openPG(t)
	db2, _ := openPG(t)
	if err := db1.Migrator().DropTable(&models.TLSCA{}); err != nil {
		t.Fatal(err)
	}
	if err := db1.AutoMigrate(&models.TLSCA{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db1.Migrator().DropTable(&models.TLSCA{}) })
	e := newEnv(t)
	cfg, _ := testCfg(t)

	fps, errs := twoStarts(t, cfg, e, []*gorm.DB{db1, db2}, storeCfg)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("replica %d: %v", i, err)
		}
	}
	if fps[0] != fps[1] {
		t.Fatalf("two CAs: %s and %s", fps[0], fps[1])
	}
	if n := countRows(t, db1); n != 1 {
		t.Fatalf("%d tls_ca rows, want 1", n)
	}
	if len(e.audit.created) != 1 || len(e.audit.issued) != 2 {
		t.Fatalf("ca_created=%d (want 1) leaf_issued=%d (want 2: one per replica)", len(e.audit.created), len(e.audit.issued))
	}
	if e.audit.issued[0].Serial == e.audit.issued[1].Serial {
		t.Fatal("the replicas share a leaf; each must issue its own")
	}

	t.Setenv(PassphraseEnv, "")
	d := e.deps()
	d.Store = &GormStore{DB: db2, Cfg: storeCfg}
	o, err := Open(context.Background(), cfg, d)
	if err != nil || o.Created {
		t.Fatalf("restart: %v", err)
	}
	scanRow(t, db1, e, o)
}

// scanRow reads the tls_ca row raw (every column, as the database returns it)
// and fails when the issuer key or the served leaf key is in it in clear.
func scanRow(t *testing.T, db *gorm.DB, e *env, o *Opened) {
	t.Helper()
	rows, err := db.Raw("SELECT * FROM tls_ca").Rows()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, _ := rows.Columns()
	var hay bytes.Buffer
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for _, v := range vals {
			switch x := v.(type) {
			case []byte:
				hay.Write(x)
			case string:
				hay.WriteString(x)
			}
		}
	}
	rec, err := (&GormStore{DB: db}).Load(context.Background(), ActiveID)
	if err != nil {
		t.Fatal(err)
	}
	p8, err := e.sealer.Open(rec.IssuerKeySealed, aad(rec))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.ParsePKCS8PrivateKey(p8)
	raw, _ := k.(*ecdsa.PrivateKey).Bytes()
	c, _ := o.Source.GetCertificate(&tls.ClientHelloInfo{})
	leafRaw, _ := c.PrivateKey.(*ecdsa.PrivateKey).Bytes()
	for i, s := range [][]byte{p8, raw, leafRaw} {
		if bytes.Contains(hay.Bytes(), s) {
			t.Fatalf("key material %d is in the tls_ca row in clear", i)
		}
	}
	if strings.Contains(hay.String(), "PRIVATE KEY") {
		t.Fatal("a PEM private key is in the tls_ca row")
	}
}
