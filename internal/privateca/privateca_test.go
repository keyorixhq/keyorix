package privateca

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/localca"
)

func mustOpen(t *testing.T, e *env, cfgNames ...string) *Opened {
	t.Helper()
	cfg, _ := testCfg(t, cfgNames...)
	o, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return o
}

func served(t *testing.T, s *Source) *x509.Certificate {
	t.Helper()
	c, err := s.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	return c.Leaf
}

// TestOpen_CreatesOnceThenReusesTheRow: the first start creates the CA, exports
// the root key, audits tls.ca_created and a first leaf; a restart (no passphrase
// needed any more) reuses the same CA and only issues a new leaf.
func TestOpen_CreatesOnceThenReusesTheRow(t *testing.T) {
	e := newEnv(t)
	cfg, export := testCfg(t)
	o1, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	if !o1.Created || len(e.audit.created) != 1 || len(e.audit.issued) != 1 {
		t.Fatalf("first start: created=%v ca_created=%d leaf_issued=%d", o1.Created, len(e.audit.created), len(e.audit.issued))
	}
	blob, err := os.ReadFile(export)
	if err != nil {
		t.Fatalf("the root key export was not written: %v", err)
	}
	rec, _ := e.store.Load(context.Background(), ActiveID)
	if err := localca.VerifyRootKeyExport(blob, []byte(testPassphrase), rec.RootCertDER); err != nil {
		t.Fatalf("the export does not decrypt to the stored root: %v", err)
	}
	if err := localca.VerifyRootKeyExport(blob, []byte("another passphrase 123"), rec.RootCertDER); err == nil {
		t.Fatal("the export must not decrypt with another passphrase")
	}
	if fi, _ := os.Stat(export); fi.Mode().Perm() != 0o600 {
		t.Fatalf("export mode %v, want 0600", fi.Mode().Perm())
	}
	if !rec.CreatedAudited || rec.RootKeyExportPath != export || rec.RootKeyMode != "export" {
		t.Fatalf("row: %+v", rec)
	}

	t.Setenv(PassphraseEnv, "")
	o2, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatalf("restart without a passphrase must use the existing CA: %v", err)
	}
	if o2.Created || o2.Status.RootFingerprint != o1.Status.RootFingerprint {
		t.Fatalf("restart created another CA: %+v vs %+v", o2.Status, o1.Status)
	}
	if len(e.audit.created) != 1 || len(e.audit.issued) != 2 {
		t.Fatalf("restart: ca_created=%d (want 1) leaf_issued=%d (want 2)", len(e.audit.created), len(e.audit.issued))
	}
	leaf := served(t, o2.Source)
	for _, n := range []string{"keyorix.lab.example", "10.20.0.5", "localhost", "127.0.0.1"} {
		if err := leaf.VerifyHostname(n); err != nil {
			t.Errorf("leaf does not cover %s: %v", n, err)
		}
	}
	pool := x509.NewCertPool()
	root, _ := x509.ParseCertificate(rec.RootCertDER)
	pool.AddCert(root)
	inter := x509.NewCertPool()
	iss, _ := x509.ParseCertificate(rec.IssuerCertDER)
	inter.AddCert(iss)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "keyorix.lab.example", Roots: pool, Intermediates: inter, CurrentTime: e.clock.Now()}); err != nil {
		t.Fatalf("served leaf does not verify against the CA: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "other.example", Roots: pool, Intermediates: inter, CurrentTime: e.clock.Now()}); err == nil {
		t.Fatal("served leaf verified for a name that is not configured")
	}
	if leaf.NotAfter.Sub(e.clock.Now()) > localca.DefaultLeafLifetime+time.Minute {
		t.Fatalf("leaf lifetime %s, want about %s", leaf.NotAfter.Sub(e.clock.Now()), localca.DefaultLeafLifetime)
	}
}

// TestOpen_ExportRefusals: in export mode, without a passphrase source, an
// export path, or with a path the server must not write, the CA is not created
// (no row, no file) and the error names what to set (ADR-126 2.14).
func TestOpen_ExportRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, e *env, cfgPath *string, passFile *string)
		want  string
	}{
		{"no passphrase source", func(t *testing.T, e *env, _ *string, _ *string) { t.Setenv(PassphraseEnv, "") }, "no root-key passphrase"},
		{"no export path", func(t *testing.T, e *env, p *string, _ *string) { *p = "" }, "root_key_export_path is empty"},
		{"relative export path", func(t *testing.T, e *env, p *string, _ *string) { *p = "usb/root.key" }, "absolute path"},
		{"export path inside the data directory", func(t *testing.T, e *env, p *string, _ *string) { *p = filepath.Join(e.data, "keys", "root.key") }, "inside the server's data directory"},
		{"export file already exists", func(t *testing.T, e *env, p *string, _ *string) {
			if err := os.WriteFile(*p, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "already exists"},
		{"passphrase too short", func(t *testing.T, e *env, _ *string, _ *string) { t.Setenv(PassphraseEnv, "short") }, "at least"},
		{"passphrase file readable by others", func(t *testing.T, e *env, _ *string, f *string) {
			t.Setenv(PassphraseEnv, "")
			*f = filepath.Join(t.TempDir(), "pass")
			if err := os.WriteFile(*f, []byte(testPassphrase), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(*f, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "too open"},
		{"both env and file", func(t *testing.T, e *env, _ *string, f *string) {
			*f = filepath.Join(t.TempDir(), "pass")
			if err := os.WriteFile(*f, []byte(testPassphrase), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "set exactly one"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			cfg, _ := testCfg(t)
			p := &cfg.Server.Certificates.PrivateCA.RootKeyExportPath
			c.setup(t, e, p, &cfg.Server.Certificates.PrivateCA.RootKeyPassphraseFile)
			pre, _ := os.ReadFile(*p)
			_, err := Open(context.Background(), cfg, e.deps())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Open error = %v, want it to contain %q", err, c.want)
			}
			if !strings.Contains(err.Error(), "root_key: discard") || !strings.Contains(err.Error(), PassphraseEnv) {
				t.Fatalf("the refusal must say what to set: %v", err)
			}
			if r, _ := e.store.Load(context.Background(), ActiveID); r != nil {
				t.Fatal("a CA row was created despite the refusal")
			}
			if len(e.audit.created)+len(e.audit.issued) != 0 {
				t.Fatal("events were audited for a CA that was not created")
			}
			if *p != "" && filepath.IsAbs(*p) {
				got, _ := os.ReadFile(*p)
				if string(got) != string(pre) {
					t.Fatal("the export path was written or changed despite the refusal")
				}
			}
		})
	}
}

// TestOpen_DiscardKeepsNoRootKey: root_key: discard needs no passphrase and
// writes no export file anywhere.
func TestOpen_DiscardKeepsNoRootKey(t *testing.T) {
	e := newEnv(t)
	t.Setenv(PassphraseEnv, "")
	cfg, export := testCfg(t)
	cfg.Server.Certificates.PrivateCA.RootKey = "discard"
	cfg.Server.Certificates.PrivateCA.RootKeyExportPath = ""
	o, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(export); err == nil {
		t.Fatal("discard wrote an export file")
	}
	if o.Status.RootKeyMode != "discard" || o.Status.RootKeyExportPath != "" {
		t.Fatalf("status %+v", o.Status)
	}
}

// TestOpen_NoSealerRefused: storage encryption off means no DEK to seal the
// issuer key under: refused before anything is created.
func TestOpen_NoSealerRefused(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	d := e.deps()
	d.Sealer = nil
	if _, err := Open(context.Background(), cfg, d); err == nil || !strings.Contains(err.Error(), "storage encryption is off") {
		t.Fatalf("err = %v", err)
	}
	if r, _ := e.store.Load(context.Background(), ActiveID); r != nil {
		t.Fatal("row created without a sealer")
	}
}

// TestOpen_UndecryptableRowFailsClosed: a CA row whose issuer key does not
// open (another DEK, a changed ciphertext, certificates swapped beside it, an
// unreadable row) refuses the start; nothing is served and no new CA replaces it.
func TestOpen_UndecryptableRowFailsClosed(t *testing.T) {
	tamper := map[string]func(e *env, r *Record){
		"another DEK":                func(e *env, _ *Record) { e.sealer = newSealer(t) },
		"ciphertext changed":         func(_ *env, r *Record) { r.IssuerKeySealed[len(r.IssuerKeySealed)-1] ^= 1 },
		"issuer cert swapped":        func(_ *env, r *Record) { r.IssuerCertDER = append([]byte(nil), r.RootCertDER...) },
		"key sealed for another row": func(e *env, r *Record) { r.IssuerKeySealed = sealedFor(t, e, "other", r) },
	}
	for name, f := range tamper {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			cfg, _ := testCfg(t)
			o1, err := Open(context.Background(), cfg, e.deps())
			if err != nil {
				t.Fatal(err)
			}
			r := e.store.rows[ActiveID]
			f(e, r)
			issuedBefore := len(e.audit.issued)
			_, err = Open(context.Background(), cfg, e.deps())
			if err == nil {
				t.Fatal("Open accepted a CA row it should not be able to use")
			}
			if len(e.audit.issued) != issuedBefore {
				t.Fatal("a leaf was issued from an unusable CA")
			}
			if got := e.store.rows[ActiveID]; localca.Fingerprint(got.RootCertDER) != o1.Status.RootFingerprint && name != "issuer cert swapped" {
				t.Fatal("the stored CA was replaced")
			}
		})
	}

	t.Run("row unreadable", func(t *testing.T) {
		e := newEnv(t)
		cfg, export := testCfg(t)
		e.store.failGet = os.ErrPermission
		if _, err := Open(context.Background(), cfg, e.deps()); err == nil || !strings.Contains(err.Error(), "could not be read") {
			t.Fatalf("err = %v", err)
		}
		if _, err := os.Stat(export); err == nil {
			t.Fatal("an unreadable row must not lead to creating a second CA")
		}
	})
}

// sealedFor re-seals the record's issuer key bound to another id, to model a
// sealed key copied between rows.
func sealedFor(t *testing.T, e *env, id string, r *Record) []byte {
	t.Helper()
	other := *r
	other.ID = id
	pt, err := e.sealer.Open(r.IssuerKeySealed, aad(&Record{ID: ActiveID, RootCertDER: r.RootCertDER, IssuerCertDER: r.IssuerCertDER}))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := e.sealer.Seal(pt, aad(&other))
	return out
}

// TestOpen_NamesOutsideTheCARefused: a name added to the config after the CA
// was created is outside its constraints: refused, the CA is not replaced.
func TestOpen_NamesOutsideTheCARefused(t *testing.T) {
	e := newEnv(t)
	mustOpen(t, e, "keyorix.lab.example")
	cfg, _ := testCfg(t, "keyorix.lab.example", "new.lab.example")
	_, err := Open(context.Background(), cfg, e.deps())
	if err == nil || !strings.Contains(err.Error(), "no longer match") {
		t.Fatalf("err = %v", err)
	}
}

// TestOpen_CACreatedAuditFailure: when tls.ca_created cannot be written the CA
// is not used; the row stays marked unaudited, and the next start writes the
// record before it serves (at least once), without creating a second CA.
func TestOpen_CACreatedAuditFailure(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	e.audit.failCA = true
	if _, err := Open(context.Background(), cfg, e.deps()); err == nil || !strings.Contains(err.Error(), "tls.ca_created") {
		t.Fatalf("err = %v", err)
	}
	if len(e.audit.issued) != 0 {
		t.Fatal("a leaf was issued although the CA's creation is not audited")
	}
	r, _ := e.store.Load(context.Background(), ActiveID)
	if r == nil || r.CreatedAudited {
		t.Fatalf("row %+v: want present and not audited", r)
	}
	e.audit.failCA = false
	t.Setenv(PassphraseEnv, "")
	o, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	if o.Created || len(e.audit.created) != 1 || o.Status.RootFingerprint != localca.Fingerprint(r.RootCertDER) {
		t.Fatalf("second start: created=%v ca_created=%d", o.Created, len(e.audit.created))
	}
}

// TestOpen_ConcurrentStartsCreateOneCA: several starts at once against one
// store create exactly one CA and all serve leaves from it.
func TestOpen_ConcurrentStartsCreateOneCA(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	var wg sync.WaitGroup
	fps := make([]string, 8)
	errs := make([]error, 8)
	for i := range fps {
		wg.Go(func() {
			o, err := Open(context.Background(), cfg, e.deps())
			errs[i] = err
			if err == nil {
				fps[i] = o.Status.RootFingerprint
			}
		})
	}
	wg.Wait()
	for i := range fps {
		if errs[i] != nil {
			t.Fatalf("start %d: %v", i, errs[i])
		}
		if fps[i] != fps[0] {
			t.Fatalf("two CAs in use: %s and %s", fps[0], fps[i])
		}
	}
	if len(e.audit.created) != 1 || len(e.store.rows) != 1 {
		t.Fatalf("ca_created=%d rows=%d, want 1 and 1", len(e.audit.created), len(e.store.rows))
	}
}

// lostAckStore commits the insert but reports an error, like a lost commit
// acknowledgement on PostgreSQL.
type lostAckStore struct{ *memStore }

func (s lostAckStore) InsertIfAbsent(ctx context.Context, r *Record) error {
	_ = s.memStore.InsertIfAbsent(ctx, r)
	return os.ErrDeadlineExceeded
}

// TestOpen_InsertErrorKeepsTheExport (review finding 1): once the insert was
// attempted the row may exist, and the export is then the only copy of its
// root key: an insert error keeps the file, and the next start uses the row.
func TestOpen_InsertErrorKeepsTheExport(t *testing.T) {
	e := newEnv(t)
	cfg, export := testCfg(t)
	d := e.deps()
	d.Store = lostAckStore{e.store}
	_, err := Open(context.Background(), cfg, d)
	if err == nil || !strings.Contains(err.Error(), "is kept") {
		t.Fatalf("err = %v, want the insert error saying the export is kept", err)
	}
	if _, err := os.Stat(export); err != nil {
		t.Fatalf("the export of a possibly committed CA was deleted: %v", err)
	}
	t.Setenv(PassphraseEnv, "")
	o, err := Open(context.Background(), cfg, e.deps())
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(export)
	if err := localca.VerifyRootKeyExport(blob, []byte(testPassphrase), o.RootDER); err != nil {
		t.Fatalf("the kept export is not the stored CA's root key: %v", err)
	}
}

// TestOpen_TamperedUnauditedRowIsNotAudited (review finding 5): a row is
// verified before tls.ca_created is written for it.
func TestOpen_TamperedUnauditedRowIsNotAudited(t *testing.T) {
	e := newEnv(t)
	cfg, _ := testCfg(t)
	e.audit.failCA = true
	if _, err := Open(context.Background(), cfg, e.deps()); err == nil {
		t.Fatal("want the ca_created failure")
	}
	e.audit.failCA = false
	r := e.store.rows[ActiveID]
	r.IssuerKeySealed[len(r.IssuerKeySealed)-1] ^= 1
	if _, err := Open(context.Background(), cfg, e.deps()); err == nil {
		t.Fatal("tampered row accepted")
	}
	if len(e.audit.created) != 0 || e.store.rows[ActiveID].CreatedAudited {
		t.Fatal("tls.ca_created was recorded for a row that does not verify")
	}
}

// TestCheckExportPath_SymlinkIntoDataDir (review finding 7): a media path that
// is a symlink into a data directory is refused; / is not a data directory.
func TestCheckExportPath_SymlinkIntoDataDir(t *testing.T) {
	data := t.TempDir()
	link := filepath.Join(t.TempDir(), "media")
	if err := os.Symlink(data, link); err != nil {
		t.Fatal(err)
	}
	if err := checkExportPath(filepath.Join(link, "root.key"), []string{data}); err == nil || !strings.Contains(err.Error(), "data directory") {
		t.Fatalf("err = %v, want the data-directory refusal", err)
	}
	if err := checkExportPath(filepath.Join(t.TempDir(), "root.key"), []string{"/"}); err != nil {
		t.Fatalf("/ as a data directory must not refuse every path: %v", err)
	}
}
