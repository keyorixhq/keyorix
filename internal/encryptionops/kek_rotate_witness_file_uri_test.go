// kek_rotate_witness_file_uri_test.go — AUDIT-RESTART-UNFINISHED-1 item 4
// (#6165): storage.database.path given as a "file:" URI with a query. The
// server resolves it with sqlitepath.DatabaseFile and keeps the host witness
// beside the real database file; rotate-kek must mirror the re-signed mark to
// that same file, never to a name derived from the raw URI.
package encryptionops

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

func TestRotateKEK_HostWitness_FileURIDatabasePath(t *testing.T) {
	dir := chdirTemp(t)
	cfg, _, _ := kekFixture(t)
	realFile := filepath.Join(dir, "audit db.sqlite")
	cfg.Storage.Database.Path = "file:" + strings.ReplaceAll(realFile, " ", "%20") + "?_pragma=busy_timeout(5000)"
	witness := auditverify.WitnessPath(realFile)
	rawWitness := auditverify.WitnessPath(cfg.Storage.Database.Path)
	if rawWitness == witness {
		t.Fatal("fixture: the raw URI must derive a different witness name than the real file")
	}

	// The server's state before the rotation, its witness where the server
	// keeps it (wireAuditHighWaterWitness resolves the path the same way).
	before := startAuditServer(t, cfg, &cfg.Storage.Encryption, testBaselinePassphrase)
	before.c.SetAuditHighWaterWitnessPath(witness)
	before.logEvents(6, 0)
	if _, _, err := before.c.WriteAuditCheckpoint(context.Background()); err != nil {
		t.Fatalf("WriteAuditCheckpoint: %v", err)
	}
	if _, err := os.Stat(realFile); err != nil {
		t.Fatalf("fixture: the database must live at the resolved file %s: %v", realFile, err)
	}
	oldVersion := witnessKeyVersion(t, witness)

	setNewPassphraseEnv(t, testNewPassphrase)
	if out, err := captureOutput(t, func() error {
		return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc())
	}); err != nil {
		t.Fatalf("RotateKEKWithConfig: %v\n%s", err, out)
	}
	newKey := startAuditServer(t, cfg, &cfg.Storage.Encryption, testNewPassphrase).key

	if v := witnessKeyVersion(t, witness); v == oldVersion {
		t.Errorf("after rotate-kek the witness beside %s still claims the old key version %q", realFile, v)
	}
	if _, err := os.Stat(rawWitness); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("rotate-kek wrote a witness at %s, derived from the raw URI (err %v)", rawWitness, err)
	}
	resolved := *cfg
	resolved.Storage.Database.Path = realFile
	if r := witnessVerify(t, &resolved, witness, newKey); r.Verdict != auditverify.VerdictValid {
		t.Fatalf("verdict %s, want VALID with the new key alone: %s", r.Verdict, r.Reason)
	}
}
