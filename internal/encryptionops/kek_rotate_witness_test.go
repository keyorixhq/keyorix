// kek_rotate_witness_test.go — KEYS-ROTATE-REAL-BOOT-1 item 2 (#6114): on
// SQLite the server keeps the host high-water witness beside the database.
// rotate-kek re-signs the high-water mark under the new checkpoint key; it must
// mirror that mark into the witness file too, or `verify-audit` with the new
// key alone cannot authenticate the witness and reads INDETERMINATE
// (docs/operator/key-rotation-runbook.md section 5 says VALID). A witness
// altered after the rotation still reads INDETERMINATE.
//
// Driven through the real RotateKEKWithConfig and the auditverify.Verify call
// `admin verify-audit` makes, with the witness path it passes on SQLite.
package encryptionops

import (
	"context"
	"os"
	"testing"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
)

func witnessVerify(t *testing.T, cfg *config.Config, witness string, key []byte, previous ...[]byte) *auditverify.Result {
	t.Helper()
	db, err := auditverify.OpenSQLiteReadOnly(cfg.Storage.Database.Path)
	if err != nil {
		t.Fatalf("OpenSQLiteReadOnly: %v", err)
	}
	defer func() { _ = db.Close() }()
	res, err := auditverify.Verify(context.Background(), db, auditverify.Options{
		CheckpointKey: key, PreviousCheckpointKeys: previous, WitnessPath: witness,
	})
	if err != nil {
		t.Fatalf("auditverify.Verify: %v", err)
	}
	return res
}

func witnessKeyVersion(t *testing.T, path string) string {
	t.Helper()
	cp, _, found, err := auditverify.ReadWitness(path)
	if err != nil || !found {
		t.Fatalf("read witness %s: found=%v err=%v", path, found, err)
	}
	return cp.KeyVersion
}

func TestRotateKEK_HostWitnessVerifiesUnderNewKeyAlone(t *testing.T) {
	chdirTemp(t)
	cfg, _, _ := kekFixture(t)
	witness := auditverify.WitnessPath(cfg.Storage.Database.Path)

	// The server's state before the rotation: a checkpoint mirrored to the
	// witness, as wireAuditHighWaterWitness wires it on SQLite.
	before := startAuditServer(t, cfg, &cfg.Storage.Encryption, testBaselinePassphrase)
	before.c.SetAuditHighWaterWitnessPath(witness)
	before.logEvents(6, 0)
	if _, _, err := before.c.WriteAuditCheckpoint(context.Background()); err != nil {
		t.Fatalf("WriteAuditCheckpoint: %v", err)
	}
	oldKey := before.key
	oldVersion := witnessKeyVersion(t, witness)
	if r := witnessVerify(t, cfg, witness, oldKey); r.Verdict != auditverify.VerdictValid {
		t.Fatalf("control: before rotate-kek the witness must verify under the old key: %s %q", r.Verdict, r.Reason)
	}

	setNewPassphraseEnv(t, testNewPassphrase)
	if out, err := captureOutput(t, func() error {
		return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc())
	}); err != nil {
		t.Fatalf("RotateKEKWithConfig: %v\n%s", err, out)
	}
	newKey := startAuditServer(t, cfg, &cfg.Storage.Encryption, testNewPassphrase).key
	if string(newKey) == string(oldKey) {
		t.Fatal("fixture: rotate-kek did not change the audit checkpoint key")
	}

	if v := witnessKeyVersion(t, witness); v == oldVersion {
		t.Errorf("after rotate-kek the host witness still claims the old key version %q (#6114)", v)
	}
	t.Run("new key alone reads VALID", func(t *testing.T) {
		if r := witnessVerify(t, cfg, witness, newKey); r.Verdict != auditverify.VerdictValid {
			t.Fatalf("verdict %s exit %d, want VALID with the new key alone (key-rotation-runbook.md section 5): %s", r.Verdict, r.ExitCode(), r.Reason)
		}
	})
	t.Run("new key plus previous key reads VALID", func(t *testing.T) {
		if r := witnessVerify(t, cfg, witness, newKey, oldKey); r.Verdict != auditverify.VerdictValid {
			t.Fatalf("verdict %s, want VALID: %s", r.Verdict, r.Reason)
		}
	})
	t.Run("altered witness stays INDETERMINATE", func(t *testing.T) {
		b, err := os.ReadFile(witness) // #nosec G304 -- test temp dir
		if err != nil {
			t.Fatal(err)
		}
		// Flip the last character of the signature.
		i := len(b) - 1
		for i > 0 && (b[i] == '\n' || b[i] == ' ') {
			i--
		}
		if b[i] == '0' {
			b[i] = '1'
		} else {
			b[i] = '0'
		}
		if err := os.WriteFile(witness, b, 0o600); err != nil {
			t.Fatal(err)
		}
		r := witnessVerify(t, cfg, witness, newKey, oldKey)
		if r.Verdict != auditverify.VerdictIndeterminate {
			t.Fatalf("verdict %s, want INDETERMINATE for a witness altered after the rotation: %s", r.Verdict, r.Reason)
		}
	})
}
