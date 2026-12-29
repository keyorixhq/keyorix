// kek_rotate_witness_resume_test.go — AUDIT-KEK-WITNESS-1 item 1 (#6114): the
// completion mirrors the re-signed high-water mark into the host witness best
// effort, after its compare-and-set. When that write is lost (it failed, or the
// process died between the two), the mark already carries the new key and the
// completion has nothing left to re-sign, so the witness stayed under the old
// key and `verify-audit --checkpoint-key-file <new key>` read INDETERMINATE for
// good. The server's start (server/wire_audit.go, once the witness path is
// wired) and the command itself now mirror the mark again.
package encryptionops

import (
	"context"
	"os"
	"testing"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

func TestRotateKEK_LostWitnessWriteIsMirroredAtNextStart(t *testing.T) {
	chdirTemp(t)
	cfg, _, _ := kekFixture(t)
	witness := auditverify.WitnessPath(cfg.Storage.Database.Path)

	before := startAuditServer(t, cfg, &cfg.Storage.Encryption, testBaselinePassphrase)
	before.c.SetAuditHighWaterWitnessPath(witness)
	before.logEvents(6, 0)
	if _, _, err := before.c.WriteAuditCheckpoint(context.Background()); err != nil {
		t.Fatalf("WriteAuditCheckpoint: %v", err)
	}
	oldKey := before.key
	oldWitness, err := os.ReadFile(witness) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	oldVersion := witnessKeyVersion(t, witness)

	setNewPassphraseEnv(t, testNewPassphrase)
	if out, err := captureOutput(t, func() error {
		return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc())
	}); err != nil {
		t.Fatalf("RotateKEKWithConfig: %v\n%s", err, out)
	}

	// The witness a lost post-commit write leaves: the pre-rotation file.
	if err := os.WriteFile(witness, oldWitness, 0o600); err != nil {
		t.Fatal(err)
	}
	after := startAuditServer(t, cfg, &cfg.Storage.Encryption, testNewPassphrase)
	if r := witnessVerify(t, cfg, witness, after.key); r.Verdict != auditverify.VerdictIndeterminate {
		t.Fatalf("precondition: an old-key witness must read INDETERMINATE under the new key alone, got %s: %s", r.Verdict, r.Reason)
	}

	// What server/wire_audit.go does at start once the witness path is set.
	after.c.SetAuditHighWaterWitnessPath(witness)
	did, err := after.c.MirrorAuditWitnessAfterKeyChange(context.Background())
	if err != nil || !did {
		t.Fatalf("MirrorAuditWitnessAfterKeyChange: did=%v err=%v, want the witness rewritten", did, err)
	}
	if v := witnessKeyVersion(t, witness); v == oldVersion {
		t.Fatalf("the witness still claims the old key version %q after the start", v)
	}
	if r := witnessVerify(t, cfg, witness, after.key); r.Verdict != auditverify.VerdictValid {
		t.Fatalf("verdict %s, want VALID with the new key alone (key-rotation-runbook.md section 5): %s", r.Verdict, r.Reason)
	}
	if r := witnessVerify(t, cfg, witness, after.key, oldKey); r.Verdict != auditverify.VerdictValid {
		t.Fatalf("verdict %s, want VALID with both keys: %s", r.Verdict, r.Reason)
	}

	// Idempotent: a second start finds the witness under the new key.
	if did, err := after.c.MirrorAuditWitnessAfterKeyChange(context.Background()); err != nil || did {
		t.Fatalf("second start: did=%v err=%v, want a no-op", did, err)
	}
}
