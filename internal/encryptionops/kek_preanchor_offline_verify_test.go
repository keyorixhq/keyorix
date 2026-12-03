// kek_preanchor_offline_verify_test.go — RECOVERY-GAPS-NOV-1 item 1 (RUNBOOKS-1
// gap 5): what the offline verifier says about a checkpoint exported BEFORE
// rotate-kek, once the rotation has run. Pins the three rows of the table in
// docs/operator/key-rotation-runbook.md ("Older checkpoints and the key you
// verify with"), which were reproduced by hand with the native binary:
//
//	old key alone                     -> BROKEN, exit 1, reason names both key versions (#4922)
//	new key                           -> VALID, pre-rotation anchor unauthenticated
//	new key + previous key            -> VALID, anchor authenticated, old-key signature checked
//
// Driven through the real RotateKEKWithConfig and the auditverify.Verify call
// `admin verify-audit` makes (server/admin/audit_verify.go), on SQLite. The
// anchor is built the way `admin audit export-checkpoint` builds it.
package encryptionops

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
)

// exportAnchor mirrors runExportCheckpoint (server/admin/audit_export_checkpoint.go).
func (s *auditServer) exportAnchor() *auditverify.ExternalAnchorBundle {
	s.t.Helper()
	cp, err := s.st.LatestAuditCheckpoint(context.Background())
	if err != nil || cp == nil {
		s.t.Fatalf("LatestAuditCheckpoint: cp=%v err=%v", cp, err)
	}
	return &auditverify.ExternalAnchorBundle{
		ChainedEvents:  cp.ChainedEvents,
		HeadID:         uint64(cp.HeadID),
		HeadHash:       cp.HeadHash,
		KeyVersion:     cp.KeyVersion,
		Signature:      cp.Signature,
		AnchorToken:    cp.AnchorToken,
		AnchorProvider: cp.AnchorProvider,
	}
}

func offlineVerify(t *testing.T, cfg *config.Config, anchor *auditverify.ExternalAnchorBundle, key []byte, previous ...[]byte) *auditverify.Result {
	t.Helper()
	db, err := auditverify.OpenSQLiteReadOnly(cfg.Storage.Database.Path)
	if err != nil {
		t.Fatalf("OpenSQLiteReadOnly: %v", err)
	}
	defer func() { _ = db.Close() }()
	res, err := auditverify.Verify(context.Background(), db, auditverify.Options{
		CheckpointKey: key, PreviousCheckpointKeys: previous, ExternalAnchor: anchor,
	})
	if err != nil {
		t.Fatalf("auditverify.Verify: %v", err)
	}
	return res
}

func TestRotateKEK_PreRotationCheckpoint_OfflineVerify(t *testing.T) {
	chdirTemp(t)
	cfg, _, _ := kekFixture(t)

	before := startAuditServer(t, cfg, &cfg.Storage.Encryption, testBaselinePassphrase)
	before.logEvents(6, 0)
	if _, _, err := before.c.WriteAuditCheckpoint(context.Background()); err != nil {
		t.Fatalf("WriteAuditCheckpoint: %v", err)
	}
	before.assertValid(cfg, "before rotate-kek")
	anchor := before.exportAnchor()
	oldKey := before.key

	// Control: before the rotation the pre-rotation anchor authenticates under the old key.
	if r := offlineVerify(t, cfg, anchor, oldKey); r.Verdict != auditverify.VerdictValid || !r.ExternalAnchor.Authenticated {
		t.Fatalf("control: before rotate-kek the anchor must verify and authenticate under the old key: %s %q", r.Verdict, r.Reason)
	}

	setNewPassphraseEnv(t, testNewPassphrase)
	if out, err := captureOutput(t, func() error {
		return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc())
	}); err != nil {
		t.Fatalf("RotateKEKWithConfig: %v\n%s", err, out)
	}
	after := startAuditServer(t, cfg, &cfg.Storage.Encryption, testNewPassphrase)
	newKey := after.key
	if string(newKey) == string(oldKey) {
		t.Fatal("fixture: rotate-kek did not change the audit checkpoint key")
	}

	t.Run("old key alone reads BROKEN (key mismatch)", func(t *testing.T) {
		r := offlineVerify(t, cfg, anchor, oldKey)
		if r.Verdict != auditverify.VerdictBroken || r.ExitCode() != 1 {
			t.Fatalf("verdict %s exit %d, want BROKEN exit 1: %s", r.Verdict, r.ExitCode(), r.Reason)
		}
		// #4922: the reason names the stale key's version (the pre-rotation
		// anchor's) and says what to do, not tampering.
		want := fmt.Sprintf("supplied checkpoint key is version %q, the instance signed with ", anchor.KeyVersion)
		hint := "re-export the key after every rotate-kek, or pass the earlier one with --previous-checkpoint-key-file"
		if !strings.Contains(r.Reason, want) || !strings.Contains(r.Reason, hint) || strings.Contains(r.Reason, "tampered") {
			t.Errorf("the reason must name the key mismatch the runbook quotes (%q ... %q): %q", want, hint, r.Reason)
		}
	})

	t.Run("new key reads VALID, pre-rotation anchor unauthenticated", func(t *testing.T) {
		r := offlineVerify(t, cfg, anchor, newKey)
		if r.Verdict != auditverify.VerdictValid {
			t.Fatalf("verdict %s, want VALID: %s", r.Verdict, r.Reason)
		}
		if r.ExternalAnchor.Authenticated {
			t.Error("an anchor signed under the old key must not authenticate under the new key alone")
		}
		if !strings.Contains(strings.Join(r.NotProven, "\n"), "could not be authenticated") {
			t.Errorf("the report must say the anchor is not authenticated: %q", r.NotProven)
		}
	})

	t.Run("new key plus previous key authenticates the anchor", func(t *testing.T) {
		r := offlineVerify(t, cfg, anchor, newKey, oldKey)
		if r.Verdict != auditverify.VerdictValid {
			t.Fatalf("verdict %s, want VALID: %s", r.Verdict, r.Reason)
		}
		if !r.ExternalAnchor.Authenticated {
			t.Error("with the previous key supplied the pre-rotation anchor must authenticate")
		}
		if kt := r.KeyTransition; !kt.Present || kt.OldKeyVerified < 1 {
			t.Errorf("the key transition's old-key signature must be checked: %+v", kt)
		}
	})
}
