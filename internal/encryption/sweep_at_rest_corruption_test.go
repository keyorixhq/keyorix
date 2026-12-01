package encryption

// sweep_at_rest_corruption_test.go — RECOVERY-GAPS-NOV-1 item 2 (RUNBOOKS-1
// gap 3): a row that was already unreadable BEFORE the rotation (damaged at
// rest, not by the rewrite) must abort the DEK rotation with nothing
// committed. sweep_verify_test.go covers a damaged rewrite; this covers the
// first row of key-rotation-runbook.md §6.1, whose "failed to decrypt
// <table> id=<n>" and "canary ... does not decrypt under the current DEK"
// messages were only rehearsed by hand.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestRotateDEKWithSweep_RowCorruptedAtRest_CommitsNothing(t *testing.T) {
	cases := []struct {
		name    string
		corrupt func(t *testing.T, f *verifyFixture) string // returns the row label the error must name
		wantMsg string
	}{
		{
			// secret_versions is sampled by rewrapCanary, so the canary refuses
			// before the sweep writes anything.
			name: "secret_version/canary",
			corrupt: func(t *testing.T, f *verifyFixture) string {
				id := f.versionIDs[3]
				var v models.SecretVersion
				if err := f.db.First(&v, id).Error; err != nil {
					t.Fatal(err)
				}
				if err := f.db.Model(&models.SecretVersion{}).Where("id = ?", id).
					Update("encrypted_value", flipCiphertextByte(t, v.EncryptedValue)).Error; err != nil {
					t.Fatal(err)
				}
				return fmt.Sprintf("secret_versions id=%d", id)
			},
			wantMsg: "does not decrypt under the current DEK",
		},
		{
			// mfa_secrets is not sampled by the canary: the sweep has already
			// rewritten every secret version inside the transaction when it
			// reaches this row, so the rollback is what keeps them.
			name: "mfa_secret/sweep",
			corrupt: func(t *testing.T, f *verifyFixture) string {
				var m models.MFASecret
				if err := f.db.First(&m, f.mfaID).Error; err != nil {
					t.Fatal(err)
				}
				if err := f.db.Model(&models.MFASecret{}).Where("id = ?", f.mfaID).
					Update("secret_enc", flipCiphertextByte(t, m.SecretEnc)).Error; err != nil {
					t.Fatal(err)
				}
				return fmt.Sprintf("id=%d", f.mfaID)
			},
			wantMsg: "failed to decrypt",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifyFixture(t)
			label := tc.corrupt(t, f)
			f.snapshot = f.read(t) // the damaged row is part of the state that must survive unchanged
			oldDEK := captureCurrentDEK(t, f.svc)

			_, err := f.svc.RotateDEKWithSweep(f.passphrase, f.db)
			if err == nil {
				t.Fatalf("DATA LOSS: the rotation committed although %s was unreadable under the old DEK", label)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) || !strings.Contains(err.Error(), label) {
				t.Errorf("want an error naming %q with %q (key-rotation-runbook.md §6.1), got %v", label, tc.wantMsg, err)
			}

			after := f.read(t)
			for k, before := range f.snapshot {
				if !bytes.Equal(before, after[k]) {
					t.Errorf("%s was rewritten although the rotation was refused", k)
				}
			}
			var markers int64
			f.db.Model(&models.SystemMetadata{}).Where("key = ?", dekRotationPromotePendingKey).Count(&markers)
			if markers != 0 {
				t.Error("the rotation's redo marker was committed")
			}
			if _, err := os.Stat(filepath.Join(f.dir, "dek.key.pending")); !os.IsNotExist(err) {
				t.Errorf("dek.key.pending must be removed after a refused rotation (stat err %v)", err)
			}
			if !bytes.Equal(captureCurrentDEK(t, f.svc), oldDEK) {
				t.Error("the in-memory DEK changed although the rotation was refused")
			}

			fresh := NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, f.dir)
			if err := fresh.RecoverInterruptedRotation(f.db); err != nil {
				t.Fatalf("RecoverInterruptedRotation: %v", err)
			}
			if err := fresh.Initialize(f.passphrase); err != nil {
				t.Fatalf("Initialize from disk: %v", err)
			}
			defer fresh.Shutdown()
			if !bytes.Equal(captureCurrentDEK(t, fresh), oldDEK) {
				t.Fatal("the DEK on disk is not the old DEK after a refused rotation")
			}
			// Every undamaged secret version still opens under the old DEK.
			for i, id := range f.versionIDs {
				var v models.SecretVersion
				if err := f.db.First(&v, id).Error; err != nil {
					t.Fatal(err)
				}
				if strings.Contains(label, fmt.Sprintf("secret_versions id=%d", id)) {
					continue
				}
				pt, err := fresh.DecryptSecretWithAAD(v.EncryptedValue, SecretAAD(v.SecretNodeID, 4, v.VersionNumber))
				if want := fmt.Sprintf("value-%d", i+1); err != nil || string(pt) != want {
					t.Errorf("DATA LOSS: secret_versions id=%d does not decrypt under the old DEK (err %v)", id, err)
				}
			}
		})
	}
}
