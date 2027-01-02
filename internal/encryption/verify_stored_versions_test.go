package encryption

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// storedVersionsFixture is a database of healthy secret versions: five under
// AAD and one legacy row encrypted before AAD existed.
type storedVersionsFixture struct {
	verify   *verifyFixture
	legacyID uint
	nodeID   uint
}

func newStoredVersionsFixture(t *testing.T) *storedVersionsFixture {
	t.Helper()
	f := newVerifyFixture(t)
	var v models.SecretVersion
	if err := f.db.First(&v, f.versionIDs[0]).Error; err != nil {
		t.Fatal(err)
	}
	legacy := seedLegacySecretVersion(t, f.db, f.svc, v.SecretNodeID, 6, "value-legacy")
	return &storedVersionsFixture{verify: f, legacyID: legacy, nodeID: v.SecretNodeID}
}

func (f *storedVersionsFixture) run(t *testing.T, maxListed int) SecretVersionsReport {
	t.Helper()
	rep, err := f.verify.svc.VerifyStoredSecretVersions(context.Background(), f.verify.db, maxListed)
	if err != nil {
		t.Fatalf("VerifyStoredSecretVersions: %v", err)
	}
	return rep
}

func (f *storedVersionsFixture) set(t *testing.T, id uint, col string, val any) {
	t.Helper()
	if err := f.verify.db.Model(&models.SecretVersion{}).Where("id = ?", id).Update(col, val).Error; err != nil {
		t.Fatal(err)
	}
}

// A healthy database, a legacy no-AAD row included, raises no failure.
func TestVerifyStoredSecretVersions_HealthyDatabasePasses(t *testing.T) {
	f := newStoredVersionsFixture(t)
	rep := f.run(t, 10)
	if rep.Rows != 6 || rep.Decrypted != 6 || rep.Failed != 0 || len(rep.Failures) != 0 {
		t.Fatalf("healthy database: %+v, want 6 rows, 6 decrypted, no failures", rep)
	}
}

// Every way a row can fail is reported by id with its own reason, the pass
// reads on past each failure, and the healthy rows still count as decrypted.
func TestVerifyStoredSecretVersions_ReportsEveryFailingID(t *testing.T) {
	f := newStoredVersionsFixture(t)
	ids := f.verify.versionIDs
	db := f.verify.db

	var v1, v2 models.SecretVersion
	db.First(&v1, ids[0])
	db.First(&v2, ids[1])

	flipped := flipCiphertextBit(t, v1.EncryptedValue)
	f.set(t, ids[0], "encrypted_value", flipped)           // a bit flip in the ciphertext
	f.set(t, ids[1], "encrypted_value", v1.EncryptedValue) // version 1's value transplanted into version 2
	f.set(t, ids[2], "encryption_metadata", models.JSON(`{"algorithm":`))
	f.set(t, ids[3], "encryption_metadata", models.JSON(`{}`))
	f.set(t, ids[4], "encrypted_value", []byte("value-5 stored as plaintext"))

	orphan := &models.SecretVersion{SecretNodeID: f.nodeID + 100, VersionNumber: 1,
		EncryptedValue: v2.EncryptedValue, EncryptionMetadata: v2.EncryptionMetadata}
	if err := db.Create(orphan).Error; err != nil {
		t.Fatal(err)
	}

	rep := f.run(t, 10)
	want := map[uint]string{
		ids[0]:    ReasonDoesNotDecrypt,
		ids[1]:    ReasonDoesNotDecrypt,
		ids[2]:    ReasonBadMetadata,
		ids[3]:    ReasonPlaintext,
		ids[4]:    ReasonNotAnEnvelope,
		orphan.ID: ReasonNoNode,
	}
	if rep.Rows != 7 || rep.Decrypted != 1 || rep.Failed != len(want) {
		t.Fatalf("report %+v, want 7 rows, 1 decrypted (the legacy row), %d failed", rep, len(want))
	}
	for _, fl := range rep.Failures {
		if want[fl.ID] != fl.Reason {
			t.Errorf("row %d: reason %q, want %q", fl.ID, fl.Reason, want[fl.ID])
		}
		delete(want, fl.ID)
	}
	if len(want) != 0 {
		t.Errorf("failing rows not reported: %v", want)
	}
}

// flipCiphertextBit returns the envelope with one bit of its ciphertext
// (data) flipped, everything else as it was.
func flipCiphertextBit(t *testing.T, env []byte) []byte {
	t.Helper()
	ed, err := DeserializeEncryptedData(env)
	if err != nil {
		t.Fatal(err)
	}
	ed.Data[len(ed.Data)/2] ^= 0x01
	out, err := SerializeEncryptedData(ed)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// What the pass does not claim: envelope fields that decryption neither
// authenticates nor needs (the encrypted_at timestamp, the key_version label)
// can change without a failure. A read of that value is unaffected too.
func TestVerifyStoredSecretVersions_UnauthenticatedEnvelopeFieldIsNotAFailure(t *testing.T) {
	f := newStoredVersionsFixture(t)
	id := f.verify.versionIDs[0]
	var v models.SecretVersion
	f.verify.db.First(&v, id)
	ed, err := DeserializeEncryptedData(v.EncryptedValue)
	if err != nil {
		t.Fatal(err)
	}
	ed.Metadata.EncryptedAt = ed.Metadata.EncryptedAt.Add(1)
	changed, err := SerializeEncryptedData(ed)
	if err != nil {
		t.Fatal(err)
	}
	f.set(t, id, "encrypted_value", changed)
	if rep := f.run(t, 10); rep.Failed != 0 {
		t.Fatalf("report %+v: a changed encrypted_at does not stop the value decrypting", rep)
	}
	if _, err := f.verify.svc.DecryptSecretWithAAD(changed, SecretAAD(v.SecretNodeID, 4, v.VersionNumber)); err != nil {
		t.Fatalf("the read path refuses it too (%v); the pass must then report it", err)
	}
}

// The listed ids are capped; the count is not.
func TestVerifyStoredSecretVersions_CapsTheListNotTheCount(t *testing.T) {
	f := newStoredVersionsFixture(t)
	for _, id := range f.verify.versionIDs {
		f.set(t, id, "encryption_metadata", models.JSON(`{"x":1}`))
	}
	rep := f.run(t, 2)
	if rep.Failed != 5 || len(rep.Failures) != 2 || rep.Failures[0].ID != f.verify.versionIDs[0] {
		t.Fatalf("report %+v, want 5 failed with the first 2 listed in id order", rep)
	}
}

// The report holds ids and fixed reasons only: no plaintext, no ciphertext,
// no byte of damaged metadata.
func TestVerifyStoredSecretVersions_ReportHoldsNoValues(t *testing.T) {
	f := newStoredVersionsFixture(t)
	ids := f.verify.versionIDs
	f.set(t, ids[0], "encryption_metadata", models.JSON(`{"algorithm":"SECRET-IN-META`))
	f.set(t, ids[1], "encrypted_value", []byte("PLAINTEXT-SECRET"))
	f.set(t, ids[2], "encryption_metadata", models.JSON(`{}`))
	var v models.SecretVersion
	f.verify.db.First(&v, ids[3])

	rep := f.run(t, 10)
	out := fmt.Sprintf("%+v %#v", rep, rep)
	for _, leak := range []string{"SECRET-IN-META", "PLAINTEXT-SECRET", "value-", string(v.EncryptedValue[:16])} {
		if strings.Contains(out, leak) {
			t.Errorf("report contains %q: %s", leak, out)
		}
	}
	if rep.Failed != 3 {
		t.Fatalf("report %+v, want 3 failed", rep)
	}
}

// The pass never writes: every encrypted column is byte-identical afterwards,
// including on a database with failing rows.
func TestVerifyStoredSecretVersions_WritesNothing(t *testing.T) {
	f := newStoredVersionsFixture(t)
	f.set(t, f.verify.versionIDs[0], "encryption_metadata", models.JSON(`{}`))
	before := f.verify.read(t)
	var count int64
	f.verify.db.Model(&models.SecretVersion{}).Count(&count)
	f.run(t, 10)
	after := f.verify.read(t)
	for k, b := range before {
		if !bytes.Equal(b, after[k]) {
			t.Errorf("%s changed", k)
		}
	}
	var countAfter int64
	f.verify.db.Model(&models.SecretVersion{}).Count(&countAfter)
	if count != countAfter {
		t.Errorf("row count %d -> %d", count, countAfter)
	}
}

// A wrong DEK fails every encrypted row instead of reporting them healthy.
func TestVerifyStoredSecretVersions_WrongKeyFailsEveryRow(t *testing.T) {
	f := newStoredVersionsFixture(t)
	other, _ := newTestService(t, "another-passphrase")
	defer other.Shutdown()
	rep, err := other.VerifyStoredSecretVersions(context.Background(), f.verify.db, 10)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Decrypted != 0 || rep.Failed != 6 {
		t.Fatalf("wrong key: %+v, want all 6 failed", rep)
	}
}

func TestClassifySecretVersionMetadata(t *testing.T) {
	cases := map[string]SecretVersionMetadata{
		``:                            VersionMetadataPlaintext,
		`{}`:                          VersionMetadataPlaintext,
		`null`:                        VersionMetadataPlaintext,
		`{"algorithm":"AES-256-GCM"}`: VersionMetadataEncrypted,
		`{"algorithm":""}`:            VersionMetadataAmbiguous,
		`{"x":1}`:                     VersionMetadataAmbiguous,
		`{"algorithm":`:               VersionMetadataAmbiguous,
		`{"algorithm":7}`:             VersionMetadataAmbiguous,
		`[]`:                          VersionMetadataAmbiguous,
	}
	for in, want := range cases {
		if got := ClassifySecretVersionMetadata([]byte(in)); got != want {
			t.Errorf("%q: got %d, want %d", in, got, want)
		}
	}
}
