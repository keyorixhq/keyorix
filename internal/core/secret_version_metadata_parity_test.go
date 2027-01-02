package core

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// `admin validate --decrypt-secrets` (encryption.VerifyStoredSecretVersions)
// classifies a secret version's encryption_metadata with its own copy of
// versionMetadataStatus, because core cannot be imported from there. The two
// must agree, or the validation passes a row a read refuses (or the reverse).
func TestSecretVersionMetadata_AgreesWithTheReadPath(t *testing.T) {
	want := map[metadataStatus]encryption.SecretVersionMetadata{
		metadataPlaintext: encryption.VersionMetadataPlaintext,
		metadataEncrypted: encryption.VersionMetadataEncrypted,
		metadataAmbiguous: encryption.VersionMetadataAmbiguous,
	}
	for _, in := range []string{
		``, `{}`, `null`, ` {} `, `{ }`, `{"algorithm":"AES-256-GCM"}`,
		`{"algorithm":"AES-256-GCM","aad_version":"v1"}`, `{"algorithm":""}`,
		`{"algorithm":null}`, `{"x":1}`, `{"algorithm":`, `{"algorithm":7}`,
		`[]`, `"s"`, `0`, `{"algorithm":"a"}x`, "\x00",
	} {
		core := versionMetadataStatus(models.JSON(in))
		if got := encryption.ClassifySecretVersionMetadata([]byte(in)); got != want[core] {
			t.Errorf("%q: read path %d, validate %d", in, core, got)
		}
	}
}
