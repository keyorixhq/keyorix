// verify_stored_versions.go — decrypt every stored secret version with the
// loaded DEK, on demand (DB-INTEGRITY-1 item 3, `admin validate
// --decrypt-secrets`).
//
// It extends the two existing decrypt passes rather than adding a third shape:
// it walks secret_versions with the DEK sweep's keyset pagination
// (sweepBatchSize rows per query, as verifySweptRows does) and opens each value
// with openWithLoadedDEK, the boot-time probe's decrypt (AAD when the envelope
// declares it, a legacy no-AAD row without, as DecryptSecretWithAAD does on a
// read). Unlike verifySweptRows it does not stop at the first failure: it
// reads every row and reports every failing id.
//
// A row is classified from its own encryption_metadata, as the core read path
// (decryptVersionValue) does, so damage cannot hide as "plaintext":
//
//   - encrypted metadata: the value must parse as an envelope and decrypt;
//   - the plaintext marker ({} or empty): a failure when encryption is
//     enabled, because a read refuses it then;
//   - anything else (malformed, or an object without an algorithm): a failure,
//     as a read refuses it.
//
// Reasons are fixed phrases. Neither a value, a byte of one, nor key material
// is ever put into a report: the JSON and cipher errors are not passed on,
// because a JSON syntax error quotes the offending byte.
//
// Reads only (SELECT); it never writes a row. What it does not cover: that
// the plaintext is the one that was stored (there is nothing to compare it
// with), and the other DEK-encrypted tables the sweep rewrites (tokens, MFA
// secrets, dynamic-secret credentials, channel URLs, the TLS CA, the ACME
// cache).
package encryption

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// SecretVersionMetadata is what a secret version's encryption_metadata says
// about its value. It mirrors the core read path's versionMetadataStatus
// (internal/core/secret_value_crypto.go); TestSecretVersionMetadata_AgreesWithTheReadPath
// in internal/core fails when the two disagree.
type SecretVersionMetadata int

const (
	// VersionMetadataPlaintext is the plaintext marker: empty, or an object
	// with no fields (or null).
	VersionMetadataPlaintext SecretVersionMetadata = iota
	// VersionMetadataEncrypted names an algorithm.
	VersionMetadataEncrypted
	// VersionMetadataAmbiguous is neither: not JSON, or fields without an
	// algorithm. Only damage produces it.
	VersionMetadataAmbiguous
)

// ClassifySecretVersionMetadata classifies meta as the core read path does.
func ClassifySecretVersionMetadata(meta []byte) SecretVersionMetadata {
	if len(meta) == 0 || string(meta) == "{}" {
		return VersionMetadataPlaintext
	}
	var m struct {
		Algorithm string `json:"algorithm"`
	}
	if err := json.Unmarshal(meta, &m); err != nil {
		return VersionMetadataAmbiguous
	}
	if m.Algorithm != "" {
		return VersionMetadataEncrypted
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(meta, &fields); err != nil || len(fields) != 0 {
		return VersionMetadataAmbiguous
	}
	return VersionMetadataPlaintext
}

// The reasons a stored secret version fails. Fixed phrases only.
const (
	ReasonNoNode         = "its secret is missing, so the value's AAD cannot be rebuilt"
	ReasonBadMetadata    = "its encryption metadata is damaged (neither encrypted nor the plaintext marker)"
	ReasonPlaintext      = "it is not encrypted, but encryption is enabled, so a read refuses it"
	ReasonNotAnEnvelope  = "its metadata says encrypted, but the value is not an encrypted envelope"
	ReasonDoesNotDecrypt = "it does not decrypt with the current key (authentication failed or wrong key)"
	ReasonEmptyEncrypted = "its metadata says encrypted, but the value is empty"
)

// SecretVersionFailure is one secret version that does not open. Ids only.
type SecretVersionFailure struct {
	ID           uint
	SecretNodeID uint
	Version      int
	Reason       string
}

// SecretVersionsReport is the outcome of VerifyStoredSecretVersions.
type SecretVersionsReport struct {
	Rows      int                    // secret_versions rows read
	Decrypted int                    // rows that decrypted
	Failed    int                    // rows that did not
	Failures  []SecretVersionFailure // the first maxListed of them, in id order
}

// VerifyStoredSecretVersions decrypts every row of secret_versions with this
// service's DEK and returns the failing ids. See the file comment. An error
// means the pass could not read the table, not that a row failed.
func (s *Service) VerifyStoredSecretVersions(ctx context.Context, db *gorm.DB, maxListed int) (SecretVersionsReport, error) {
	var rep SecretVersionsReport
	maxListed = max(maxListed, 1)
	s.mu.RLock()
	svc := s.encryptionService
	s.mu.RUnlock()
	if svc == nil {
		return rep, fmt.Errorf("encryption service not initialized")
	}
	db = db.WithContext(ctx)

	nodeProject := make(map[uint]uint)
	var nodes []models.SecretNode
	if err := db.Unscoped().Select("id, project_id").Find(&nodes).Error; err != nil {
		return rep, fmt.Errorf("read secret nodes: %w", err)
	}
	for _, n := range nodes {
		nodeProject[n.ID] = n.ProjectID
	}

	fail := func(r models.SecretVersion, reason string) {
		rep.Failed++
		if len(rep.Failures) < maxListed {
			rep.Failures = append(rep.Failures, SecretVersionFailure{ID: r.ID, SecretNodeID: r.SecretNodeID, Version: r.VersionNumber, Reason: reason})
		}
	}
	var after uint
	for {
		var rows []models.SecretVersion
		if err := db.Select("id, secret_node_id, version_number, encrypted_value, encryption_metadata").
			Where("id > ?", after).Order("id").Limit(sweepBatchSize).Find(&rows).Error; err != nil {
			return rep, fmt.Errorf("read secret_versions after id %d: %w", after, err)
		}
		if len(rows) == 0 {
			return rep, nil
		}
		for _, r := range rows {
			after = r.ID
			rep.Rows++
			switch ClassifySecretVersionMetadata(r.EncryptionMetadata) {
			case VersionMetadataPlaintext:
				fail(r, ReasonPlaintext)
				continue
			case VersionMetadataAmbiguous:
				fail(r, ReasonBadMetadata)
				continue
			}
			projectID, ok := nodeProject[r.SecretNodeID]
			switch {
			case !ok:
				fail(r, ReasonNoNode)
				continue
			case len(r.EncryptedValue) == 0:
				fail(r, ReasonEmptyEncrypted)
				continue
			}
			if _, err := DeserializeEncryptedData(r.EncryptedValue); err != nil {
				fail(r, ReasonNotAnEnvelope)
				continue
			}
			c := sweptCiphertext{table: "secret_versions", id: r.ID, enc: r.EncryptedValue,
				aad: SecretAAD(r.SecretNodeID, projectID, r.VersionNumber)}
			if err := openWithLoadedDEK(svc, c); err != nil {
				fail(r, ReasonDoesNotDecrypt)
				continue
			}
			rep.Decrypted++
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
	}
}
