package encryption

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
	"gorm.io/gorm"
)

// TLSCAIssuerKeyAAD is the AAD of tls_ca.issuer_key_enc (ADR-126 PR-4): it binds
// the sealed issuer key to its row id and to the exact root and issuer
// certificates stored beside it, so the key copied into another row, or set
// next to substituted certificates, does not open.
func TLSCAIssuerKeyAAD(id string, rootDER, issuerDER []byte) []byte {
	r, i := sha256.Sum256(rootDER), sha256.Sum256(issuerDER)
	return []byte("keyorix/tls_ca/v1|" + id + "|" + hex.EncodeToString(r[:]) + "|" + hex.EncodeToString(i[:]))
}

// sweepTLSCA re-encrypts each private CA's issuer key under the new DEK. A row
// without an AAD version is refused, not re-encrypted: the column was AAD-bound
// from its first write, so such an envelope was not written by Keyorix.
func sweepTLSCA(tx *gorm.DB, oldSvc *EncryptionService, newSvc *EncryptionService, newKeyVersion string, dryRun bool) (int, error) {
	// No tls_ca table (a database migrated before epoch 11): nothing to sweep.
	// A failed check fails the sweep: skipping tls_ca would wipe the DEK its
	// issuer key is sealed under (#5095, #5097).
	if present, err := tableprobe.Exists(tx, &models.TLSCA{}); err != nil {
		return 0, fmt.Errorf("tls_ca sweep: %w", err)
	} else if !present {
		return 0, nil
	}
	var rows []models.TLSCA
	if err := tx.Find(&rows).Error; err != nil {
		return 0, fmt.Errorf("failed to fetch tls_ca: %w", err)
	}
	swept := 0
	for _, row := range rows {
		encrypted, err := DeserializeEncryptedData(row.IssuerKeyEnc)
		if err != nil {
			return swept, fmt.Errorf("failed to deserialize tls_ca id=%s: %w", row.ID, err)
		}
		if encrypted.Metadata.AADVersion == "" {
			return swept, fmt.Errorf("tls_ca id=%s: issuer key envelope declares no AAD version; refusing to re-encrypt it", row.ID)
		}
		aad := TLSCAIssuerKeyAAD(row.ID, row.RootCertDER, row.IssuerCertDER)
		plaintext, err := oldSvc.DecryptWithAAD(encrypted, aad)
		if err != nil {
			return swept, fmt.Errorf("failed to decrypt tls_ca id=%s: %w", row.ID, err)
		}
		newEncrypted, err := newSvc.EncryptWithAAD(plaintext, newKeyVersion, aad)
		wipeBytes(plaintext)
		if err != nil {
			return swept, fmt.Errorf("failed to re-encrypt tls_ca id=%s: %w", row.ID, err)
		}
		newBytes, err := SerializeEncryptedData(newEncrypted)
		if err != nil {
			return swept, fmt.Errorf("failed to serialize tls_ca id=%s: %w", row.ID, err)
		}
		if !dryRun {
			if err := tx.Model(&models.TLSCA{}).Where("id = ?", row.ID).Update("issuer_key_enc", newBytes).Error; err != nil {
				return swept, fmt.Errorf("failed to update tls_ca id=%s: %w", row.ID, err)
			}
		}
		swept++
	}
	return swept, nil
}

// readSweptTLSCA is the verifier reader for tls_ca. Its ids are strings, so it
// does not page by id: the first call (after == 0) returns every row (a handful
// at most) and reports 1 as the last id; the next call returns none.
func readSweptTLSCA(tx *gorm.DB, after uint, _ int) ([]sweptCiphertext, uint, error) {
	// A database migrated before epoch 11 has no tls_ca table (migrations
	// create it on every start, so only test databases lack it). Not judged in
	// a dry run, where the table probe would not run its query.
	if !tx.DryRun {
		if present, err := tableprobe.Exists(tx, &models.TLSCA{}); err != nil {
			return nil, 0, fmt.Errorf("read tls_ca: %w", err)
		} else if !present {
			return nil, 0, nil
		}
	}
	var rows []models.TLSCA
	q := tx.Model(&models.TLSCA{})
	if after != 0 {
		q = q.Where("1 = 0")
	}
	if err := q.Select("id, root_cert_der, issuer_cert_der, issuer_key_enc").Order("id").Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("read tls_ca: %w", err)
	}
	if len(rows) == 0 {
		return nil, 0, nil
	}
	out := make([]sweptCiphertext, 0, len(rows))
	for _, r := range rows {
		out = append(out, sweptCiphertext{table: "tls_ca", what: "id=" + r.ID, enc: r.IssuerKeyEnc,
			aad: TLSCAIssuerKeyAAD(r.ID, r.RootCertDER, r.IssuerCertDER)})
	}
	return out, 1, nil
}
