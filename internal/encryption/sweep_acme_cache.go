package encryption

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
	"gorm.io/gorm"
)

// ACMECacheAAD is the AAD of acme_cache.data_enc (ADR-126 PR-11): it binds the
// sealed autocert entry (the ACME account key, a domain's certificate and
// key, or a challenge token) to its directory and cache name, so an entry
// copied to another domain or another directory does not open.
func ACMECacheAAD(directoryID, name string) []byte {
	return []byte("keyorix/acme_cache/v1|" + directoryID + "|" + name)
}

// sweepACMECache re-encrypts every ACME cache entry under the new DEK. A row
// without an AAD version is refused, not re-encrypted: the column was
// AAD-bound from its first write, so such an envelope was not written by
// Keyorix.
func sweepACMECache(tx *gorm.DB, oldSvc *EncryptionService, newSvc *EncryptionService, newKeyVersion string, dryRun bool) (int, error) {
	// No acme_cache table (a database migrated before epoch 12): nothing to
	// sweep. A failed check fails the sweep: skipping acme_cache would wipe the
	// DEK its entries are sealed under (the #5095/#5097 lesson).
	if present, err := tableprobe.Exists(tx, &models.ACMECacheEntry{}); err != nil {
		return 0, fmt.Errorf("acme_cache sweep: %w", err)
	} else if !present {
		return 0, nil
	}
	var rows []models.ACMECacheEntry
	if err := tx.Find(&rows).Error; err != nil {
		return 0, fmt.Errorf("failed to fetch acme_cache: %w", err)
	}
	swept := 0
	for _, row := range rows {
		where := "directory_id=" + row.DirectoryID + " name=" + row.Name
		encrypted, err := DeserializeEncryptedData(row.DataEnc)
		if err != nil {
			return swept, fmt.Errorf("failed to deserialize acme_cache %s: %w", where, err)
		}
		if encrypted.Metadata.AADVersion == "" {
			return swept, fmt.Errorf("acme_cache %s: envelope declares no AAD version; refusing to re-encrypt it", where)
		}
		aad := ACMECacheAAD(row.DirectoryID, row.Name)
		plaintext, err := oldSvc.DecryptWithAAD(encrypted, aad)
		if err != nil {
			return swept, fmt.Errorf("failed to decrypt acme_cache %s: %w", where, err)
		}
		newEncrypted, err := newSvc.EncryptWithAAD(plaintext, newKeyVersion, aad)
		wipeBytes(plaintext)
		if err != nil {
			return swept, fmt.Errorf("failed to re-encrypt acme_cache %s: %w", where, err)
		}
		newBytes, err := SerializeEncryptedData(newEncrypted)
		if err != nil {
			return swept, fmt.Errorf("failed to serialize acme_cache %s: %w", where, err)
		}
		if !dryRun {
			if err := tx.Model(&models.ACMECacheEntry{}).
				Where("directory_id = ? AND name = ?", row.DirectoryID, row.Name).
				Update("data_enc", newBytes).Error; err != nil {
				return swept, fmt.Errorf("failed to update acme_cache %s: %w", where, err)
			}
		}
		swept++
	}
	return swept, nil
}

// readSweptACMECache is the verifier reader for acme_cache. Its keys are
// strings, so it does not page by id: the first call (after == 0) returns
// every row (an account key, a few certificates and transient challenge
// tokens) and reports 1 as the last id; the next call returns none.
func readSweptACMECache(tx *gorm.DB, after uint, _ int) ([]sweptCiphertext, uint, error) {
	// Not judged in a dry run, where the table probe would not run its query.
	if !tx.DryRun {
		if present, err := tableprobe.Exists(tx, &models.ACMECacheEntry{}); err != nil {
			return nil, 0, fmt.Errorf("read acme_cache: %w", err)
		} else if !present {
			return nil, 0, nil
		}
	}
	var rows []models.ACMECacheEntry
	q := tx.Model(&models.ACMECacheEntry{})
	if after != 0 {
		q = q.Where("1 = 0")
	}
	if err := q.Select("directory_id, name, data_enc").Order("directory_id, name").Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("read acme_cache: %w", err)
	}
	if len(rows) == 0 {
		return nil, 0, nil
	}
	out := make([]sweptCiphertext, 0, len(rows))
	for _, r := range rows {
		out = append(out, sweptCiphertext{table: "acme_cache", what: "directory_id=" + r.DirectoryID + " name=" + r.Name,
			enc: r.DataEnc, aad: ACMECacheAAD(r.DirectoryID, r.Name)})
	}
	return out, 1, nil
}
