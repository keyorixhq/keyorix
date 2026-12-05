package privateca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/serverguard"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// creationLockWait bounds the wait for another replica creating the CA; the
// same budget as the key-initialisation steps that share the lock.
const creationLockWait = 2 * time.Minute

// GormStore is the tls_ca repository on the server's database. It is outside
// the storage.Storage interface on purpose: only boot and `admin tls status`
// use it, the way the key-dir-lock marker and the DEK epoch are kept.
type GormStore struct {
	DB  *gorm.DB
	Cfg *config.Config
}

// WithCreationLock: on PostgreSQL, the key-initialisation advisory lock
// (serverguard.WithKeyInitLock), shared by every replica, so two replicas
// starting at once create one CA. On SQLite the server already holds the
// exclusive key-directory lock for its whole life (one server per database
// file), so fn runs directly. Either way InsertIfAbsent plus the read-back in
// create is what makes a lost race harmless.
func (s *GormStore) WithCreationLock(ctx context.Context, fn func(ctx context.Context) error) error {
	switch s.Cfg.Storage.Type {
	case "postgres", "postgresql":
		return serverguard.WithKeyInitLock(s.Cfg, creationLockWait, func() error { return fn(ctx) })
	}
	return fn(ctx)
}

// Load returns the row with id, or (nil, nil) when there is none.
func (s *GormStore) Load(ctx context.Context, id string) (*CARow, error) {
	var rows []models.TLSCA
	if err := s.DB.WithContext(ctx).Where("id = ?", id).Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	m := rows[0]
	var names []string
	if err := json.Unmarshal([]byte(m.Names), &names); err != nil {
		return nil, fmt.Errorf("tls_ca id=%s: names column is damaged: %w", m.ID, err)
	}
	return &CARow{
		ID: m.ID, RootCertDER: m.RootCertDER, IssuerCertDER: m.IssuerCertDER, IssuerKeySealed: m.IssuerKeyEnc,
		Names: names, RootKeyMode: m.RootKeyMode, RootKeyExportPath: m.RootKeyExportPath,
		CreatedAudited: m.CreatedAudited, CreatedAt: m.CreatedAt,
	}, nil
}

// InsertIfAbsent writes r unless a row with its id exists (never overwrites).
func (s *GormStore) InsertIfAbsent(ctx context.Context, r *CARow) error {
	names, err := json.Marshal(r.Names)
	if err != nil {
		return err
	}
	m := models.TLSCA{
		ID: r.ID, RootCertDER: r.RootCertDER, IssuerCertDER: r.IssuerCertDER, IssuerKeyEnc: r.IssuerKeySealed,
		Names: string(names), RootKeyMode: r.RootKeyMode, RootKeyExportPath: r.RootKeyExportPath,
		CreatedAudited: false, CreatedAt: r.CreatedAt,
	}
	return s.DB.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&m).Error
}

// Replace deletes del (each only while its id, root and issuer certificates are
// unchanged) and inserts ins in one transaction (RotationStore).
func (s *GormStore) Replace(ctx context.Context, del, ins []*CARow) error {
	return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, r := range del {
			res := tx.Where("id = ? AND root_cert_der = ? AND issuer_cert_der = ?", r.ID, r.RootCertDER, r.IssuerCertDER).Delete(&models.TLSCA{})
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected != 1 {
				return ErrRowChanged
			}
		}
		for _, r := range ins {
			m, err := toModel(r)
			if err != nil {
				return err
			}
			// A plain insert: a row with this id must not exist any more.
			if err := tx.Create(&m).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func toModel(r *CARow) (models.TLSCA, error) {
	names, err := json.Marshal(r.Names)
	if err != nil {
		return models.TLSCA{}, err
	}
	return models.TLSCA{
		ID: r.ID, RootCertDER: r.RootCertDER, IssuerCertDER: r.IssuerCertDER, IssuerKeyEnc: r.IssuerKeySealed,
		Names: string(names), RootKeyMode: r.RootKeyMode, RootKeyExportPath: r.RootKeyExportPath,
		CreatedAudited: r.CreatedAudited, CreatedAt: r.CreatedAt,
	}, nil
}

// MarkCreatedAudited records that tls.ca_created is committed.
func (s *GormStore) MarkCreatedAudited(ctx context.Context, id string) error {
	res := s.DB.WithContext(ctx).Model(&models.TLSCA{}).Where("id = ?", id).Update("created_audited", true)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return fmt.Errorf("tls_ca id=%s: not found", id)
	}
	return nil
}

// ServiceSealer adapts the server's encryption service (the DEK) to
// localca.Sealer. Open refuses an envelope without an AAD version: the issuer
// key column is AAD-bound from its first write, so the no-AAD fallback of
// DecryptSecretWithAAD must never apply to it.
type ServiceSealer struct{ Svc *encryption.Service }

func (s ServiceSealer) Seal(plaintext, aad []byte) ([]byte, error) {
	enc, _, err := s.Svc.EncryptSecretWithAAD(plaintext, aad)
	return enc, err
}

func (s ServiceSealer) Open(sealed, aad []byte) ([]byte, error) {
	ed, err := encryption.DeserializeEncryptedData(sealed)
	if err != nil {
		return nil, err
	}
	if ed.Metadata.AADVersion == "" {
		return nil, errors.New("the sealed issuer key is not AAD-bound, so it was not written by Keyorix")
	}
	return s.Svc.DecryptSecretWithAAD(sealed, aad)
}
