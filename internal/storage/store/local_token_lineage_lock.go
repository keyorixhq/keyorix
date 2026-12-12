// local_token_lineage_lock.go — the mint side of "a token minted by a token
// never outlives it" (F-042-1): the parent/issuer re-read a PAT mint or a
// machine token issue makes inside its own transaction, after the child insert.
package store

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// lockRowForShare reads the row with primary key id into dst, adding FOR SHARE
// on Postgres. A revocation UPDATEs the parent row before it sweeps the
// children, so with the child already inserted (write-then-check, as in
// lockLiveParent) every interleaving is covered:
//   - the revocation locked the row first: this read waits for its commit and
//     sees the row revoked, and the caller rolls its child back;
//   - this read locked the row first: the revocation's UPDATE waits for this
//     transaction to commit, and its sweep (a fresh READ COMMITTED snapshot)
//     sees the committed child.
//
// SQLite has no row lock and is single-writer: the transaction alone
// serializes it (same split as LockMachineIdentityForUpdate).
func lockRowForShare(ctx context.Context, db *gorm.DB, dst any, id uint) error {
	q := db.WithContext(ctx)
	if db.Dialector.Name() == "postgres" {
		q = q.Clauses(clause.Locking{Strength: "SHARE"})
	}
	return q.First(dst, id).Error
}

// LockPersonalAccessTokenForShare implements storage.Storage; see the interface doc.
func (ls *LocalStorage) LockPersonalAccessTokenForShare(ctx context.Context, id uint) (*models.PersonalAccessToken, error) {
	var t models.PersonalAccessToken
	if err := lockRowForShare(ctx, ls.db, &t, id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, storage.NotFound(storage.ErrPersonalAccessTokenNotFound, i18n.T("ErrorNotFound", nil), err)
		}
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	return &t, nil
}

// LockMachineIdentityCredentialForShare implements storage.Storage; see the interface doc.
func (ls *LocalStorage) LockMachineIdentityCredentialForShare(ctx context.Context, id uint) (*models.MachineIdentityCredential, error) {
	var c models.MachineIdentityCredential
	if err := lockRowForShare(ctx, ls.db, &c, id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, storage.NotFound(storage.ErrMachineCredentialNotFound, i18n.T("ErrorNotFound", nil), err)
		}
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	return &c, nil
}
