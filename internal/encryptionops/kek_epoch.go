// kek_epoch.go — rotate-kek and migrate-provider move the database's KEK epoch
// (internal/encryption/kek_epoch.go, #4992) with the key files, so a server
// still on the pre-change key files is refused at its next start.
package encryptionops

import (
	"fmt"
	"os"

	"github.com/keyorixhq/keyorix/internal/encryption"
	"gorm.io/gorm"
)

// kekEpochChange is one key change's KEK epoch steps on db.
type kekEpochChange struct {
	db   *gorm.DB
	old  string
	next string
}

// kekEpochSource is a key holder whose KEK epoch can be read: an
// *encryption.Service or an *encryption.AuthEncryption.
type kekEpochSource interface {
	KEKEpoch() (string, error)
}

// checkKEKEpoch refuses svc when its KEK is not the database's current one
// (encryption.CheckKEKEpoch).
func checkKEKEpoch(db *gorm.DB, svc kekEpochSource) error {
	own, err := svc.KEKEpoch()
	if err != nil {
		return fmt.Errorf("read this host's KEK epoch (nothing was changed): %w", err)
	}
	return encryption.CheckKEKEpoch(db, own)
}

func newKEKEpochChange(db *gorm.DB, svc *encryption.Service) (*kekEpochChange, error) {
	old, err := svc.KEKEpoch()
	if err != nil {
		return nil, fmt.Errorf("read this host's KEK epoch (nothing was changed): %w", err)
	}
	return &kekEpochChange{db: db, old: old}, nil
}

// prepareWith returns the encryption.AuditKeyChangePrepare callback: the KEK
// epoch step first (it refuses a host whose key files are not the database's
// current set before anything is written), then the audit key transition.
func (k *kekEpochChange) prepareWith(audit *auditKeyChange) encryption.AuditKeyChangePrepare {
	return func(newKey []byte, newKeyVersion, newEpoch string) error {
		if err := encryption.PrepareKEKEpochChange(k.db, k.old, newEpoch); err != nil {
			return err
		}
		if err := audit.prepare(newKey, newKeyVersion); err != nil {
			encryption.AbortKEKEpochChange(k.db, newEpoch)
			return err
		}
		k.next = newEpoch
		return nil
	}
}

// commit records the new KEK epoch once the new key files are durable (and,
// for migrate-provider, verified). A failure is reported, not returned: the key
// change has happened, and the first server start on the new key set completes
// the step from the record prepare left.
func (k *kekEpochChange) commit() {
	if k.next == "" {
		return
	}
	if err := encryption.CommitKEKEpochChange(k.db, k.next); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: the key change is complete, but the database's KEK epoch was not updated yet: %v\n", err)
		fmt.Fprintln(os.Stderr, "The first server start on the new key set records it; until then a server still on the old key files is not refused.")
		return
	}
	fmt.Println("KEK epoch recorded: servers still on the previous key files or passphrase are refused at start until they get the new key set.")
}
