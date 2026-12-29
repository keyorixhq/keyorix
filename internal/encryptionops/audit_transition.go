// audit_transition.go — rotate-kek and migrate-provider carry the audit
// verification state over to the new checkpoint key
// (docs/design-audit-key-transition.md): prepare the cross-signed key
// transition record before any key file is written, complete it once the new
// key files have committed.
package encryptionops

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	"github.com/keyorixhq/keyorix/internal/storage"
)

// auditKeyChange is a core over the deployment's database, keyed with the
// current (old) audit-checkpoint key.
type auditKeyChange struct {
	core *core.KeyorixCore
	// anchorDir is audit.anchor_publication.dir ("" when publication is off).
	anchorDir string
}

// openAuditKeyChange opens the database the server uses and keys a core with
// svc's current audit-checkpoint key. Failing to open it aborts the key change
// before any key file is written: changing the key without carrying the state
// over would leave a sticky discontinuity.
func openAuditKeyChange(cfg *config.Config, svc *encryption.Service) (*auditKeyChange, error) {
	key, kid, ok := svc.AuditCheckpointKey()
	if !ok {
		return &auditKeyChange{}, nil
	}
	st, err := storage.NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		crypto.WipeBytes(key)
		return nil, fmt.Errorf("open the database to carry the audit verification state over (nothing was changed): %w", err)
	}
	c := core.NewKeyorixCore(st)
	c.SetAuditCheckpointKey(key, kid)
	// The host witness beside a SQLite database, where the server keeps it
	// (wireAuditHighWaterWitness): the mark re-signed under the new key is
	// mirrored there, so the new key alone verifies it (#6114).
	if cfg.Storage.Type == "local" || cfg.Storage.Type == "sqlite" {
		c.SetAuditHighWaterWitnessPath(sqliteWitnessPath(cfg.Storage.Database.Path))
	}
	return &auditKeyChange{core: c, anchorDir: cfg.Audit.AnchorPublication.Dir}, nil
}

// close releases the database opened by openAuditKeyChange (on Postgres it stops
// the background jobs CreateStorage started). Call it once prepare and complete
// are done; safe on the keyless value, which opened nothing.
func (a *auditKeyChange) close() {
	if a.core == nil {
		return
	}
	if c, ok := a.core.Storage().(io.Closer); ok {
		_ = c.Close()
	}
}

// prepare is the audit half of the encryption.AuditKeyChangePrepare callback
// (kekEpochChange.prepareWith).
func (a *auditKeyChange) prepare(newKey []byte, newKeyVersion string) error {
	if a.core == nil {
		return nil
	}
	fmt.Println("Verifying the audit chain under the current key and recording the key transition...")
	if err := a.core.PrepareAuditKeyTransition(context.Background(), newKey, newKeyVersion); err != nil {
		return fmt.Errorf("prepare the audit key transition: %w", err)
	}
	return nil
}

// complete re-keys the core with the committed new key and completes the
// transition. The key change itself has already happened, so a failure here is
// reported, not returned: the server completes the transition at its next
// start, and fails closed if it cannot.
func (a *auditKeyChange) complete(newSvc *encryption.Service) {
	if a.core == nil {
		return
	}
	key, kid, ok := newSvc.AuditCheckpointKey()
	if !ok {
		return
	}
	a.core.SetAuditCheckpointKey(key, kid)
	if _, err := a.core.CompleteAuditKeyTransition(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: the key change is complete, but the audit verification state was not carried over yet: %v\n", err)
		fmt.Fprintln(os.Stderr, "The server retries this at its next start; if it still fails, `keyorix audit verify` reports the discontinuity (docs/operator/key-rotation-runbook.md).")
		return
	}
	fmt.Println("Audit verification state, high-water mark and retention anchor carried over to the new key (a fresh checkpoint is signed under it when the chain verified; a recorded break stays recorded).")
	// The completion mirrors the re-signed mark into the host witness best
	// effort; this retries a write that failed and says so if the witness
	// still claims the old key (#6114).
	if _, err := a.core.MirrorAuditWitnessAfterKeyChange(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: %v\n", err)
	}
	a.publishAnchor()
}

// publishAnchor publishes the checkpoint signed under the new key into
// audit.anchor_publication.dir (ADR-127 §5.5). The anchors already there are
// of the old key epoch, so until this one is written a server on the new key
// finds none it can use. A failure is printed, not returned: the key change
// has happened; `admin validate` reports the missing anchor until a server
// start or a checkpoint publishes it.
func (a *auditKeyChange) publishAnchor() {
	if a.anchorDir == "" {
		return
	}
	a.core.SetAuditAnchorPublisher(auditanchor.New(a.anchorDir))
	path, problem := a.core.PublishAuditAnchorAfterKeyChange(context.Background())
	switch {
	case path != "":
		fmt.Printf("Published the checkpoint signed under the new key to %s (audit.anchor_publication.dir).\n", path)
	case problem != "":
		fmt.Printf("WARNING: the checkpoint signed under the new key was NOT published to %s (audit.anchor_publication.dir): %s.\n", a.anchorDir, problem)
		fmt.Println("Until an anchor of it is there, a server on the new key finds no anchor it can use and a rollback of the whole audit trail is not detected from that directory.")
		fmt.Println("Fix the directory and start the server (its start publishes the newest checkpoint); `keyorix-server admin validate` reports this until then.")
	}
}

// sqliteWitnessPath is the witness file beside the SQLite database at dbPath,
// resolved as server/wire_audit.go's auditHighWaterWitnessPathFor and
// server/admin's witnessPathForDatabase resolve it (the server writes it,
// verify-audit reads it there).
func sqliteWitnessPath(dbPath string) string {
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	if file, isRealFile := sqlitepath.DatabaseFile(dbPath); isRealFile {
		dbPath = file
	}
	return auditverify.WitnessPath(dbPath)
}
