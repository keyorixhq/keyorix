package admin

// csrf_rotate_key.go implements `keyorix-server admin rotate-csrf-key`: the
// operator action that puts a fresh key at the front of the CSRF HMAC key ring
// in system_metadata (middleware.RotateCSRFKeyring) and keeps the key it
// replaces as the only previous one. It holds this tree's exclusive database
// lock like every state-changing admin command, so it refuses beside a live
// server or another admin command, and the rotation is recorded in the audit
// chain before it is made.

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/server/middleware"
	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
	"github.com/spf13/cobra"
)

// csrfRotateKeyEventType is the audit event of a rotation.
const csrfRotateKeyEventType = "admin.csrf.rotate_key"

// csrfRotateKeyRestartNote is printed after a successful rotation. It is the
// one thing an operator must still do: a server keeps the ring it loaded.
const csrfRotateKeyRestartNote = "Restart every server replica, together, to start using the new key: a running server keeps the ring " +
	"it loaded until it restarts. A restarted replica still accepts tokens minted under the previous key, but a replica " +
	"that has not restarted refuses tokens minted under the new one until it is restarted too."

var csrfRotateKeyCmd = &cobra.Command{
	Use:   "rotate-csrf-key",
	Short: "Rotate the key that signs the web UI's CSRF tokens",
	Long: `Puts a fresh key at the front of the CSRF key ring stored in the database
(system_metadata, key csrf_hmac_keyring) and keeps the key it replaces as the
only previous one. Use it after a database copy was exposed, or on a schedule.

Tokens already issued under the previous key keep verifying, so signed-in
browsers are not refused: each gets a fresh token with its next response. A
second rotation drops the oldest key.

A RUNNING SERVER KEEPS THE RING IT LOADED UNTIL IT RESTARTS. After this command,
restart every replica, together: a restarted replica still accepts tokens minted
under the previous key, but a replica that has not restarted refuses tokens
minted under the new one until it is restarted too.

Like every admin command this needs the database to itself: stop the server
first, or pass --force if you are certain it is safe. The rotation is recorded
in the audit chain (` + csrfRotateKeyEventType + `) before it is made; an audit
outage refuses it with nothing changed. No key is printed.

It needs --confirm. --dry-run prints what the rotation would do (which key
becomes the previous one, whether an older key is dropped), changes nothing and
writes no audit event. A stored ring that cannot be read is never overwritten:
the command refuses with the reason and exits non-zero.

Exit codes: 0 on success, 1 on any failure.`,
	Args: cobra.NoArgs,
	RunE: runCSRFRotateKey,
}

var (
	csrfRotateKeyConfirm bool
	csrfRotateKeyDryRun  bool
)

func init() {
	f := csrfRotateKeyCmd.Flags()
	f.BoolVar(&csrfRotateKeyConfirm, "confirm", false, "Required: acknowledge that every replica must be restarted after the rotation")
	f.BoolVar(&csrfRotateKeyDryRun, "dry-run", false, "Print what the rotation would do without changing the ring or writing an audit event")
	rootCmd.AddCommand(csrfRotateKeyCmd)
}

func runCSRFRotateKey(cmd *cobra.Command, args []string) error {
	if !csrfRotateKeyConfirm && !csrfRotateKeyDryRun {
		return errors.New("rotating the CSRF key needs every replica restarted afterwards: pass --confirm to rotate, or --dry-run to see what would happen")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if csrfRotateKeyDryRun {
		return dryRunCSRFKey(cfg)
	}
	return rotateCSRFKey(cfg)
}

// csrfKeyPlan is what a rotation would do to the stored ring.
type csrfKeyPlan struct {
	stored    bool   // a ring row exists
	currentID string // id of the key that becomes the previous one
	drops     bool   // the ring is full: the rotation retires the previous key
}

func (p csrfKeyPlan) String() string {
	switch {
	case !p.stored:
		return "no CSRF key ring is stored yet: a ring with one new key would be created"
	case p.drops:
		return fmt.Sprintf("a new key becomes current, key %s becomes the previous one, and the older previous key is dropped (its tokens are refused once)", p.currentID)
	default:
		return fmt.Sprintf("a new key becomes current and key %s becomes the previous one (its tokens still verify)", p.currentID)
	}
}

// planCSRFKeyRotation reads and parses the stored ring without changing it. A
// row that does not parse is an error and is never overwritten: the operator
// decides (docs/operator/csrf-session-binding.md, "Discarding the row instead").
func planCSRFKeyRotation(ctx context.Context, store corestorage.Storage) (csrfKeyPlan, error) {
	raw, found, err := store.GetSystemMetadata(ctx, middleware.CSRFKeyringMetadataKey)
	if err != nil {
		return csrfKeyPlan{}, fmt.Errorf("read the CSRF key ring: %w", err)
	}
	if !found {
		return csrfKeyPlan{}, nil
	}
	ring, err := csrfguard.ParseKeyring(raw)
	if err != nil {
		return csrfKeyPlan{}, fmt.Errorf("the stored CSRF key ring cannot be read, so it is not rotated and was left as it is "+
			"(to start a new ring, delete the system_metadata row %s and restart every replica): %w", middleware.CSRFKeyringMetadataKey, err)
	}
	return csrfKeyPlan{stored: true, currentID: ring.CurrentKeyID(), drops: ring.Len() >= csrfguard.MaxKeys}, nil
}

// dryRunCSRFKey takes the lock a real rotation takes (so it also shows that one
// would be refused), prints the plan and changes nothing: no ring write, no
// audit event.
func dryRunCSRFKey(cfg *config.Config) error {
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	var plan csrfKeyPlan
	if err := withUsableStorage(cfg, func(store corestorage.Storage) error {
		var perr error
		plan, perr = planCSRFKeyRotation(context.Background(), store)
		return perr
	}); err != nil {
		return err
	}
	fmt.Println("dry run, nothing changed: rotating the CSRF key ring would do this: " + plan.String())
	fmt.Println(csrfRotateKeyRestartNote)
	return nil
}

// rotateCSRFKey takes the database lock, writes the audit event and rotates
// the stored ring. The ring is never read back out: the command prints no key.
func rotateCSRFKey(cfg *config.Config) error {
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	description := "ran `keyorix-server admin rotate-csrf-key`: rotated the CSRF key ring (the previous key still verifies; " +
		"running servers keep their loaded ring until restarted)"
	err = runAuditedAdminAction(cfg, csrfRotateKeyEventType, description, func() error {
		return withUsableStorage(cfg, func(store corestorage.Storage) error {
			// Parse first so a damaged row is refused with a clear error before
			// RotateCSRFKeyring could touch it.
			if _, err := planCSRFKeyRotation(context.Background(), store); err != nil {
				return err
			}
			_, err := middleware.RotateCSRFKeyring(context.Background(), store)
			return err
		})
	})
	if err != nil {
		return err
	}
	fmt.Println(csrfRotateKeyRestartNote)
	return nil
}
