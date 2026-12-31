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
	"fmt"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/server/middleware"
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

Exit codes: 0 on success, 1 on any failure.`,
	Args: cobra.NoArgs,
	RunE: runCSRFRotateKey,
}

func init() {
	rootCmd.AddCommand(csrfRotateKeyCmd)
}

func runCSRFRotateKey(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	return rotateCSRFKey(cfg)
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
