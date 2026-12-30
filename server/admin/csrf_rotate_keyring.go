// csrf_rotate_keyring.go implements `keyorix-server admin csrf rotate-keyring`
// (CSRF-KEYRING-ROTATE-1): the trigger for middleware.RotateCSRFKeyring. The
// ring (system_metadata row csrf_hmac_keyring) holds the key every web session's
// CSRF token is derived from. Rotating it makes the current key the previous one
// (still verifying, refreshed by IssueCookie) and a new key the current one; the
// ring is capped at two keys, so a second rotation retires the oldest.
//
// Like every other `admin` command it is offline (host access, the database lock
// every replica holds) and records the action in the audit chain BEFORE it
// changes anything (runAuditedAdminAction): an audit outage leaves the row as it
// was. Output, log and audit row name key ids and counts only, never key bytes.
package admin

import (
	"context"
	"errors"
	"fmt"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/server/middleware"
	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
	"github.com/spf13/cobra"
)

// csrfRotateKeyringEventType is the audit event of a rotation.
const csrfRotateKeyringEventType = "admin.csrf_keyring_rotated"

var (
	csrfRotateKeyringConfirm bool
	csrfRotateKeyringDryRun  bool
)

var csrfCmd = &cobra.Command{
	Use:   "csrf",
	Short: "Manage the CSRF token key ring",
}

var csrfRotateKeyringCmd = &cobra.Command{
	Use:   "rotate-keyring",
	Short: "Replace the key the web UI's CSRF tokens are derived from, keeping the previous one",
	Long: `The web UI's CSRF token is an HMAC of the session cookie under a key kept in the
database (system_metadata row csrf_hmac_keyring). This command generates a new
key: it becomes the current one (it mints new tokens) and the key it replaces is
kept as the only previous one (its tokens still verify and are refreshed with the
user's next response). The ring holds at most two keys, so a second rotation drops
the key that was already previous: tokens minted under it are refused once.

No user is signed out: sessions are untouched, and a browser holding a token of
the previous key gets a new one on its next response.

Every server replica loads the ring once, on its first request, and keeps it
until it stops: a replica that is not restarted after the rotation keeps minting
and verifying under the old ring. Restart every replica after running this
command (docs/operator/csrf-session-binding.md says what happens until then).

The action is written to the audit chain (` + csrfRotateKeyringEventType + `) before the
ring changes; if that write fails nothing changes. The command prints the new
key's id (the 8 hex characters that are also inside every token), never key
bytes. It needs --confirm; --dry-run prints what would happen, changes nothing and
writes no audit event.

Like every admin command this needs the database to itself: stop the server
first, or pass --force if you are certain it is safe.

Exit codes: 0 on success, 1 on any failure.`,
	Args: cobra.NoArgs,
	RunE: runCSRFRotateKeyring,
}

func init() {
	f := csrfRotateKeyringCmd.Flags()
	f.BoolVar(&csrfRotateKeyringConfirm, "confirm", false, "Required: acknowledge that every replica must be restarted after the rotation")
	f.BoolVar(&csrfRotateKeyringDryRun, "dry-run", false, "Print what would happen without changing the ring or writing an audit event")
	csrfCmd.AddCommand(csrfRotateKeyringCmd)
	rootCmd.AddCommand(csrfCmd)
}

// csrfKeyringPlan is what a rotation would do, from the stored row.
type csrfKeyringPlan struct {
	found       bool
	keys        int
	currentID   string
	drops       bool // the ring is full: the rotation retires the previous key
	description string
}

const csrfRotateKeyringPrefix = "keyorix-server admin csrf rotate-keyring: "

// planCSRFKeyringRotation parses the stored row (a row that does not parse is an
// error, before any audit event: nothing is changed or recorded). The
// description is the audit text: counts and key ids, no key bytes.
func planCSRFKeyringRotation(raw string, found bool) (csrfKeyringPlan, error) {
	p := csrfKeyringPlan{found: found}
	if !found {
		p.description = csrfRotateKeyringPrefix + "no CSRF key ring is stored yet; creating one with a new key"
		return p, nil
	}
	ring, err := csrfguard.ParseKeyring(raw)
	if err != nil {
		return p, fmt.Errorf("the stored CSRF key ring cannot be read, so it is not rotated (delete the system_metadata row csrf_hmac_keyring and restart every replica to start a new one): %w", err)
	}
	p.keys = ring.Len()
	p.currentID = ring.CurrentKeyID()
	if p.keys >= csrfguard.MaxKeys {
		p.drops = true
		p.description = fmt.Sprintf(csrfRotateKeyringPrefix+"rotating the CSRF key ring: new current key, key %s becomes the previous one, the older previous key is dropped", p.currentID)
	} else {
		p.description = fmt.Sprintf(csrfRotateKeyringPrefix+"rotating the CSRF key ring: new current key, key %s becomes the previous one", p.currentID)
	}
	return p, nil
}

func runCSRFRotateKeyring(cmd *cobra.Command, args []string) error {
	if !csrfRotateKeyringConfirm && !csrfRotateKeyringDryRun {
		return errors.New("rotating the CSRF key ring needs every replica restarted afterwards: pass --confirm to rotate, or --dry-run to see what would happen")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	ctx := context.Background()
	var plan csrfKeyringPlan
	if err := withUsableStorage(cfg, func(store corestorage.Storage) error {
		raw, found, rerr := store.GetSystemMetadata(ctx, middleware.CSRFKeyringMetadataKey)
		if rerr != nil {
			return fmt.Errorf("read the CSRF key ring: %w", rerr)
		}
		plan, rerr = planCSRFKeyringRotation(raw, found)
		return rerr
	}); err != nil {
		return err
	}
	if csrfRotateKeyringDryRun {
		fmt.Println("dry run, nothing changed: " + plan.description)
		return nil
	}
	var newID string
	if err := runAuditedAdminAction(cfg, csrfRotateKeyringEventType, plan.description, func() error {
		return withUsableStorage(cfg, func(store corestorage.Storage) error {
			ring, rerr := middleware.RotateCSRFKeyring(ctx, store)
			if rerr != nil {
				return rerr
			}
			newID = ring.CurrentKeyID()
			return nil
		})
	}); err != nil {
		return err
	}
	fmt.Printf("new current CSRF key id: %s\nRestart every server replica now: a replica that is not restarted keeps the old ring in memory.\n", newID)
	return nil
}
