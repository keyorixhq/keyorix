package admin

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/spf13/cobra"
)

// migrate is NEW (not a port): explicitly runs pending migrations, reusing
// the SAME migration code the server itself runs at every boot
// (internal/storage/factory.go's migrateDatabase, via CreateStorage) rather
// than a separate implementation -- per ADR-108 §B1's "migrate" bullet and
// this repo's "prefer the machine-checked over the asserted" principle: one
// migration implementation, not two that could drift. Idempotent: safe to
// run against an already-up-to-date database. Never starts a listener.
var migrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Apply pending database migrations",
	Long: `Opens the database via the same storage factory the server uses at boot,
which applies any pending migration as an ordinary, idempotent side effect
of opening. Does not start a listener.

Exit codes: 0 on success (including a no-op run against an already-migrated
database), 78 when the database is refused because only an operator can fix it
(a PostgreSQL session_replication_role other than origin, or rows left in the
retired api_clients/api_tokens tables), 1 on any other
failure (see the printed error message).`,
	RunE: runAdminMigrate,
}

func init() { addRecoveryKeyFlags(migrateCmd, &migrateRecoveryKeyFlags) }

func runAdminMigrate(cmd *cobra.Command, args []string) error {
	fmt.Println("Keyorix Server Admin: migrate")
	fmt.Println("==============================")

	// Before the config is read: a refused flag changes nothing.
	recipient, err := checkRecoveryKeyFlags("migrate", migrateRecoveryKeyFlags, cmd.OutOrStdout(), cmd.ErrOrStderr())
	if err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	// #2854: the same schema/sanity validation `serve` runs before it touches
	// storage, with the same message. A config serve refuses must not be
	// migrated either.
	if err := validateConfigOffline(cfg); err != nil {
		return fmt.Errorf("Configuration is invalid: %w", err) //nolint:staticcheck // matches serve's message verbatim
	}
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	fmt.Println("Applying pending migrations (idempotent — safe to re-run)...")
	migrated, err := storage.NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		return fmt.Errorf("migration failed: %w", err)
	}
	closeStorage(migrated) // only needed to run the migrations

	// Strict, after the migration: an audit outage makes migrate exit non-zero
	// instead of printing a note. It cannot come first: the audit write opens
	// storage through the same factory, and that open is the migration. The
	// migrations are idempotent, so re-running migrate retries the record.
	if err := auditAdminAction(cfg, "admin.migrate", "ran `keyorix-server admin migrate` — database migrated successfully"); err != nil {
		return fmt.Errorf("the migrations were applied, but they are not recorded in the audit chain; re-run `keyorix-server admin migrate` to record them (it is idempotent): %w", err)
	}

	// The schema exists now: the first recovery key (ADR-108 Amendment 1, T7).
	rk, err := installRecoveryKey(cfg, cmd.InOrStdin(), cmd.OutOrStdout(), migrateRecoveryKeyFlags, recipient)
	if err != nil {
		return fmt.Errorf("the migrations were applied and recorded, but no recovery key was stored: %w", err)
	}
	if rk == recoveryKeyNoTerminal {
		fmt.Println("Next: " + recoveryKeyNextStep(ceremonyInContainer()))
	}
	return nil
}
