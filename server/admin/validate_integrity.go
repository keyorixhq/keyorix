package admin

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	"github.com/keyorixhq/keyorix/internal/storage/sqliteintegrity"
)

// validateIntegrityOnly is --integrity-only: run only the read-only SQLite
// integrity check, without the exclusive admin lock, so it can run next to a
// live server.
var validateIntegrityOnly bool

func init() {
	validateCmd.Flags().BoolVar(&validateIntegrityOnly, "integrity-only", false,
		"Run only the read-only SQLite integrity check (PRAGMA integrity_check); does not take the admin lock, so it works while the server runs")
	validateCmd.MarkFlagsMutuallyExclusive("integrity-only", "posture")
	validateCmd.MarkFlagsMutuallyExclusive("integrity-only", "fix")
}

// validateContext is the command's context, or Background when the command
// runs without one (called directly, as tests do).
func validateContext(cmd *cobra.Command) context.Context {
	if cmd != nil && cmd.Context() != nil {
		return cmd.Context()
	}
	return context.Background()
}

const (
	integrityOKLine         = "Database integrity (SQLite PRAGMA integrity_check): OK"
	integrityFailedLine     = "Database integrity (SQLite PRAGMA integrity_check): FAILED"
	integrityNotCheckedLine = "Database integrity (SQLite PRAGMA integrity_check): NOT CHECKED"
)

// errIntegrityFailed is returned when SQLite reports damage; the printed
// report holds the details.
var errIntegrityFailed = fmt.Errorf("the SQLite database failed PRAGMA integrity_check: the file is damaged")

// databaseIntegrityCheck reads the configured SQLite file from start to end
// (so the check finds it cached instead of doing random reads), then runs
// PRAGMA integrity_check over it read-only. Progress goes to stdout as it
// happens; the returned text is the verdict block. Anything but a single "ok"
// is a failure. A database that is not SQLite, or has no file yet, is NOT
// CHECKED with the reason and does not change the exit code.
func databaseIntegrityCheck(ctx context.Context, cfg *config.Config) (string, error) {
	switch cfg.Storage.Type {
	case "remote":
		return fmt.Sprintf("\n%s (storage.type is remote: there is no local database)\n", integrityNotCheckedLine), nil
	case "postgres", "postgresql":
		return fmt.Sprintf("\n%s (storage.type is postgres: this check is for SQLite files only)\n", integrityNotCheckedLine), nil
	}
	file, isRealFile := sqlitepath.DatabaseFile(sqliteDBPath(cfg))
	if !isRealFile {
		return fmt.Sprintf("\n%s (storage.database.path is an in-memory database)\n", integrityNotCheckedLine), nil
	}
	size, err := sqliteintegrity.DatabaseBytes(file)
	if err != nil {
		return fmt.Sprintf("\n%s (the database file %s cannot be read: %v)\n", integrityNotCheckedLine, file, err), nil
	}

	start := time.Now()
	doRead, why := sqliteintegrity.PreReadDecision(size)
	fmt.Printf("\nDatabase integrity: %s ...\n", why)
	if doRead {
		if _, err := sqliteintegrity.PreRead(ctx, file); err != nil {
			return fmt.Sprintf("%s (reading %s failed: %v)\n", integrityNotCheckedLine, file, err), nil
		}
		fmt.Printf("Database integrity: file read in %s\n", time.Since(start).Round(100*time.Millisecond))
	}
	fmt.Println("Database integrity: running PRAGMA integrity_check (read-only) ...")
	checkStart := time.Now()
	res, err := runIntegrityCheck(ctx, file)
	took := time.Since(checkStart).Round(100 * time.Millisecond)
	if err != nil && !sqliteintegrity.IsCorruptError(err) {
		return fmt.Sprintf("%s (%v)\n", integrityNotCheckedLine, err), nil
	}
	if err != nil {
		res = sqliteintegrity.Result{Problems: []string{err.Error()}}
	}
	if res.OK {
		return fmt.Sprintf("%s (checked in %s; nothing was written)\n"+
			"This finds damage to the file's structure, not every changed byte inside a stored value.\n", integrityOKLine, took), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s, SQLite reports damage in %s:\n", integrityFailedLine, file)
	for _, p := range res.Problems {
		fmt.Fprintf(&b, "  %s\n", p)
	}
	if res.More {
		fmt.Fprintf(&b, "  ... (more problems; only the first %d are shown)\n", sqliteintegrity.MaxReportedProblems)
	}
	b.WriteString(sqliteintegrity.Advice + "\n")
	return b.String(), errIntegrityFailed
}

func runIntegrityCheck(ctx context.Context, file string) (sqliteintegrity.Result, error) {
	db, err := sqliteintegrity.OpenReadOnly(ctx, file)
	if err != nil {
		return sqliteintegrity.Result{}, err
	}
	defer db.Close() //nolint:errcheck
	return sqliteintegrity.Check(ctx, db, "")
}

// runAdminValidateIntegrityOnly is `admin validate --integrity-only`: the
// integrity check alone, without the exclusive lock (it opens the file
// read-only, so a live server is not disturbed beyond the read itself).
func runAdminValidateIntegrityOnly(cfg *config.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report, err := databaseIntegrityCheck(ctx, cfg)
	fmt.Print(report)
	return err
}
