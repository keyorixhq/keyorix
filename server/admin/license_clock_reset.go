// license_clock_reset.go implements `keyorix-server admin license-clock-reset` (#5820): the
// offline recovery for a licence clock high-water mark that a clock running ahead (a bad NTP
// answer, a wrong BIOS date) pushed into the future. While the host clock is more than a day
// behind that mark the licence gate grants no commercial feature; this command lowers the
// mark to the host's current clock. It needs host access and the database to itself (every
// replica stopped: running replicas keep the old mark in memory and would write it back),
// and it is recorded in the audit chain before it changes anything.
package admin

import (
	"context"
	"errors"
	"fmt"
	"time"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/spf13/cobra"
)

// licenseClockResetEventType is the audit event of a reset.
const licenseClockResetEventType = "admin.license_clock_reset"

var licenseClockResetDryRun bool

var licenseClockResetCmd = &cobra.Command{
	Use:   "license-clock-reset",
	Short: "Lower the licence clock high-water mark to this host's clock after the clock ran ahead",
	Long: `The server records the latest time it has seen (the licence clock high-water mark)
and treats a host clock more than a day behind it as set back: a valid licence then
grants no commercial feature (secrets and the server are not affected). If the clock
once ran far ahead -- a bad NTP answer, a wrong BIOS date -- for more than a day, the
mark records that future time and the licence stays degraded after the clock is fixed.

This command sets the mark to this host's current clock. FIRST correct the host clock:
the command trusts it. It changes nothing when no mark is recorded or the mark is not
ahead of the host clock. A reset is written to the audit chain
(` + licenseClockResetEventType + `) before the mark changes; if that write fails nothing
changes.

Stop every server replica first: the command takes this tree's exclusive database lock
(on PostgreSQL the lock every replica holds), and a running replica would write its
in-memory mark back. --dry-run prints the decision without changing anything or writing
an audit event. No network access is needed.

Exit codes: 0 on success or nothing to do, 1 on any failure.`,
	RunE: runLicenseClockReset,
}

func init() {
	licenseClockResetCmd.Flags().BoolVar(&licenseClockResetDryRun, "dry-run", false, "Print the decision without changing the mark or writing an audit event")
	rootCmd.AddCommand(licenseClockResetCmd)
}

// licenseClockResetPlan is what a reset would do: change reports whether the mark moves,
// description is the audit and console text.
type licenseClockResetPlan struct {
	raw         string
	found       bool
	to          time.Time
	change      bool
	description string
}

// planLicenseClockReset decides from the stored mark (raw, found) and the host clock now.
// A mark that is not a time is replaced (the server ignores it, but it would be replaced at
// the next record anyway; replacing it here keeps the decision visible in the audit chain).
func planLicenseClockReset(raw string, found bool, now time.Time) licenseClockResetPlan {
	now = now.UTC()
	p := licenseClockResetPlan{raw: raw, found: found, to: now}
	const prefix = "keyorix-server admin license-clock-reset: "
	if !found {
		p.description = prefix + "no licence clock mark is recorded; nothing to do"
		return p
	}
	mark, err := time.Parse(time.RFC3339Nano, raw)
	switch {
	case err != nil:
		p.change = true
		p.description = fmt.Sprintf(prefix+"replacing an unreadable licence clock mark with the host clock %s", now.Format(time.RFC3339))
	case !mark.After(now):
		p.description = fmt.Sprintf(prefix+"the licence clock mark %s is not ahead of the host clock %s; nothing to do",
			mark.UTC().Format(time.RFC3339), now.Format(time.RFC3339))
	default:
		p.change = true
		p.description = fmt.Sprintf(prefix+"lowering the licence clock mark from %s to the host clock %s (%s back)",
			mark.UTC().Format(time.RFC3339), now.Format(time.RFC3339), mark.Sub(now).Round(time.Minute))
	}
	return p
}

// errLicenseClockMarkMoved is the refusal when the mark changed between the read and the
// write (something else wrote it: a replica that was not stopped).
var errLicenseClockMarkMoved = errors.New("the licence clock mark changed while this command ran (is a server replica still running?); nothing was changed, stop every replica and run it again")

// applyLicenseClockReset writes p.to over exactly the value the plan read.
func applyLicenseClockReset(ctx context.Context, store license.ClockMarkStore, p licenseClockResetPlan) error {
	swapped, err := store.CompareAndSetSystemMetadata(ctx, license.ClockMarkKey, p.raw, p.found, p.to.Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("write the licence clock mark: %w", err)
	}
	if !swapped {
		return errLicenseClockMarkMoved
	}
	return nil
}

func runLicenseClockReset(cmd *cobra.Command, args []string) error {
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
	var plan licenseClockResetPlan
	if err := withUsableStorage(cfg, func(store corestorage.Storage) error {
		raw, found, rerr := store.GetSystemMetadata(ctx, license.ClockMarkKey)
		if rerr != nil {
			return fmt.Errorf("read the licence clock mark: %w", rerr)
		}
		plan = planLicenseClockReset(raw, found, time.Now())
		return nil
	}); err != nil {
		return err
	}
	if !plan.change {
		fmt.Println(plan.description)
		return nil
	}
	if licenseClockResetDryRun {
		fmt.Println("dry run, nothing changed: " + plan.description)
		return nil
	}
	return runAuditedAdminAction(cfg, licenseClockResetEventType, plan.description, func() error {
		return withUsableStorage(cfg, func(store corestorage.Storage) error {
			return applyLicenseClockReset(ctx, store, plan)
		})
	})
}
