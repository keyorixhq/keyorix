// license.go ports `keyorix license install`/`status` (docs/cli-split-inventory.md §7 PR
// 10): offline license installation and entitlement inspection. `license issue` (minting a
// signed token with the offline license-signing key) is deliberately NOT ported -- it is
// maintainer-only, Keyorix-internal tooling and stays in the old CLI. Both subcommands call
// pkg/licenseverify directly, the same public leaf package the server's Gate uses, rather
// than reimplementing evaluation here.
package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/cliout"
	"github.com/keyorixhq/keyorix/cli/internal/regularfile"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

var licenseCmd = &cobra.Command{
	Use:   "license",
	Short: "Offline license: install and check status",
	Long: `Install and inspect a Keyorix offline license.

A license is a compact signed token validated locally against the license public key
embedded in this binary at build time -- no phone-home. Enforcement is fail-safe: a missing,
expired, or invalid license degrades to the community baseline with a warning; it never
denies access to existing secrets or stops the server. "license issue" (minting a new
license) is maintainer-only tooling and lives in the old CLI.`,
}

func init() {
	rootCmd.AddCommand(licenseCmd)
}

var (
	licenseInstallDest       string
	licenseInstallDeployment string
	licenseInstallGraceHours int
	licenseInstallServerConf string

	licenseStatusFile       string
	licenseStatusDeployment string
	licenseStatusGraceHours int
	licenseStatusServerConf string
)

var licenseInstallCmd = &cobra.Command{
	Use:          "install <token-file>",
	Short:        "Validate a license token and store it for the server to load",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runLicenseInstall,
}

var licenseStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the locally-evaluated license entitlement",
	Long: `Evaluate a license token offline against the license keys embedded in this binary and
print its state, licensee, plan, expiry and features.

Exit code 1 when the token is invalid or expired (it grants nothing); 0 when it is active,
expiring soon (still granting), or when no token is given (the community baseline).

This command reads no server state, so it judges the token by this host's clock alone. The
server also checks the clock against the latest time it has recorded and grants nothing
while the clock is more than a day behind it; that check is not made here, and the server's
startup log line is authoritative.

The grace period after the license's end date is the server's when the server's config file
is passed with --server-config (its license.grace_hours, and its license.deployment_id when
--deployment-id is not given); otherwise --grace-hours, default 14 days.`,
	SilenceUsage: true,
	RunE:         runLicenseStatus,
}

func init() {
	licenseInstallCmd.Flags().StringVar(&licenseInstallDest, "dest", "", "path to store the validated license token (required)")
	licenseInstallCmd.Flags().StringVar(&licenseInstallDeployment, "deployment-id", "", "this deployment's id, to check a bound license")
	licenseInstallCmd.Flags().IntVar(&licenseInstallGraceHours, "grace-hours", 0, graceHoursUsage)
	licenseInstallCmd.Flags().StringVar(&licenseInstallServerConf, "server-config", "", serverConfigUsage)
	_ = licenseInstallCmd.MarkFlagRequired("dest")

	licenseStatusCmd.Flags().StringVar(&licenseStatusFile, "license", "", "license token file to evaluate")
	licenseStatusCmd.Flags().StringVar(&licenseStatusDeployment, "deployment-id", "", "this deployment's id, to check a bound license")
	licenseStatusCmd.Flags().IntVar(&licenseStatusGraceHours, "grace-hours", 0, graceHoursUsage)
	licenseStatusCmd.Flags().StringVar(&licenseStatusServerConf, "server-config", "", serverConfigUsage)

	licenseCmd.AddCommand(licenseInstallCmd)
	licenseCmd.AddCommand(licenseStatusCmd)
}

func runLicenseInstall(cmd *cobra.Command, args []string) error {
	if licenseInstallDest == "" {
		return usageErrorf("--dest is required")
	}
	token, err := readLicenseToken(args[0])
	if err != nil {
		return err
	}
	// An empty or whitespace-only file evaluates to StateNone (not StateInvalid) and would
	// overwrite the installed licence with a newline: refuse before touching dest.
	if token == "" {
		return fmt.Errorf("refusing to install an empty license file: %s", args[0])
	}
	reg, err := trust.DefaultRegistry()
	if err != nil {
		return fmt.Errorf("load trusted keys: %w", err)
	}
	deployment, grace, err := licenseJudgement(cmd, licenseInstallServerConf, licenseInstallDeployment, licenseInstallGraceHours)
	if err != nil {
		return err
	}
	st := licenseverify.Evaluate(token, reg, deployment, time.Now().UTC(), grace)
	// Fail-safe: an expired or none-state license still installs (a later renewal activates
	// it), but never store an invalid token: unparseable, forged, bound to another
	// deployment, or issued after this host's clock (fix the clock, then install).
	if st.State == licenseverify.StateInvalid {
		return fmt.Errorf("refusing to install an invalid license: %s", st.Reason)
	}
	if err := writeLicenseFileNoFollow(licenseInstallDest, []byte(token+"\n")); err != nil {
		return fmt.Errorf("write license: %w", err)
	}
	fmt.Printf("Installed license for %q (plan %s) -> %s\n", st.Licensee, cliout.SanitizeForTerminal(st.Plan), licenseInstallDest)
	printLicenseStatus(st)
	return nil
}

func runLicenseStatus(cmd *cobra.Command, args []string) error {
	var token string
	if licenseStatusFile != "" {
		t, err := readLicenseToken(licenseStatusFile)
		if err != nil {
			return err
		}
		token = t
	}
	reg, err := trust.DefaultRegistry()
	if err != nil {
		return fmt.Errorf("load trusted keys: %w", err)
	}
	deployment, grace, err := licenseJudgement(cmd, licenseStatusServerConf, licenseStatusDeployment, licenseStatusGraceHours)
	if err != nil {
		return err
	}
	st := licenseverify.Evaluate(token, reg, deployment, time.Now().UTC(), grace)
	printLicenseStatus(st)
	return licenseStatusError(st)
}

// licenseStatusError is the exit status of `license status`: a script branches on it, so a
// token that grants nothing because it is invalid or expired is a failure (exit 1), not a
// status like any other. No token (none) is the community baseline and exits 0.
func licenseStatusError(st licenseverify.Status) error {
	if st.State == licenseverify.StateInvalid || st.State == licenseverify.StateExpired {
		return withExitCode(exitFailure, fmt.Errorf("license is %s: %s", st.State, st.Reason))
	}
	return nil
}

func printLicenseStatus(st licenseverify.Status) {
	fmt.Printf("  state:    %s\n", cliout.SanitizeForTerminal(string(st.State)))
	if st.Licensee != "" {
		fmt.Printf("  licensee: %s\n", cliout.SanitizeForTerminal(st.Licensee))
	}
	if st.Plan != "" {
		fmt.Printf("  plan:     %s\n", cliout.SanitizeForTerminal(st.Plan))
	}
	if !st.NotAfter.IsZero() {
		fmt.Printf("  expires:  %s\n", st.NotAfter.UTC().Format(time.RFC3339))
	}
	if st.Grants() && len(st.Features) > 0 {
		fmt.Printf("  features: %s\n", cliout.SanitizeForTerminal(strings.Join(st.Features, ", ")))
	} else {
		fmt.Printf("  features: (community baseline -- no commercial features)\n")
	}
	if st.Reason != "" {
		fmt.Printf("  note:     %s\n", cliout.SanitizeForTerminal(st.Reason))
	}
}

func readLicenseToken(path string) (string, error) {
	b, err := regularfile.ReadFile("license file", path)
	if err != nil {
		return "", fmt.Errorf("read license token: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// graceOf converts a grace flag (hours) into a duration, defaulting to 14 days when unset.
// graceHoursUsage is the --grace-hours help. The cap is licenseverify.MaxGraceHours
// (LICENSE-CLOCK-1, #5756): Evaluate applies at most that much grace whatever is passed, so
// the number is read from there and cannot drift from what the verifier enforces.
var graceHoursUsage = fmt.Sprintf("post-expiry grace window in hours (default 336 = 14d; at most %d = 90d, larger values are capped)",
	licenseverify.MaxGraceHours)

func graceOf(hours int) time.Duration {
	return licenseverify.GraceFromHours(hours) // the server's conversion (F5)
}

const serverConfigUsage = "the server's config file: judge with its license.grace_hours and, without --deployment-id, its license.deployment_id (not with --grace-hours)"

// licenseJudgement is the deployment id and grace `license install/status` judge with
// (LICENSE-TAILS-1). With --server-config they are read as `bundle import` reads them
// (serverConfigLicense, deploymentFor); an unreadable named file is an error, never the
// default. --grace-hours together with --server-config is an error: one of the two would be
// ignored without notice.
func licenseJudgement(cmd *cobra.Command, serverConf, deploymentFlag string, graceHours int) (string, time.Duration, error) {
	if serverConf == "" {
		return deploymentFlag, graceOf(graceHours), nil
	}
	if cmd.Flags().Changed("grace-hours") {
		return "", 0, usageErrorf("pass either --grace-hours or --server-config, not both: --server-config already supplies license.grace_hours")
	}
	conf, err := serverConfigLicense(serverConf)
	if err != nil {
		return "", 0, err
	}
	deployment, err := deploymentFor(deploymentFlag, conf)
	if err != nil {
		return "", 0, err
	}
	return deployment, conf.Grace, nil
}

// writeLicenseFileNoFollow atomically replaces path with data: it writes a 0600 temp file
// in the same directory, syncs it and renames it over path, so a failing write (ENOSPC,
// EDQUOT, EFBIG) leaves the previously installed licence intact and the temp file is
// removed on every failure. A pre-existing symlink, directory or other non-regular file at
// the final component is refused (and never opened, so a FIFO cannot block); rename(2)
// replaces a symlink rather than following it, so a symlink swapped in after the check is
// not written through either. This module cannot import internal/securefiles (see
// pkg/bundleverify's own doc comment on the same tradeoff); a license token is sensitive
// but not secret-value material, and this narrower guarantee (final component only, not a
// full per-intermediate-directory walk) is judged sufficient for a single explicit
// operator-supplied --dest path.
func writeLicenseFileNoFollow(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	switch fi, lerr := os.Lstat(path); {
	case lerr == nil:
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to replace %s: not a regular file (%s)", path, fi.Mode().Type())
		}
	case !errors.Is(lerr, fs.ErrNotExist):
		return lerr
	}
	f, err := os.CreateTemp(dir, ".license-*.tmp") // 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
