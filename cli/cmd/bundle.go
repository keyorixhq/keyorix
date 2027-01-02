// bundle.go ports `keyorix bundle verify`/`import` (docs/cli-split-inventory.md §7 PR 10):
// air-gap update-bundle verification and staging, fully offline. `bundle build` (assembling
// and signing a release bundle with the offline signing key) is deliberately NOT ported here
// -- it is maintainer-only release tooling that must never ship in a customer-facing binary,
// so it stays in the old CLI (internal/cli/bundle) even after Phase 5. Both subcommands call
// pkg/bundleverify directly (a public leaf package with no internal/core, internal/storage,
// internal/config, or cloud-SDK imports -- FINISH-SPLIT step 2's whole point) rather than
// reimplementing verification here, per the explicit decision not to duplicate this logic.
//
// One real behavior difference from the old CLI's `import`: --deployment-id is now an
// explicit flag instead of being auto-read from a local server config file. The old CLI's
// configuredDeploymentID() read internal/config, which this module cannot import; an
// air-gapped operator staging a bundle onto a server they don't have local config access to
// is the common case anyway, so an explicit flag is no worse in practice and removes an
// implicit dependency on running this command from the same host as the server.
package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/cli/internal/cliout"
	"github.com/keyorixhq/keyorix/cli/internal/cliversion"
	"github.com/keyorixhq/keyorix/cli/internal/regularfile"
	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

var bundleCmd = &cobra.Command{
	Use:   "bundle",
	Short: "Air-gap update bundles: verify and import offline",
	Long: `Verify and stage Keyorix air-gap update bundles.

A bundle is a single signed tarball carrying a release's artifacts, pinned by sha256 in a
manifest that is signed with an offline ed25519 key. An air-gapped operator carries the
file across the gap and verifies it offline against the public key embedded in this binary
at build time -- trust follows a pinned chain, never a key shipped inside the bundle.
"bundle build" (signing a new release) is maintainer-only tooling and lives in the old CLI.`,
}

func init() {
	rootCmd.AddCommand(bundleCmd)
}

var (
	bundleVerifyInstalled  string
	bundleVerifyForce      bool
	bundleImportDest       string
	bundleImportInstalled  string
	bundleImportForce      bool
	bundleImportLicense    string
	bundleImportDeployment string
	bundleImportResetState bool
	bundleImportAllowOlder bool
	bundleImportVariant    string
	bundleImportServerConf string

	// bundleTrustRegistry loads the keys bundles and licenses are verified against: the ones
	// embedded at build time. Tests substitute a registry holding their own keys.
	bundleTrustRegistry = trust.DefaultRegistry
	// bundleNow is the clock the release-age line is computed against.
	bundleNow = time.Now
	// bundleLicenseNow is the host clock the licence is judged against (never below
	// bundleLicenseFloor).
	bundleLicenseNow = time.Now
	// bundleBuildFloor is the build date compiled into this CLI (FABLE-INFOSEC-LICENSE-1 F3).
	bundleBuildFloor = func() time.Time { return licenseverify.BuildTimeFloor(cliversion.BuildDate) }
)

var bundleVerifyCmd = &cobra.Command{
	Use:          "verify <bundle>",
	Short:        "Verify a bundle offline against the embedded pinned key and component digests",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runBundleVerify,
}

var bundleImportCmd = &cobra.Command{
	Use:   "import <bundle>",
	Short: "Verify a bundle offline and stage its artifacts into a directory",
	Long: `Verify a bundle offline and stage its artifacts into a directory.

Import is a commercial feature: the license passed with --license must grant it. The
license is judged by this host's clock, but never at a time earlier than the build date of
this CLI or the release date of the last verified import recorded in --dest (or kept for
--dest in the install-state record outside it): a clock set back below either is judged at it,
with a WARNING. This command reads no recorded server
time, so a clock set back by less than that is not detected.

The grace period after the license's end date is the server's: pass the server's config file
with --server-config to use its license.grace_hours; without it, 14 days. --server-config
also supplies license.deployment_id when --deployment-id is not given; both given and
different is an error.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runBundleImport,
}

func init() {
	bundleVerifyCmd.Flags().StringVar(&bundleVerifyInstalled, "installed-version", "",
		"currently-installed version, to enforce no-downgrade / min-upgrade-from (required unless --force)")
	bundleVerifyCmd.Flags().BoolVar(&bundleVerifyForce, "force", false,
		"proceed without --installed-version (dangerous -- skips the no-downgrade / anti-skip check, verifies signature and digests only)")

	bundleImportCmd.Flags().StringVar(&bundleImportDest, "dest", "", "directory to stage verified artifacts into (required)")
	bundleImportCmd.Flags().StringVar(&bundleImportInstalled, "installed-version", "",
		"currently-installed version, to enforce no-downgrade / min-upgrade-from (required on a first import into --dest, unless --force)")
	bundleImportCmd.Flags().BoolVar(&bundleImportForce, "force", false,
		"proceed without --installed-version on a first import into --dest (dangerous -- skips the no-downgrade / anti-skip check; "+
			"the replay floor still applies, see --allow-older-bundle)")
	bundleImportCmd.Flags().StringVar(&bundleImportLicense, "license", "", "path to the installed license token (bundle import is a commercial feature)")
	bundleImportCmd.Flags().StringVar(&bundleImportDeployment, "deployment-id", "", "this deployment's configured license.deployment_id, if the license is deployment-bound")
	bundleImportCmd.Flags().StringVar(&bundleImportServerConf, "server-config", "",
		"the server's config file: the license is judged with its license.grace_hours (default 14 days) and, without --deployment-id, its license.deployment_id, as the server judges it")
	bundleImportCmd.Flags().BoolVar(&bundleImportResetState, "reset-install-state", false,
		"acknowledge that --dest's install state was intentionally reset (e.g. --dest was deliberately "+
			"cleared or recreated): required when the external install-state record disagrees with --dest "+
			"itself, otherwise refused as a possible downgrade-reset attempt")
	bundleImportCmd.Flags().BoolVar(&bundleImportAllowOlder, "allow-older-bundle", false,
		"import a bundle whose version is older than this CLI's own version (refused otherwise as a possible "+
			"replay of an old signed release); the override is printed in the command output. No other flag, "+
			"state reset or new --dest lifts this check")
	bundleImportCmd.Flags().StringVar(&bundleImportVariant, "server-variant", "",
		"the server build --dest is for: "+bundleverify.VariantStandard+" or "+bundleverify.VariantAirgap+
			" (required); a bundle signed for the other variant is refused")
	_ = bundleImportCmd.MarkFlagRequired("dest")
	_ = bundleImportCmd.MarkFlagRequired("server-variant")

	bundleCmd.AddCommand(bundleVerifyCmd)
	bundleCmd.AddCommand(bundleImportCmd)
}

func runBundleVerify(cmd *cobra.Command, args []string) error {
	reg, err := bundleTrustRegistry()
	if err != nil {
		return fmt.Errorf("load trusted keys: %w", err)
	}
	reg.RaiseTimeFloor(bundleBuildFloor()) // a key's validity end is never judged before this CLI was built

	f, _, err := regularfile.Open("bundle", args[0])
	if err != nil {
		return fmt.Errorf("open bundle: %w", err)
	}
	defer func() { _ = f.Close() }()

	m, err := bundleverify.Verify(f, reg)
	if err != nil {
		return fmt.Errorf("verification failed (fail-closed): %w", err)
	}
	if err := requireBundleVerifyInstalledVersion(); err != nil {
		return err
	}
	if err := m.CheckUpgrade(bundleVerifyInstalled); err != nil {
		return err
	}

	fmt.Printf("Bundle verified\n")
	fmt.Printf("  version:    %s\n", cliout.SanitizeForTerminal(m.Version))
	fmt.Printf("  server:     %s %s\n", cliout.SanitizeForTerminal(m.Product), cliout.SanitizeForTerminal(m.ServerVariant))
	fmt.Printf("  signed by:  key-id %s (trusted, embedded)\n", cliout.SanitizeForTerminal(m.KeyID))
	printReleaseAge(m, "  released:   ")
	if m.MinUpgradeFrom != "" {
		fmt.Printf("  min from:   %s\n", cliout.SanitizeForTerminal(m.MinUpgradeFrom))
	}
	fmt.Printf("  components: %d (all digests match)\n", len(m.Components))
	for _, c := range m.Components {
		fmt.Printf("    - %s\n", cliout.SanitizeForTerminal(c.Path))
	}
	if floor := replayFloor(); floor != "" {
		if below, ferr := m.BelowReplayFloor(floor); ferr == nil && below {
			fmt.Fprintf(os.Stderr, "WARNING: bundle %s is older than this CLI (%s): `bundle import` refuses it as a possible "+
				"replay of an old release unless --allow-older-bundle is given.\n", cliout.SanitizeForTerminal(m.Version), floor)
		}
	}
	return nil
}

func runBundleImport(cmd *cobra.Command, args []string) error {
	if bundleImportDest == "" {
		return usageErrorf("--dest is required")
	}
	if bundleImportVariant != bundleverify.VariantStandard && bundleImportVariant != bundleverify.VariantAirgap {
		return usageErrorf("--server-variant must be %s or %s", bundleverify.VariantStandard, bundleverify.VariantAirgap)
	}
	reg, err := bundleTrustRegistry()
	if err != nil {
		return fmt.Errorf("load trusted keys: %w", err)
	}

	// Commercial gate (ADR-065 Phase 2c): `bundle import` -- staging an update for an
	// air-gapped rollout -- is the first license-gated feature. `bundle verify` stays free.
	if err := requireAirgapUpdates(reg); err != nil {
		return err
	}
	if err := requireBundleImportInstalledVersion(); err != nil {
		return err
	}

	f, _, err := regularfile.Open("bundle", args[0])
	if err != nil {
		return fmt.Errorf("open bundle: %w", err)
	}
	defer func() { _ = f.Close() }()

	floor := replayFloor()
	res, err := bundleverify.Import(f, reg, bundleImportDest, bundleverify.ImportOptions{
		InstalledVersion:      bundleImportInstalled,
		AcknowledgeReset:      bundleImportResetState,
		ReplayFloor:           floor,
		AllowBelowReplayFloor: bundleImportAllowOlder,
		ServerVariant:         bundleImportVariant,
	})
	if errors.Is(err, bundleverify.ErrAfterCommit) {
		printImportAudit(res, floor)
		rerun := "re-run the same command"
		if errors.Is(err, bundleverify.ErrExternalRecordWrite) {
			rerun = "fix the cause, then re-run the same command with --reset-install-state"
		}
		return fmt.Errorf("import incomplete: %w. Verified components are already (or partly) in %s; %s "+
			"to finish the import", err, bundleImportDest, rerun)
	}
	if err != nil {
		if errors.Is(err, bundleverify.ErrBelowReplayFloor) {
			return fmt.Errorf("import refused (fail-closed, nothing staged): %w. Import a bundle at least as new as this "+
				"CLI, or, if you really mean to install this older release, re-run with --allow-older-bundle", err)
		}
		if errors.Is(err, bundleverify.ErrInstallStateReset) {
			return fmt.Errorf("import failed (fail-closed, nothing staged): %w. If --dest's install state was "+
				"intentionally reset, re-run with --reset-install-state to proceed; otherwise treat "+
				"this as a possible downgrade attempt and investigate before proceeding", err)
		}
		if errors.Is(err, bundleverify.ErrPreviousKeyNotTrusted) {
			return fmt.Errorf("import refused (fail-closed, nothing staged): %w. The update signing key was rotated "+
				"since that import and nothing outside --dest vouches for the record it left. Move %s aside and "+
				"import into a new, empty --dest (same path: add --reset-install-state and --installed-version "+
				"<running version>). Only if that key was retired on schedule, not after a compromise, you may "+
				"instead run this import once with a CLI that trusts both the old and the new key", err, bundleImportDest)
		}
		if errors.Is(err, bundleverify.ErrPreviousManifest) {
			return fmt.Errorf("import refused (fail-closed, nothing staged): %w. The files the previous import left "+
				"cannot be identified safely, so they would not be cleaned up", err)
		}
		return fmt.Errorf("import failed (fail-closed, nothing staged on a verify failure): %w", err)
	}
	m := res.Manifest

	fmt.Printf("Imported %s -- staged %d verified components under %s\n", cliout.SanitizeForTerminal(m.Version), len(m.Components), bundleImportDest)
	fmt.Printf("  server:    %s %s\n", cliout.SanitizeForTerminal(m.Product), cliout.SanitizeForTerminal(m.ServerVariant))
	fmt.Printf("  signed by: key-id %s (trusted, embedded)\n", cliout.SanitizeForTerminal(m.KeyID))
	printReleaseAge(m, "  released:  ")
	for _, c := range m.Components {
		fmt.Printf("    - %s\n", cliout.SanitizeForTerminal(c.Path))
	}
	printImportAudit(res, floor)
	fmt.Printf("\nNext (operator-controlled rollout -- Keyorix never pushes to your registry):\n")
	fmt.Printf("  1. Load images into your internal registry, e.g.:\n")
	fmt.Printf("       for img in %s/images/*; do docker load -i \"$img\"; done\n", bundleImportDest)
	fmt.Printf("  2. Apply CRDs and run the Helm upgrade from the staged charts:\n")
	fmt.Printf("       kubectl apply -f %s/crds/   # if present\n", bundleImportDest)
	fmt.Printf("       helm upgrade keyorix %s/charts/keyorix-*.tgz\n", bundleImportDest)
	return nil
}

// printImportAudit prints the replay-floor override and the stale-file outcome of an import,
// on success and when the import failed after its components were committed.
func printImportAudit(res *bundleverify.ImportResult, floor string) {
	if res == nil {
		return
	}
	if res.ReplayFloorOverridden {
		fmt.Printf("  replay floor: OVERRIDDEN by --allow-older-bundle (bundle %s is older than this CLI %s)\n", cliout.SanitizeForTerminal(res.BundleVersion), floor)
		fmt.Fprintf(os.Stderr, "WARNING: --allow-older-bundle imported %s, which is older than this CLI (%s).\n", cliout.SanitizeForTerminal(res.BundleVersion), floor)
	}
	if res.PreviousKeyRetired != "" {
		fmt.Printf("  previous import: %s\n", cliout.SanitizeForTerminal(res.PreviousKeyRetired))
	}
	if len(res.StaleRemoved) > 0 {
		fmt.Printf("  removed %d file(s) the previous import staged and this release no longer ships:\n", len(res.StaleRemoved))
		for _, p := range res.StaleRemoved {
			fmt.Printf("    - %s\n", cliout.SanitizeForTerminal(p))
		}
	}
	for _, p := range res.StaleKept {
		fmt.Fprintf(os.Stderr, "WARNING: left in place, remove it by hand if it is not yours: %s\n", cliout.SanitizeForTerminal(p))
	}
}

func requireAirgapUpdates(reg *trust.KeyRegistry) error {
	var token string
	if bundleImportLicense != "" {
		b, err := regularfile.ReadFile("license file", bundleImportLicense)
		if err != nil {
			return fmt.Errorf("read license: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	conf, err := serverConfigLicense(bundleImportServerConf)
	if err != nil {
		return err
	}
	deployment, err := deploymentFor(bundleImportDeployment, conf)
	if err != nil {
		return err
	}
	floor, source := bundleLicenseFloor(reg)
	st := licenseverify.EvaluateWithClock(token, reg, deployment, conf.Grace,
		licenseverify.Clock{Now: bundleLicenseNow(), Floor: floor, FloorSource: source})
	if st.HasFeature(licenseverify.FeatureAirgapUpdates) {
		if st.Reason != "" {
			fmt.Fprintf(os.Stderr, "license: %s\n", cliout.SanitizeForTerminal(st.Reason))
		}
		return nil
	}
	why := ""
	if st.Reason != "" {
		why = " (" + cliout.SanitizeForTerminal(st.Reason) + ")"
	}
	return fmt.Errorf("`bundle import` is a commercial feature (%q) and %s%s. Install a license that grants it "+
		"with `keyorix license install` and pass it via --license, or check `keyorix license status`. "+
		"`bundle verify` remains available without a license",
		licenseverify.FeatureAirgapUpdates, st.FeatureRefusal(licenseverify.FeatureAirgapUpdates), why)
}

// bundleLicenseFloor is the time the licence is never judged below (FABLE-INFOSEC-LICENSE-1
// F3, SUPPLY-1 F5): the later of this CLI's build date and the signed released_at of the
// last import recorded in --dest, when that record still verifies against reg, or the latest
// release date the install-state record outside --dest kept for it (bundleverify.
// RecordedReleaseFloor), whichever is latest. None is stored where a restored backup or an
// edited database row could lower it, and a user who can write --dest but not the install-state
// directory cannot lower it by swapping in an older signed record. The bundle being imported is
// not used: the licence is checked before it is verified.
//
// The floor is raised on reg too (LICENSE-TAILS-1), so the validity end of the licence key and
// of the update key that verifies the bundle afterwards is judged at it.
func bundleLicenseFloor(reg *trust.KeyRegistry) (time.Time, string) {
	floor, source := bundleBuildFloor(), "the build date of this CLI"
	if released, ok := bundleverify.VerifiedReleasedAt(bundleImportDest, reg); ok && released.After(floor) {
		floor, source = released.UTC(), "the release date of the last verified import in --dest"
	}
	// The install-state record outside --dest keeps the latest release date imported there, so
	// swapping an older signed record into --dest cannot lower the floor (BUNDLE-DEST-ROLLBACK-1).
	if recorded, ok := bundleverify.RecordedReleaseFloor(bundleImportDest); ok && recorded.After(floor) {
		floor, source = recorded, "the release date recorded outside --dest for its latest import"
	}
	reg.RaiseTimeFloor(floor)
	return floor, source
}

// serverLicense is the licence part of the server config file named by --server-config.
type serverLicense struct {
	Grace        time.Duration // license.grace_hours through licenseverify.GraceFromHours
	DeploymentID string        // license.deployment_id, "" when unset
}

// serverConfigLicense reads the licence settings of the server config file at path
// (FABLE-INFOSEC-LICENSE-1 F5, LICENSE-TAILS-1): license.grace_hours through
// licenseverify.GraceFromHours, the conversion the server uses, and license.deployment_id, so
// the CLI and the server judge one licence alike. An empty path is the default: 14 days and no
// deployment id. A file that was named but cannot be read or parsed is an error: guessing the
// default could refuse what the server would allow, or the reverse. `bundle import`, `license
// install` and `license status` all read it here.
func serverConfigLicense(path string) (serverLicense, error) {
	if strings.TrimSpace(path) == "" {
		return serverLicense{Grace: licenseverify.DefaultGrace}, nil
	}
	b, err := regularfile.ReadFile("server config file", path)
	if err != nil {
		return serverLicense{}, fmt.Errorf("read --server-config: %w", err)
	}
	var cfg struct {
		License struct {
			GraceHours   int    `yaml:"grace_hours"`
			DeploymentID string `yaml:"deployment_id"`
		} `yaml:"license"`
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return serverLicense{}, fmt.Errorf("parse --server-config %q: %w", path, err)
	}
	return serverLicense{Grace: licenseverify.GraceFromHours(cfg.License.GraceHours), DeploymentID: cfg.License.DeploymentID}, nil
}

// deploymentFor is the deployment id a licence is checked against: --deployment-id, or else
// license.deployment_id of --server-config. Both set and different is an error, not a silent
// pick: either choice could judge the licence differently from the server.
func deploymentFor(flag string, conf serverLicense) (string, error) {
	switch {
	case flag == "":
		return conf.DeploymentID, nil
	case conf.DeploymentID != "" && conf.DeploymentID != flag:
		return "", usageErrorf("--deployment-id %q differs from license.deployment_id %q in --server-config: pass one, or make them agree",
			flag, conf.DeploymentID)
	default:
		return flag, nil
	}
}

func requireBundleVerifyInstalledVersion() error {
	bundleVerifyInstalled = strings.TrimSpace(bundleVerifyInstalled)
	if bundleVerifyInstalled != "" {
		return nil
	}
	if !bundleVerifyForce {
		return usageErrorf("--installed-version is required to check the no-downgrade / anti-skip " +
			"(min-upgrade-from) guarantees for this deployment: pass --installed-version " +
			"<currently-running-version>. Re-run with --force to verify only the signature and " +
			"component digests, with no downgrade check")
	}
	fmt.Fprintln(os.Stderr, "WARNING: --installed-version was not supplied -- proceeding with --force means "+
		"the no-downgrade and anti-skip (min-upgrade-from) checks are SKIPPED for this verification.")
	return nil
}

func requireBundleImportInstalledVersion() error {
	bundleImportInstalled = strings.TrimSpace(bundleImportInstalled)
	if bundleImportInstalled != "" {
		return nil
	}
	_, hasMarker, err := bundleverify.PersistedInstalledVersionAllowingReset(bundleImportDest, bundleImportResetState)
	if err != nil {
		if errors.Is(err, bundleverify.ErrInstallStateReset) {
			return fmt.Errorf("import failed (fail-closed): %w. If --dest's install state was "+
				"intentionally reset, re-run with --reset-install-state to proceed; otherwise treat "+
				"this as a possible downgrade attempt and investigate before proceeding", err)
		}
		return fmt.Errorf("import failed (fail-closed, nothing staged on a verify failure): %w", err)
	}
	if hasMarker {
		return nil
	}
	if !bundleImportForce {
		return usageErrorf("--installed-version is required: no prior import was recorded at %q, so there is "+
			"nothing to anchor the no-downgrade / anti-skip (min-upgrade-from) check against. Pass "+
			"--installed-version <currently-running-version>. If this really is a first install with "+
			"nothing yet to protect, re-run with --force to proceed without a downgrade check",
			bundleImportDest)
	}
	fmt.Fprintf(os.Stderr, "WARNING: --installed-version was not supplied and no prior import was found at %s "+
		"-- proceeding with --force means the no-downgrade and anti-skip (min-upgrade-from) checks are "+
		"SKIPPED for this import.\n", bundleImportDest)
	return nil
}

// replayFloor is the oldest bundle version `bundle import` accepts: this CLI's own release
// version. An unstamped developer build ("dev") has none; that is said on stderr, since the
// replay check is then skipped.
func replayFloor() string {
	v := strings.TrimSpace(cliversion.Version)
	if bundleverify.ValidVersion(v) {
		return v
	}
	fmt.Fprintf(os.Stderr, "NOTE: this CLI build carries no release version (%q), so the replay floor "+
		"(refusing bundles older than the CLI) is not applied.\n", v)
	return ""
}

// printReleaseAge prints the signed released_at and its age, and warns on stderr when the
// bundle is older than bundleverify.ReleaseAgeWarnAfter or its age cannot be told.
func printReleaseAge(m *bundleverify.Manifest, label string) {
	age, known := m.Age(bundleNow())
	warnDays := int(bundleverify.ReleaseAgeWarnAfter.Hours() / 24)
	switch {
	case !known:
		fmt.Printf("%sunknown (the manifest carries no released_at)\n", label)
		fmt.Fprintln(os.Stderr, "WARNING: this bundle carries no release date, so its age cannot be checked.")
	case age < 0:
		fmt.Printf("%s%s (in the future: check this host's clock)\n", label, m.ReleasedAt.Format(time.RFC3339))
	default:
		days := int(age.Hours() / 24)
		fmt.Printf("%s%s (%d days ago)\n", label, m.ReleasedAt.Format(time.RFC3339), days)
		if age > bundleverify.ReleaseAgeWarnAfter {
			fmt.Fprintf(os.Stderr, "WARNING: this bundle was released %d days ago (more than %d): newer releases "+
				"probably exist. Check that your update channel still delivers bundles.\n", days, warnDays)
		}
	}
}
