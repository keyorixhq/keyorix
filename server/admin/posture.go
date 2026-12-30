package admin

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/solewriter"
	"github.com/keyorixhq/keyorix/internal/startup"
)

// postureFlag is `admin validate --posture` — reports every ADR-112 secure-
// baseline deviation and exits non-zero if any is found, instead of running
// the ordinary config/permissions/encryption/database validation above.
var postureFlag bool

func init() {
	validateCmd.Flags().BoolVar(&postureFlag, "posture", false, "Report every ADR-112 secure-baseline deviation and exit non-zero if any is found, instead of the ordinary validation")
}

// deviationOrigin says WHY a deviation is present, so an operator can tell
// "this install has not been hardened yet" from "someone turned this off".
// It changes how a deviation READS, never whether it counts: both values are
// counted toward the exit code. Keeping the distinction in the output rather
// than in the exit code is the whole correction to this report's first shape,
// which excluded a class of settings from counting at all.
type deviationOrigin string

const (
	// originExplicit: the config file asked for this state.
	originExplicit deviationOrigin = "explicit"
	// originShippedDefault: the weak state is what a config file that says
	// nothing gets. Still a deviation from the secure baseline -- the fix is to
	// change the default, not to stop reporting it.
	originShippedDefault deviationOrigin = "shipped-default"
)

// postureDeviation is one line of `admin validate --posture` output: a
// concrete, named reason the install does not match the ADR-112 secure
// baseline. EVERY deviation counts toward the command's exit code; only
// report.info lines do not.
type postureDeviation struct {
	category string
	detail   string
	origin   deviationOrigin
}

// postureReport is the full output of one `admin validate --posture` run.
type postureReport struct {
	deviations    []postureDeviation
	informational []string
	// warnings are findings worth an operator's attention that are NOT
	// deviations from the secure baseline: printed, never counted toward the
	// exit code.
	warnings []string
}

// warn records a finding that is shown but does not fail the command.
func (r *postureReport) warn(line string) {
	r.warnings = append(r.warnings, line)
}

// deviate records a deviation whose cause is an explicit config choice.
func (r *postureReport) deviate(category, detail string) {
	r.deviations = append(r.deviations, postureDeviation{category: category, detail: detail, origin: originExplicit})
}

// deviateShippedDefault records a deviation the install gets without asking
// for it. Counted identically to deviate -- see deviationOrigin.
func (r *postureReport) deviateShippedDefault(category, detail string) {
	r.deviations = append(r.deviations, postureDeviation{category: category, detail: detail, origin: originShippedDefault})
}

func (r *postureReport) info(line string) {
	r.informational = append(r.informational, line)
}

func runAdminValidatePosture(cfg *config.Config, configPath string) error {
	report := &postureReport{}

	explicit, err := config.ExplicitlySetPaths(configPath)
	if err != nil {
		return fmt.Errorf("posture check could not read the config file: %w", err)
	}
	// ValidateStartup (inside collectFilePermissionPosture) runs BEFORE
	// withUsableStorage below opens -- and may create -- the database, so a
	// missing database file is still reported as the problem it is.
	collectFilePermissionPosture(cfg, configPath, report)
	collectKeyFileSetPosture(cfg, report)
	collectBackupRefusalPosture(cfg, report)
	collectTLSPosture(cfg, report)
	collectServerCertificatePosture(cfg, report)
	collectDatabaseTLSPosture(cfg, report)
	collectKEKAgePosture(cfg, report)
	collectSingleWriterPosture(cfg, report)
	collectAuditAnchorPublicationPosture(cfg, report)

	// A database that cannot be queried is reported as a deviation of its own
	// and the report is still printed: everything collected above is real, and
	// discarding it would leave the operator with one error line instead of the
	// report (withUsableStorage's contract is to report the database distinctly,
	// not to fail the whole command over it). The command still fails.
	var fileGraceKnown bool
	var fileEnforcedSince string
	dbErr := withUsableStorage(cfg, func(store corestorage.Storage) error {
		coreService := core.NewKeyorixCore(store)
		ctx := context.Background()
		// #2908: decide the enable_file_permission_check grace period from the
		// same database facts the server's boot does, BEFORE the registry is
		// read below -- its insecure_skip_startup_validation entry reads the
		// grace flag this sets.
		var err error
		if fileEnforcedSince, err = resolveFilePermissionUpgradeGrace(ctx, cfg, store); err != nil {
			return err
		}
		fileGraceKnown = true
		inGrace, err := collectRequireMFAPosture(ctx, cfg, store, report)
		if err != nil {
			return err
		}
		if err := collectSSOOnlyAdminPosture(ctx, coreService, report); err != nil {
			return err
		}
		if err := collectSSOAdminLocalLoginPosture(ctx, coreService, report); err != nil {
			return err
		}
		if err := collectAdminMFAPosture(ctx, inGrace, coreService, report); err != nil {
			return err
		}
		collectBreakGlassReviewPosture(ctx, cfg, coreService, report)
		collectLegacyRoleGrantsPosture(ctx, cfg, coreService, report)
		return nil
	})
	if dbErr != nil {
		report.deviate("database", fmt.Sprintf("posture check could not query the database, so the require-MFA, SSO-only, SSO admin local sign-in, admin-MFA, break-glass review and legacy role grant checks and the enable_file_permission_check grace-period check were NOT evaluated: %v", dbErr))
	}
	collectPrivateCAExpiryPosture(cfg, report)
	collectSSOProviderPosture(cfg, report)
	collectInsecureSettingsPosture(cfg, explicit, report)
	collectStartupValidationStatePosture(cfg, fileGraceKnown, fileEnforcedSince, report)
	collectAuditDurabilityPosture(cfg, report)
	collectHardeningWarnings(cfg, report)
	collectIntegrityPosture(cfg, report)
	collectPQKEKWrapPosture(cfg, report)
	report.info(encryption.FIPS140ModeLine())
	if err := encryption.RunFIPSSelfTest(); err != nil {
		report.deviate("fips140", err.Error()) // the server refuses to start in this state
	} else {
		report.info(encryption.FIPSSelfTestPostureLine())
	}

	printPostureReport(report)

	if dbErr != nil {
		return fmt.Errorf("posture check could not query the database: %w", dbErr)
	}
	if len(report.deviations) > 0 {
		return fmt.Errorf("%d secure-baseline deviation(s) found", len(report.deviations))
	}
	return nil
}

// collectSingleWriterPosture reports storage.database.single_writer: always a
// visible line while it is on (with the emergency two-step), and a deviation
// when the installed write fence is incomplete or not ENABLE ALWAYS (a server
// start reinstalls it, and refuses to run without it).
func collectSingleWriterPosture(cfg *config.Config, report *postureReport) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rep, err := solewriter.InspectFence(ctx, cfg)
	if !cfg.Storage.Database.SingleWriter {
		if err == nil && rep.Triggers > 0 {
			report.info(fmt.Sprintf("single_writer: off, but %d write-fence trigger(s) from an earlier single_writer boot are still installed; the next server start removes them", rep.Triggers))
		}
		return
	}
	report.info(fmt.Sprintf("single_writer: on (storage.database.single_writer). The server is the only permitted writer of %d security tables; "+
		"direct database writes to them are refused while it runs, and revocations through the server take effect on the next request. "+
		"Emergency direct change: %s", len(solewriter.FencedTables), solewriter.EmergencySQL))
	switch {
	case err != nil:
		report.info(fmt.Sprintf("single_writer: the write fence could not be inspected: %v", err))
	case rep.Triggers == 0:
		report.info("single_writer: the write fence is not installed yet; the server installs it at start-up and refuses to start without it")
	case !rep.Complete():
		report.deviate("single_writer", fmt.Sprintf("the write fence is incomplete: %d of %d triggers present, %d ENABLE ALWAYS. Restart the server to reinstall it", rep.Triggers, rep.Expected, rep.Always))
	}
	if err == nil && rep.BelowSQL {
		report.deviate("single_writer", "the database role this server connects as is a superuser (or may run server programs or write server files). "+
			"Anyone holding its credentials can change the security tables below SQL, where neither the write fence nor its fingerprint sees it, "+
			"and the server would keep serving from its caches. Connect as a non-superuser role that owns the tables (docs/single-writer.md \"Residual risks\")")
	}
	if err == nil && len(rep.ForeignTriggers) > 0 {
		report.deviate("single_writer", fmt.Sprintf("trigger(s) that are not part of the write fence are installed on security tables (%s). "+
			"Such a trigger can change a row after the fence has let it through, so a single-writer server does not trust its caches while one exists. "+
			"Drop them, and grant other roles SELECT, INSERT, UPDATE, DELETE only, never TRIGGER (docs/single-writer.md \"Residual risks\")", strings.Join(rep.ForeignTriggers, ", ")))
	}
	if err == nil && rep.HolderLive {
		report.info(fmt.Sprintf("single_writer: a server holds the single-writer lock (backend pid %d)", rep.HolderPID))
	}
}

// collectInsecureSettingsPosture reports EVERY item-2 registry entry currently
// in effect as a deviation. No entry is excluded, and nothing about how a
// setting is NAMED affects whether it counts.
//
// The first shape of this function skipped any entry whose Describe contained
// the substring "NEEDS ANDREI" -- the marker the registry uses for a setting
// whose insecure_ rename needs a product decision -- and recorded it as
// uncounted informational instead. That was wrong in two separate ways, and
// the coordinator's review of this PR caught both:
//
//  1. It defeated the report. The marker covered THIRTEEN entries, including
//     encryption-at-rest disabled, database TLS disabled (ssl_mode=disable), a
//     forgeable Shamir KEK commitment, unauthenticated /metrics and
//     log-delivered setup links. An install with encryption at rest switched
//     off printed "No deviations found." and exited 0, and nothing else caught
//     it: collectKeyFileSetPosture early-returns when encryption is off, for
//     the good reason that there is then no key material to check. A report
//     whose one job is answering "does this install match the secure baseline"
//     answered yes for an install storing every secret in plaintext.
//
//  2. The mechanism was unsound regardless of which entries it hit. Keying
//     security control flow on a prose match against a human-readable
//     description string means any future entry whose Describe happens to
//     contain that phrase silently stops counting -- a reviewer editing a
//     sentence could switch off a deviation without touching a line of logic.
//
// The review suggested scoping the exclusion to the defensible shipped-template
// cases via an explicit per-entry registry field. Andrei's instruction is
// stronger, and is what is implemented: every insecure setting counts as a
// deviation, whether or not its naming is settled. So there is no exclusion
// field to key on, and no way to add one by accident.
//
// What a shipped template needs is honesty about WHY, not an exemption, so the
// origin distinction does that job instead: a weakening that is simply the
// current default reads as "shipped-default" and still counts. If a shipped
// config template exits non-zero here, the install genuinely does not match
// the secure baseline, and the fix is to change the default (which is what the
// rest of ADR-112 is for) rather than to stop reporting it.
func collectInsecureSettingsPosture(cfg *config.Config, explicit map[string]bool, report *postureReport) {
	for _, s := range config.InsecureSettingsRegistry {
		if !s.InEffect(cfg) {
			continue
		}
		// The value says WHICH weak state, where an entry has more than one
		// (#2908: insecure_skip_startup_validation is "off" or "grace-warn-only").
		detail := fmt.Sprintf("%s is in effect (%s) — %s", s.Name, s.Value(cfg), s.Describe)
		if reason := s.PendingOptIn(cfg); reason != "" {
			// Not in effect: the server refuses this state. Still a deviation from
			// the secure baseline, so it is reported, worded from what is configured.
			detail = fmt.Sprintf("%s %s — %s", s.Name, reason, s.Describe)
		}
		if s.Name == allowUnsafeFilePermissionsSetting {
			detail += secretFilesNamedIn(cfg, secretFilesOnAllowUnsafeLine)
		}
		// Origin is a fact about the config FILE: explicit when it writes one
		// of the paths this entry reads, shipped-default when it is silent and
		// the weak state is what Load resolves the absent key to. Not keyed on
		// any Describe text (the first shape matched "NEEDS ANDREI", which
		// labelled production.yaml's explicit require_transport_tls: false a
		// shipped default).
		if !writesAnyOf(explicit, weakSourcePaths(s, cfg)) {
			report.deviateShippedDefault("insecure-setting", detail)
			continue
		}
		report.deviate("insecure-setting", detail)
	}
}

// weakSourcePaths narrows s.SourcePaths to the keys behind the side that is
// actually weak. Most entries read one state from all their paths, so every
// path counts. A few read one key per listener or channel and are weak when ANY
// side is: with those, a file that secures one side and says nothing about the
// other must not make the silent side read "explicit" (the shipped default
// weakened it, not the file).
func weakSourcePaths(s config.InsecureSetting, cfg *config.Config) []string {
	narrow, ok := perSideSourcePaths[s.Name]
	if !ok {
		return s.SourcePaths
	}
	return narrow(cfg)
}

// perSideSourcePaths maps a registry entry Name to the keys of its weak side(s)
// in cfg. TestPostureOrigin_MultiPathEntriesAreNarrowedOrExempt keeps this table
// and multiPathUnnarrowed complete.
var perSideSourcePaths = map[string]func(*config.Config) []string{
	"server.insecure_disable_api_ratelimit": func(c *config.Config) []string {
		var p []string
		if !c.Server.HTTP.RateLimit.Enabled {
			p = append(p, "server.http.ratelimit.enabled")
		}
		if !c.Server.GRPC.RateLimit.Enabled {
			p = append(p, "server.grpc.ratelimit.enabled")
		}
		return p
	},
	"server.insecure_allow_unauthenticated_metrics": func(c *config.Config) []string {
		var p []string
		for _, side := range []struct {
			name string
			cfg  config.ServerInstanceConfig
		}{{"http", c.Server.HTTP}, {"grpc", c.Server.GRPC}} {
			if tok, err := side.cfg.ResolveMetricsToken(); err != nil || tok == "" {
				p = append(p, "server."+side.name+".metrics_token", "server."+side.name+".metrics_token_file")
			}
		}
		return p
	},
	"credential_delivery.insecure_allow_plaintext_smtp": func(c *config.Config) []string {
		var p []string
		if c.CredentialDelivery.SMTP.TLS == "none" {
			p = append(p, "credential_delivery.smtp.tls")
		}
		if c.Notifications.Email.TLS == "none" {
			p = append(p, "notifications.email.tls")
		}
		return p
	},
	// A Shamir provider without a commitment is weak by OMISSION, on the
	// primary or on a fallback: only the key of the provider that lacks it can
	// be the file's doing.
	"storage.encryption.key_provider.insecure_omit_shamir_commitment_check": func(c *config.Config) []string {
		const base = "storage.encryption.key_provider."
		weak := func(kp config.KeyProviderConfig) bool {
			return kp.Type == "shamir" && strings.TrimSpace(kp.ShamirCommitment) == ""
		}
		var p []string
		kp := c.Storage.Encryption.KeyProvider
		if weak(kp) {
			p = append(p, base+"shamir_commitment")
		}
		if slices.ContainsFunc(kp.Fallbacks, weak) {
			p = append(p, base+"fallbacks.shamir_commitment")
		}
		return p
	},
}

// multiPathUnnarrowed lists the registry entries with several SourcePaths that
// deliberately keep "any path counts", each with the reason.
var multiPathUnnarrowed = map[string]string{
	"storage.encryption.key_provider.insecure_allow_kms_context_fallback": "weak only when the flag is written true on the primary or a fallback, so the weak side is always a key the file wrote",
	"storage.encryption.key_provider.insecure_allow_weaker_kek_fallback":  "weak only when the flag is written true on the primary or a fallback, so the weak side is always a key the file wrote",
	"server.insecure_disable_max_request_body_cap":                        "weak only when a cap is written negative (the default is a 10 MiB cap), so the weak side is always a key the file wrote",
	"storage.database.insecure_disable_database_tls":                      "ssl_mode and dsn describe ONE connection; the dsn's sslmode wins when present, so whichever the operator wrote is the one that decides",
	"storage.database.insecure_allow_plaintext_database_fallback":         "same single connection as insecure_disable_database_tls (pgx's own default for a dsn without sslmode is prefer, and the operator wrote that dsn)",
	"storage.encryption.insecure_disable_encryption_at_rest":              "one state, two keys: enabled false (written or the default) is the weak state, and the server runs it only when the opt-out is written true, so a running server's deviation always has a key the file wrote",
}

// writesAnyOf reports whether the config file (explicit, from
// config.ExplicitlySetPaths) writes any of paths.
func writesAnyOf(explicit map[string]bool, paths []string) bool {
	for _, p := range paths {
		if explicit[p] {
			return true
		}
	}
	return false
}

// collectFilePermissionPosture reports the secure-baseline file-permission
// deviations: the check turned off outright (always an explicit choice — the
// ADR-112 default never resolves to false, see config.Load), and a real
// on-disk permission/encryption/database problem ValidateStartup finds. The
// grace-period case (ImplicitDefault true, relying on the new secure default
// without having explicitly reviewed it, AND a real problem exists) is
// reported as its own deviation category so an operator sees both "there is a
// real problem" and "the grace period covering it is not yet closed out" --
// server/main.go's runStartupValidation/enforceKeyFilePermissions soften this
// exact case from a boot-time failure into a warning, so this command, not
// the boot path, is where it must surface as something that needs fixing.
func collectFilePermissionPosture(cfg *config.Config, configPath string, report *postureReport) {
	// No early return when the check is off (coordinator review #1): the
	// encryption and database checks do not depend on it, and an install with
	// the permission check switched off is the one most likely to have a real
	// problem -- it must not get the thinnest report.
	// The implicit-default states (grace-warn-only / enforcing-implicit) need
	// the database to tell apart; collectStartupValidationStatePosture reports
	// them once it has been read.
	if !cfg.Security.EnableFilePermissionCheck {
		report.deviate("file-permissions", "security.enable_file_permission_check is disabled (ADR-112 requires it enabled by default)"+secretFilesNamedIn(cfg, secretFilesOnDisabledLine))
	}

	// configPath, not ResolvedPath(""): --config must be the file validated
	// (coordinator review #3), same as the sibling admin commands.
	result, err := startup.ValidateStartup(config.ResolvedPath(configPath), false)
	if !result.ConfigValid {
		report.deviate("startup-validation", fmt.Sprintf("configuration did not load/validate, so no other startup check ran: %v", err))
		return
	}

	// ValidateStartup stops at its FIRST hard failure. A check is a deviation
	// only if it RAN and failed (coordinator review #2): one bad file
	// permission used to read as three deviations, two of them for checks
	// that never ran. A check that was reached by nobody is said to be
	// unevaluated -- informational, because the check that stopped validation
	// is already a counted deviation.
	if result.PermissionsChecked && result.PermissionsIssue != "" {
		detail := "file permission validation found: " + result.PermissionsIssue
		if cfg.Security.AllowUnsafeFilePermissions {
			detail += " (tolerated at boot only because security.insecure_allow_unsafe_file_permissions is set)"
		}
		report.deviate("file-permissions", detail)
	}
	for _, c := range []struct {
		applies, checked, ok bool
		what                 string
	}{
		{cfg.Storage.Encryption.Enabled, result.EncryptionChecked, result.EncryptionOK, "encryption validation"},
		{true, result.DatabaseChecked, result.DatabaseOK, "database validation"},
	} {
		switch {
		case !c.applies || (c.checked && c.ok):
		case !c.checked:
			report.info(c.what + " not evaluated: startup validation stopped at an earlier failed check (counted above)")
		default:
			// It ran and failed, so it is where validation stopped: err is its error.
			report.deviate("startup-validation", fmt.Sprintf("%s did not pass: %v", c.what, err))
		}
	}

	if result.PermissionsIssue != "" && cfg.Security.EnableFilePermissionCheckImplicitDefault {
		report.deviate("grace-period", "security.enable_file_permission_check's grace period is not yet complied with — the file-permissions deviation above would hard-fail startup once the setting is reviewed and set explicitly")
	}
}

// allowUnsafeFilePermissionsSetting is the InsecureSettingsRegistry entry whose
// deviation line names the too-open secret files in that warn mode.
const allowUnsafeFilePermissionsSetting = "security.insecure_allow_unsafe_file_permissions"

// secretFilesLine is the one deviation line that names the too-open *_FILE
// secrets, chosen by the warn mode the server boots in.
type secretFilesLine int

const (
	secretFilesOnDisabledLine    secretFilesLine = iota + 1 // enable_file_permission_check: false
	secretFilesOnAllowUnsafeLine                            // insecure_allow_unsafe_file_permissions
	secretFilesOnGraceLine                                  // ADR-112 upgrade grace (warn only)
)

// secretFilesWarnLine says which deviation line carries the names: the first warn
// mode that applies, so a file is named once. 0 in an enforcing mode, where the
// server and every admin command refuse the file instead (EnforceSecretFilePermissions).
func secretFilesWarnLine(cfg *config.Config) secretFilesLine {
	switch {
	case !cfg.Security.EnableFilePermissionCheck:
		return secretFilesOnDisabledLine
	case cfg.Security.AllowUnsafeFilePermissions:
		return secretFilesOnAllowUnsafeLine
	case cfg.Security.StartupValidationState() == config.StartupValidationGraceWarnOnly:
		return secretFilesOnGraceLine
	}
	return 0
}

// secretFilesNamedIn is the suffix that names every *_FILE secret (and
// metrics_token_file) failing the owner + mode rule -- the variable or config key
// and the path, never the contents (SECRETENV-REVIEW-1 F7) -- when line is the one
// secretFilesWarnLine picks, and "" otherwise. It only extends an existing
// deviation line, so the deviation count does not change: the warn mode itself is
// what is counted.
func secretFilesNamedIn(cfg *config.Config, line secretFilesLine) string {
	if secretFilesWarnLine(cfg) != line {
		return ""
	}
	problems, keyProblems := cfg.SecretFilePermissionProblems()
	var out string
	if len(problems) > 0 {
		out += "; secret files that only warn because of this: " + strings.Join(problems, "; ")
	}
	if len(keyProblems) > 0 {
		out += "; key-material secret files (refused wherever they are read, whatever this setting): " + strings.Join(keyProblems, "; ")
	}
	return out
}

// collectStartupValidationStatePosture reports where
// security.enable_file_permission_check stands when the config file never set
// it (#2908). The registry entry (security.insecure_skip_startup_validation)
// already counts the grace-warn-only state; this adds the operator-facing
// explanation and the way out, the same pairing the explicit-false case gets
// (a registry deviation plus collectFilePermissionPosture's own line).
//
// graceKnown is false when the database could not be read: then the report
// cannot tell an upgrade in the grace period (the server only warns) from an
// enforced deployment, and it counts that as a deviation rather than vouching
// for enforcement it did not verify.
func collectStartupValidationStatePosture(cfg *config.Config, graceKnown bool, enforcedSince string, report *postureReport) {
	sec := cfg.Security
	if !sec.EnableFilePermissionCheck || !sec.EnableFilePermissionCheckImplicitDefault {
		return // off is reported by collectFilePermissionPosture; explicit true needs no line
	}
	switch {
	case !graceKnown:
		report.deviateShippedDefault("grace-period", "security.enable_file_permission_check is on its ADR-112 implicit default and the database could not be read, so whether this deployment is in the upgrade grace period (a failed startup check only WARNS) is unknown — counted until it can be checked")
	case sec.StartupValidationState() == config.StartupValidationGraceWarnOnly:
		report.deviateShippedDefault("grace-period", "security.enable_file_permission_check is in its ADR-112 upgrade grace period: this upgraded deployment never set it, so a failed startup check only WARNS and the server starts anyway. Fix anything the startup checks report; the first clean boot then ends the grace period for good (adr112.file_permission_check.enforced), or set security.enable_file_permission_check: true explicitly"+secretFilesNamedIn(cfg, secretFilesOnGraceLine))
	case enforcedSince != "":
		report.info("security.enable_file_permission_check is enforcing on its ADR-112 secure-by-default value (never set explicitly; enforced since " + enforcedSince + ")")
	default:
		report.info("security.enable_file_permission_check is enforcing on its ADR-112 secure-by-default value (never set explicitly; fresh install)")
	}
}

// resolveFilePermissionUpgradeGrace sets
// cfg.Security.EnableFilePermissionCheckUpgradeGrace from the database, exactly
// as server/adr112_grace.go's applyADR112UpgradeGrace does at boot: the key is
// absent, users exist, and no config.ADR112FilePermEnforcedMarker row. Returns
// the marker's value when one is recorded.
func resolveFilePermissionUpgradeGrace(ctx context.Context, cfg *config.Config, store corestorage.Storage) (enforcedSince string, err error) {
	sec := &cfg.Security
	if !sec.EnableFilePermissionCheck || !sec.EnableFilePermissionCheckImplicitDefault {
		return "", nil
	}
	inGrace, since, err := adr112UpgradeGraceFromStore(ctx, store, config.ADR112FilePermEnforcedMarker, "enable_file_permission_check")
	if err != nil {
		return "", err
	}
	sec.EnableFilePermissionCheckUpgradeGrace = inGrace
	return since, nil
}

// adr112UpgradeGraceFromStore reads the facts server/adr112_grace.go decides
// an ADR-112 upgrade grace period from: a deployment with users and no
// enforcement marker is an upgrade in the grace period; no users is a fresh
// install (enforced); a marker means already enforced (since its value).
func adr112UpgradeGraceFromStore(ctx context.Context, store corestorage.Storage, marker, key string) (inGrace bool, enforcedSince string, err error) {
	_, users, err := store.ListUsers(ctx, &corestorage.UserFilter{IncludeDeleted: true, PageSize: 1})
	if err != nil {
		return false, "", fmt.Errorf("failed to count users for the %s grace check: %w", key, err)
	}
	if users == 0 {
		return false, "", nil
	}
	since, found, err := store.GetSystemMetadata(ctx, marker)
	if err != nil {
		return false, "", fmt.Errorf("failed to read the %s enforcement marker: %w", key, err)
	}
	if found {
		return false, since, nil
	}
	return true, "", nil
}

// collectKeyFileSetPosture reports item 6's boot-time key-file-set
// consistency check as a deviation when it would refuse to boot.
func collectKeyFileSetPosture(cfg *config.Config, report *postureReport) {
	if !cfg.Storage.Encryption.Enabled {
		return
	}
	if err := keyfiles.VerifyKeySetConsistency(&cfg.Storage.Encryption, "."); err != nil {
		report.deviate("key-file-set-consistency", err.Error())
	}
}

// collectTLSPosture mirrors checkTransportTLSPosture's own boot-time
// judgment call exactly, rather than tightening it: a cleartext-serving
// listener is a deviation only when security.require_transport_tls is set
// but TLS is nonetheless disabled (a contradiction checkTransportTLSPosture
// already refuses to boot over, so this is unreachable for a running
// install — kept here for defense in depth). Cleartext with
// require_transport_tls left false is informational only, same as the boot
// path's own warning: server/config/production.yaml deliberately ships this
// shape (TLS terminated by a fronting reverse proxy), and a deployment
// making that documented, deliberate choice is not a secure-baseline
// deviation. TLS mode itself (default vs strict) is informational only:
// ADR-112's recorded decision keeps TLS 1.2 compliant, so neither mode is,
// by itself, a deviation.
//
// ADR-126 2.7/2.12 narrows "informational": cleartext on an address other
// than loopback outside source proxy is a deviation (the server refuses it, or
// warns during the upgrade grace period, server/cleartext_rule.go), and so is
// a non-loopback bind with loopback-only server.certificates.names. Both use
// the same servercert functions as the start-up check. In proxy mode each
// cleartext listener is informational and names the trusted proxy ranges, also
// with security.require_transport_tls set: servercert.ProxyCleartextSatisfiesRequireTLS
// is the condition the start-up check uses (#5114), and it holds only as far as the
// peer filter enforces it (the proxy-to-server hop is still cleartext).
func collectTLSPosture(cfg *config.Config, report *postureReport) {
	// No grace function: posture reports the rule's own verdict (the same
	// servercert.JudgeCleartextRule start-up and diagnose call).
	verdict := servercert.JudgeCleartextRule(cfg, "", nil)
	if verdict.NamesErr != nil {
		report.deviate("tls", verdict.NamesErr.Error())
	}
	if verdict.RuleErr != nil {
		report.deviate("tls", fmt.Sprintf("%v (refused at start; an upgraded deployment is only warned until it starts without cleartext on the network once, or until release %s)", verdict.RuleErr, servercert.CleartextGraceEndsRelease))
	}
	proxy := cfg.Server.Certificates.Source == config.CertSourceProxy
	if proxy {
		if _, err := config.ProxyPeerPrefixes(cfg.Server.HTTP.TrustedProxies); err != nil {
			report.deviate("tls", err.Error())
		}
	}
	check := func(name string, inst config.ServerInstanceConfig) {
		if !inst.Enabled {
			return
		}
		if inst.TLS.Enabled {
			// Informational only: ADR-112 keeps TLS 1.2 compliant, so neither mode
			// is a deviation. Reported only while this listener terminates TLS
			// itself -- tls_mode has no effect on a cleartext listener.
			report.info(tlsModeLine(name, inst.TLSMode))
			return
		}
		// Same condition as the start-up check (#5114): source proxy with a usable
		// trusted_proxies meets the requirement, so it falls through to the proxy line.
		proxyMeetsRequire, proxyErr := servercert.ProxyCleartextSatisfiesRequireTLS(cfg)
		if cfg.Security.RequireTransportTLS && !proxyMeetsRequire {
			detail := fmt.Sprintf("%s listener has no TLS but security.require_transport_tls is set", name)
			if proxyErr != nil {
				detail += ": " + proxyErr.Error()
			}
			report.deviate("tls", detail)
			return
		}
		if proxy {
			report.info(fmt.Sprintf("%s listener: TLS terminated at proxy, certificate not observable by Keyorix; cleartext is answered only to loopback and server.http.trusted_proxies (%s)", name, proxyRanges(cfg)))
			return
		}
		report.info(fmt.Sprintf("%s listener is serving cleartext (no TLS) — counted above as security.insecure_allow_cleartext_transport; safe only if a TLS-terminating reverse proxy fronts it", name))
	}
	check("HTTP", cfg.Server.HTTP)
	check("gRPC", cfg.Server.GRPC)
}

// proxyRanges lists the networks the proxy-mode peer filter answers, as it
// matches them (ADR-126 section 6: a too-wide range reopens cleartext to it).
func proxyRanges(cfg *config.Config) string {
	prefixes, err := config.ProxyPeerPrefixes(cfg.Server.HTTP.TrustedProxies)
	if err != nil {
		return "none usable: the server refuses to start"
	}
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

// tlsModeLine words the informational tls_mode line for one TLS-terminating
// listener. mode is server.http/grpc.tls_mode, already validated by config
// Validate(): empty (the default) or config.TLSModeStrict.
func tlsModeLine(name, mode string) string {
	if mode == config.TLSModeStrict {
		return fmt.Sprintf("%s listener TLS mode: strict (TLS 1.3 only)", name)
	}
	return fmt.Sprintf("%s listener TLS mode: default (TLS 1.2 floor, forward-secret AEAD suites; ADR-112 keeps this compliant, set tls_mode: strict for TLS 1.3 only)", name)
}

// collectDatabaseTLSPosture reports how the PostgreSQL connection is
// protected (PG-VERIFYFULL-1): one informational line saying what is
// encrypted and what is verified against which CA. A TLS trust setting the
// server would refuse to boot on (verify-full with no ssl_root_cert, an
// unusable CA file) is a deviation carrying the same message as the boot
// refusal. Through the real command that branch is defense in depth, like
// collectTLSPosture's: runAdminValidate's server-presence check
// (acquireDatabaseLock -> serverguard -> config.ResolvePostgresConnConfig) already
// fails the command with that same message before this runs (verified on the
// e2e VM against a TLS PostgreSQL). ssl_mode: disable itself is already
// counted by the insecure-settings registry
// (storage.database.insecure_disable_database_tls), and require without a CA
// is the Helm secure baseline's bundled-database shape, so neither is a
// second deviation here.
func collectDatabaseTLSPosture(cfg *config.Config, report *postureReport) {
	switch cfg.Storage.Type {
	case "postgres", "postgresql":
	default:
		return
	}
	line, err := config.DatabaseTLSPosture(&cfg.Storage.Database)
	if err != nil {
		report.deviate("database-tls", err.Error())
		return
	}
	report.info(line)
}

// collectKEKAgePosture reports the KEK salt file's age, informationally only
// -- no rotation-age threshold exists anywhere in this codebase or ADR-112
// itself, and scheduled KEK rotation is explicitly out of scope for this
// work; inventing a threshold here would be a guess, not a derived fact.
func collectKEKAgePosture(cfg *config.Config, report *postureReport) {
	// EffectiveSaltPath: a salt_path no provider uses is not a KEK file (#4395).
	saltPath := cfg.Storage.Encryption.EffectiveSaltPath()
	if !cfg.Storage.Encryption.Enabled || saltPath == "" {
		return
	}
	info, err := os.Stat(saltPath)
	if err != nil {
		return // key-file-set-consistency above already reports a missing/partial set
	}
	age := time.Since(info.ModTime()).Round(time.Hour)
	report.info(fmt.Sprintf("KEK salt file age: %s (no rotation-age threshold is defined — informational only)", age))
}

// collectAdminMFAPosture reports every active global admin-tier holder with
// no second factor enrolled (item 1's require_mfa grace period, finally made
// visible as a concrete, named list rather than a boot-time warning with no
// way to see who still needs to comply).
func collectAdminMFAPosture(ctx context.Context, requireMFAInGrace bool, coreService *core.KeyorixCore, report *postureReport) error {
	admins, err := coreService.ListAdminsWithoutMFA(ctx)
	if err != nil {
		return fmt.Errorf("failed to list admins without MFA: %w", err)
	}
	if len(admins) == 0 {
		return nil
	}
	names := make([]string, 0, len(admins))
	for _, u := range admins {
		names = append(names, fmt.Sprintf("%s (%s)", u.Username, u.Email))
	}
	report.deviate("admin-mfa", fmt.Sprintf("%d admin(s) without MFA or a passkey enrolled: %s", len(admins), strings.Join(names, ", ")))
	if requireMFAInGrace {
		report.deviate("grace-period", "security.require_mfa's grace period is not yet complied with — the admin-mfa deviation above lists who still needs to enrol")
	}
	return nil
}

// collectSSOOnlyAdminPosture warns (#2914) when every global administrator is
// IdP-managed: such an account has a non-empty external_id (SSO
// just-in-time provisioning writes "sso:<provider>:<subject>", SCIM writes the
// IdP's externalId), and a local account never does. If the identity provider
// is unavailable, or deprovisions those accounts, no administrator can sign in.
// A local administrator held in reserve (break-glass), or the local recovery
// command, is the mitigation; the warning says so louder when no recovery key
// exists, since recover-admin then cannot help either. A WARN, not a deviation: the install matches the
// secure baseline, it only has a recovery dependency worth knowing about.
func collectSSOOnlyAdminPosture(ctx context.Context, coreService *core.KeyorixCore, report *postureReport) error {
	admins, err := coreService.ListGlobalAdminHolders(ctx)
	if err != nil {
		return fmt.Errorf("failed to list administrators: %w", err)
	}
	if len(admins) == 0 {
		return nil
	}
	names := make([]string, 0, len(admins))
	for _, u := range admins {
		if u.ExternalID == "" {
			return nil // at least one local administrator
		}
		names = append(names, u.Username)
	}
	// The recovery key is the other way back (recover-admin needs it). Without
	// one, only the identity provider itself can restore an administrator.
	recovery := " The recovery key exists: keep it offline, and know the local recovery procedure (keyorix-server admin recover-admin)"
	if status, err := coreService.GetRecoveryKeyStatus(ctx); err != nil {
		recovery = fmt.Sprintf(" Could not tell whether a recovery key exists (%v): check with keyorix-server admin diagnose", err)
	} else if !status.Configured {
		recovery = " In addition, no recovery key has been generated, so keyorix-server admin recover-admin cannot help either and only " +
			"the identity provider can give this install back an administrator: run keyorix-server admin recovery-key rotate now"
	}
	report.warn(fmt.Sprintf("every administrator is managed by an identity provider (SSO or SCIM): %s. "+
		"If the identity provider is unavailable, or deprovisions these accounts, no administrator can sign in. "+
		"Remedy: create a local break-glass administrator, a password account no identity provider manages "+
		"(keyorix user create, then keyorix rbac assign-role with the administrator role), and keep its credentials offline.%s",
		strings.Join(names, ", "), recovery))
	return nil
}

// collectSSOAdminLocalLoginPosture warns (JIT-OFFB-LOCAL-LOGIN-1, NA-3 b) about
// every SSO-linked global administrator: unlike every other sso: account it
// keeps local sign-in as the break-glass, so disabling it at the IdP does not
// end that sign-in. Same text as the startup notice. A WARN, not a deviation:
// it is the chosen design, the operator only has to know who these are.
func collectSSOAdminLocalLoginPosture(ctx context.Context, coreService *core.KeyorixCore, report *postureReport) error {
	admins, err := coreService.ListSSOAdminsWithLocalLogin(ctx)
	if err != nil {
		return fmt.Errorf("failed to list SSO-linked administrators: %w", err)
	}
	if w := core.SSOAdminLocalLoginWarning(admins); w != "" {
		report.warn(w)
	}
	return nil
}

// collectRequireMFAPosture reports security.require_mfa itself, and whether it
// is in ADR-112's upgrade grace period. Same facts the server uses
// (server/adr112_grace.go, internal/core/mfa_upgrade_grace.go): the key is
// absent from the config, the database already has users, the
// config.ADR112RequireMFAEnforcedMarker row is absent, and the grace period has
// not ended yet (#2923: it ends at the first administrator with a second factor
// or 30 days after the recorded start, whichever comes first). In that state
// the server does NOT enforce MFA, whatever Load() resolved the field to, so it
// is a deviation even when every admin happens to be enrolled. An explicit
// false is a deviation of its own.
func collectRequireMFAPosture(ctx context.Context, cfg *config.Config, store corestorage.Storage, report *postureReport) (inGrace bool, err error) {
	sec := cfg.Security
	if !sec.RequireMFA {
		report.deviate("admin-mfa", "security.require_mfa is false: interactive logins do not require a second factor (ADR-112 requires it on)")
		return false, nil
	}
	if !sec.RequireMFAImplicitDefault {
		return false, nil
	}
	inGrace, since, err := adr112UpgradeGraceFromStore(ctx, store, config.ADR112RequireMFAEnforcedMarker, "require_mfa")
	if err != nil {
		return false, err
	}
	if since != "" {
		report.info("security.require_mfa is enforcing on its ADR-112 default (enforced since " + since + ")")
		return false, nil
	}
	if !inGrace {
		return false, nil // fresh install: the server enforces require_mfa from its first start
	}
	window, err := requireMFAGraceWindow(ctx, store)
	if err != nil {
		return false, err
	}
	if window != "" {
		enrolled, err := core.NewKeyorixCore(store).AnyAdminHasSecondFactor(ctx)
		if err != nil {
			return false, fmt.Errorf("failed to check whether an administrator has enrolled MFA for the require_mfa grace check: %w", err)
		}
		switch {
		case strings.HasPrefix(window, "ended"):
			report.info("security.require_mfa's ADR-112 upgrade grace period " + window + ": the server enforces MFA")
			return false, nil
		case enrolled:
			report.info("security.require_mfa's ADR-112 upgrade grace period has ended (an administrator has enrolled a second factor): the server enforces MFA")
			return false, nil
		}
	}
	// #2986: the registry entry security.insecure_disable_mfa_requirement reads
	// this flag (collectInsecureSettingsPosture runs after this), the same way
	// the server's boot sets it in applyADR112UpgradeGrace.
	cfg.Security.RequireMFAUpgradeGrace = true
	detail := "security.require_mfa is in its ADR-112 upgrade grace period: this upgraded deployment never set it, so the server does NOT enforce MFA yet. "
	if window == "" {
		detail += "The 30-day grace period starts at the next server boot. "
	} else {
		detail += "It " + window + ", or as soon as the first administrator enrols a second factor, whichever comes first; users without MFA are then sent to MFA enrolment. "
	}
	report.deviateShippedDefault("grace-period", detail+"Have every interactive admin enrol now, or set security.require_mfa explicitly")
	return true, nil
}

// requireMFAGraceWindow describes the recorded require_mfa grace window: ""
// when no boot has started it yet, "ends at <time> (<n> day(s) left)" while it
// runs, "ended at <time>" once the grace clock (the later of now and the
// recorded high-water mark) has passed the deadline. A recorded value that does
// not parse is an error: the server fails closed on it.
func requireMFAGraceWindow(ctx context.Context, store corestorage.Storage) (string, error) {
	readTime := func(key string) (time.Time, bool, error) {
		v, found, err := store.GetSystemMetadata(ctx, key)
		if err != nil || !found {
			return time.Time{}, false, err
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("%s holds %q, not an RFC 3339 time (the server fails closed on it and enforces MFA)", key, v)
		}
		return t, true, nil
	}
	start, found, err := readTime(config.ADR112RequireMFAGraceStartedKey)
	if err != nil || !found {
		return "", err
	}
	clock, _, err := readTime(config.ADR112RequireMFAGraceClockKey)
	if err != nil {
		return "", err
	}
	now := time.Now()
	for _, t := range []time.Time{start, clock} {
		if t.After(now) {
			now = t
		}
	}
	deadline := start.Add(config.ADR112RequireMFAGracePeriod)
	if !now.Before(deadline) {
		return "ended at " + deadline.UTC().Format(time.RFC3339), nil
	}
	days := int((deadline.Sub(now) + 24*time.Hour - 1) / (24 * time.Hour))
	return fmt.Sprintf("ends at %s (%d day(s) left)", deadline.UTC().Format(time.RFC3339), days), nil
}

// collectBreakGlassReviewPosture is the two findings Andrei decided on #2461,
// both under the "break-glass-review" category:
//
//  1. Every activation older than break_glass.review_window that nobody has
//     reviewed is a deviation, listing each activation id, project and
//     activation time (never the justification or any credential). A degraded
//     activation (BREAKGLASS-OWED-1) is listed whatever its age, because the
//     storage query does so. This runs whether or not break_glass.enabled is
//     set: switching the feature off does not review what was activated while
//     it was on.
//  2. "independent review impossible" when the install has exactly ONE
//     admin-tier holder. A SEPARATE finding, not a detail of the first: core
//     refuses self-review (ErrBreakGlassSelfReview), so the only administrator
//     cannot have their own activations reviewed, and no second administrator
//     exists to provide independent review. It fires even when every
//     activation HAS been reviewed -- otherwise the install with the weakest
//     possible review process is the one that looks compliant.
//     Like collectTLSPosture's skip of a disabled listener, it is skipped when
//     break_glass.enabled is false: nothing can be activated, so there is
//     nothing to review and a default single-admin install is not flagged for a
//     feature it never turned on.
//
// A query that fails is a deviation of its own saying the check was NOT
// evaluated, the way the database collector reports it, never a silent pass.
// It does not abort the collectors after it.
func collectBreakGlassReviewPosture(ctx context.Context, cfg *config.Config, coreService *core.KeyorixCore, report *postureReport) {
	window := cfg.BreakGlass.GetReviewWindow()
	unreviewed, err := coreService.ListUnreviewedBreakGlassActivations(ctx, window)
	if err != nil {
		report.deviate("break-glass-review", fmt.Sprintf("posture check could not list unreviewed break-glass activations, so the break-glass review check was NOT evaluated: %v", err))
	} else if len(unreviewed) > 0 {
		items := make([]string, 0, len(unreviewed))
		for _, a := range unreviewed {
			degraded := ""
			if a.Degraded {
				degraded = ", degraded"
			}
			items = append(items, fmt.Sprintf("#%d (project %d, activated %s%s)", a.ID, a.ProjectID, a.CreatedAt.UTC().Format(time.RFC3339), degraded))
		}
		report.deviate("break-glass-review", fmt.Sprintf("%d break-glass activation(s) unreviewed past the %s review window (break_glass.review_window) or degraded (review due at once): %s. A second administrator must review each",
			len(unreviewed), window, strings.Join(items, ", ")))
	}

	if !cfg.BreakGlass.Enabled {
		return
	}
	admins, err := coreService.ListGlobalAdminHolders(ctx)
	if err != nil {
		report.deviate("break-glass-review", fmt.Sprintf("posture check could not list administrators, so the independent-review check was NOT evaluated: %v", err))
		return
	}
	if len(admins) == 1 {
		report.deviate("break-glass-review", fmt.Sprintf("independent review impossible: the install has exactly one administrator (%s), who cannot have their own break-glass activations reviewed (self-review is refused), and no second administrator exists to provide independent review. Add a second administrator", admins[0].Username))
	}
}

func printPostureReport(report *postureReport) {
	fmt.Println("ADR-112 Secure Baseline Posture")
	fmt.Println("===============================")
	if len(report.deviations) == 0 {
		fmt.Println("No deviations found.")
	} else {
		// The origin is printed per line, and the counts are summarised, so an
		// operator reading a non-zero exit can immediately see how much of it is
		// "not hardened yet" versus "deliberately turned off". Both are counted:
		// see deviationOrigin.
		var shipped int
		for _, d := range report.deviations {
			if d.origin == originShippedDefault {
				shipped++
			}
		}
		fmt.Printf("%d deviation(s) found (%d from shipped defaults, %d explicitly configured) — all counted:\n",
			len(report.deviations), shipped, len(report.deviations)-shipped)
		for _, d := range report.deviations {
			fmt.Printf("  [%s/%s] %s\n", d.category, d.origin, d.detail)
		}
	}
	if len(report.warnings) > 0 {
		fmt.Println("\nWARN (not counted toward the exit code):")
		for _, line := range report.warnings {
			fmt.Printf("  ! %s\n", line)
		}
	}
	if len(report.informational) > 0 {
		fmt.Println("\nInformational (not counted toward the exit code):")
		for _, line := range report.informational {
			fmt.Printf("  - %s\n", line)
		}
	}
}

// collectAuditDurabilityPosture reports the effective
// storage.database.audit_durability as an informational line, never a
// deviation: strict and standard are both baseline (ADR-112 Amendment 3), and
// standard is the PostgreSQL default, so a default PostgreSQL install still
// reports zero deviations.
func collectAuditDurabilityPosture(cfg *config.Config, report *postureReport) {
	st := cfg.Storage.Database.EffectiveAuditDurability(cfg.Storage.Type)
	report.info(fmt.Sprintf("%s: %s (%s)", config.AuditDurabilitySettingName, st.Level, st.Meaning()))
}
