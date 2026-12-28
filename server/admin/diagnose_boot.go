package admin

import (
	"errors"
	"fmt"
	"log"

	"github.com/keyorixhq/keyorix/internal/bootchecks"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/startup"
	"github.com/keyorixhq/keyorix/internal/upgradegrace"
)

// diagnoseBootCheck is one config-only or file-only refusal the server's boot
// path runs before any listener binds and that diagnose runs read-only. name is
// the label boot prints in front of the refusal ("<name>: <error>"), so the
// [FAIL] line and the boot line read the same. run calls the same function the
// boot step calls (or one it shares with it); it must not write, open a
// listener or touch the network. softened is true when the ADR-112/ADR-126
// upgrade grace period turned a refusal into a warning (boot's WARNING goes to
// the log, and diagnose prints [WARN] here).
type diagnoseBootCheck struct {
	name string
	run  func(cfg *config.Config) (softened bool, err error)
}

func noGrace(f func(cfg *config.Config) error) func(cfg *config.Config) (bool, error) {
	return func(cfg *config.Config) (bool, error) { return false, f(cfg) }
}

// diagnoseBootChecks run in boot order. A refusal fails the command at the end
// (like the TLS certificate's), so the checks after it are still shown.
var diagnoseBootChecks = []diagnoseBootCheck{
	// server/main.go: refuse a start from another directory than the config's
	// (#4249) before any check opens a key file through a relative key path.
	{"relative key path base", noGrace(func(cfg *config.Config) error {
		return cfg.Storage.Encryption.CheckRelativeKeyPathBase(".")
	})},
	// server/main.go: under GODEBUG=fips140=only, every AEAD path is exercised once
	// with a throwaway key (a no-op otherwise).
	{"FIPS self-test", noGrace(func(*config.Config) error { return encryption.BootFIPSSelfTest() })},
	// server/main.go: the locale files and settings (i18n.Initialize).
	{"i18n", noGrace(func(cfg *config.Config) error { return i18n.Initialize(cfg) })},
	// bootRefusals "encryption at rest" (REDTEAM D-6): encryption off without
	// storage.encryption.insecure_disable_encryption_at_rest.
	{"encryption at rest", noGrace(func(cfg *config.Config) error { return cfg.Storage.Encryption.CheckAtRestOptOut() })},
	// bootRefusals "key file security": key material readable beyond its owner.
	{"key file security", bootchecks.KeyFilePermissions},
	// bootRefusals "secret file security": the files behind KEYORIX_*_FILE secrets.
	{"secret file security", func(cfg *config.Config) (bool, error) { return cfg.EnforceSecretFilePermissions() }},
	// bootRefusals "scim" (#3397): a SCIM bearer token that is obviously not random.
	{"scim", func(cfg *config.Config) (bool, error) {
		return bootchecks.SCIMTokenStrength(cfg, func() (bool, string) {
			st := upgradegrace.Inspect(cfg)
			return st.Grace(st.SCIMMarker)
		})
	}},
	// bootRefusals "key file consistency": an interrupted restore journal, a
	// partial key set, or one mixed from different generations.
	{"key file consistency", noGrace(bootchecks.KeyFileSetConsistency)},
}

// diagnoseBootRefusals prints one line per check and returns the refusals
// joined (nil when none).
func diagnoseBootRefusals(cfg *config.Config) error {
	// Boot decides the file-permission grace from the database before these
	// checks run (resolveADR112BootPosture); the same reader decides it here.
	if cfg.Security.EnableFilePermissionCheck && cfg.Security.EnableFilePermissionCheckImplicitDefault {
		cfg.Security.EnableFilePermissionCheckUpgradeGrace, _ = upgradegrace.FilePermissionGrace(cfg)
	}
	var refused []error
	for _, c := range diagnoseBootChecks {
		softened, err := c.run(cfg)
		switch {
		case err != nil:
			fmt.Printf("[FAIL] %s: %v\n", c.name, err)
			refused = append(refused, fmt.Errorf("%s: %w", c.name, err))
		case softened:
			fmt.Printf("[WARN] %s: refused in principle, softened by the ADR-112 upgrade grace period (the WARNING above says which file and how to fix it); the server starts\n", c.name)
		default:
			fmt.Printf("[ OK ] %s\n", c.name)
		}
	}
	return errors.Join(refused...)
}

// diagnoseStartupValidation runs boot's runStartupValidation read-only
// (startup.ValidateStartupReadOnly: security.auto_fix_file_permissions is not
// applied, so a wrong mode is reported, not fixed): 0600 on the database file,
// the config file, the TLS files and the key material, the key files present,
// the database file readable. Same variant and grace as boot: the tolerant
// variant while enable_file_permission_check is at its ADR-112 default, and a
// failure inside the upgrade grace period is [WARN].
//
// Same order as boot, too: boot reads the database to decide the ADR-112 grace
// periods (resolveADR112BootPosture, upgradegrace.Inspect) before this
// validation whenever a key is left at its secure default, and opening a local
// database tightens its mode to 0600 (logged "SECURITY: corrected ..."), so boot
// validates the tightened file and starts. Diagnose reads it at the same point
// and no earlier: every other line that opens the database runs after this one,
// so with both keys written in the config a 0644 database is the [FAIL] boot
// refuses on.
func diagnoseStartupValidation(cfg *config.Config) error {
	if !cfg.Security.EnableFilePermissionCheck {
		fmt.Println("[SKIP] startup validation (security.enable_file_permission_check is false; boot skips it too)")
		return nil
	}
	var st upgradegrace.State
	fileImplicit, mfaImplicit := upgradegrace.ImplicitDefaults(cfg)
	if fileImplicit || mfaImplicit {
		st = upgradegrace.Inspect(cfg)
	}
	result, err := startup.ValidateStartupReadOnly(config.ResolvedPath(configPathFlag), cfg.Security.EnableFilePermissionCheckImplicitDefault)
	if result != nil {
		for _, w := range result.Warnings {
			log.Printf("startup validation warning: %s", w)
		}
	}
	if err == nil {
		fmt.Println("[ OK ] startup validation (file permissions, key files, database file)")
		return nil
	}
	if fileImplicit {
		if grace, _ := st.Grace(st.FileMarker); grace {
			fmt.Printf("[WARN] startup validation: %v (softened by the ADR-112 upgrade grace period: the server logs this and starts; fix it, then set security.enable_file_permission_check: true explicitly)\n", err)
			return nil
		}
	}
	fmt.Printf("[FAIL] startup validation: %v\n", err)
	return fmt.Errorf("startup validation: %w", err)
}
