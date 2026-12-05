package admin

import (
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/bootchecks"
	"github.com/keyorixhq/keyorix/internal/config"
)

// diagnoseBootCheck is one config-only or file-only refusal the server's boot
// path runs before any listener binds and that diagnose runs read-only. name is
// the label boot prints in front of the refusal ("<name>: <error>"), so the
// [FAIL] line and the boot line read the same. run calls the same function the
// boot step calls (or one it shares with it); it must not write, open a
// listener or touch the network.
type diagnoseBootCheck struct {
	name string
	run  func(cfg *config.Config) error
}

// diagnoseBootChecks run in boot order. A refusal fails the command at the end
// (like the TLS certificate's), so the checks after it are still shown.
var diagnoseBootChecks = []diagnoseBootCheck{
	// server/main.go: refuse a start from another directory than the config's
	// (#4249) before any check opens a key file through a relative key path.
	{"relative key path base", func(cfg *config.Config) error {
		return cfg.Storage.Encryption.CheckRelativeKeyPathBase(".")
	}},
	// bootRefusals "key file consistency": an interrupted restore journal, a
	// partial key set, or one mixed from different generations.
	{"key file consistency", bootchecks.KeyFileSetConsistency},
}

// diagnoseBootRefusals prints one line per check and returns the refusals
// joined (nil when none).
func diagnoseBootRefusals(cfg *config.Config) error {
	var refused []error
	for _, c := range diagnoseBootChecks {
		if err := c.run(cfg); err != nil {
			fmt.Printf("[FAIL] %s: %v\n", c.name, err)
			refused = append(refused, fmt.Errorf("%s: %w", c.name, err))
			continue
		}
		fmt.Printf("[ OK ] %s\n", c.name)
	}
	return errors.Join(refused...)
}
