// Package bootchecks holds the config-only and file-only refusals the server's
// boot path (server/main.go) runs before any listener binds, in the one place
// `keyorix-server admin diagnose` can call them too. Each function is the
// boot step itself, not a copy: the server's step is a thin wrapper that adds
// its process-wide bookkeeping (the "softened" flags recordADR112Markers reads).
// Everything here is read-only: no listener, no network, no write.
package bootchecks

import (
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
)

// KeyFileSetConsistency is the boot-time key-file-set consistency check
// (ADR-112, follow-up from #2400) -- see keyfiles.VerifyKeySetConsistency's own
// doc comment for the two things it checks and why. It first refuses while an
// interrupted `admin restore` journal exists (restorejournal.RefuseIfPresent):
// the key files and the data may then be from different points in time. The
// key-set half is a no-op when encryption is disabled: there is no key
// material to check in the first place.
func KeyFileSetConsistency(cfg *config.Config) error {
	if err := restorejournal.RefuseIfPresent(cfg); err != nil {
		return err
	}
	if !cfg.Storage.Encryption.Enabled {
		return nil
	}
	return keyfiles.VerifyKeySetConsistency(&cfg.Storage.Encryption, ".")
}
