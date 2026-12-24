package encryption

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
)

// providerUse says what a KEK provider is built for, which decides whether a
// provider may generate a new KEK when its KEK file is missing (ADR-117 D5;
// for kms and password, KEYS-ROTATE-FIX-1 item 2).
type providerUse int

const (
	// useLive is the service's own KEK source. A wrapped DEK on disk was
	// wrapped under that KEK, so a missing blob with a DEK present is refused.
	useLive providerUse = iota
	// useMigrationTarget is the KEK `migrate-provider` is about to re-wrap the
	// in-memory DEK under. Nothing is wrapped under it yet, so a missing target
	// blob is sealed fresh.
	useMigrationTarget
)

// hasDataProber is a KEK provider that generates its KEK file (sealed blob,
// wrapped KEK, salt) on first use and checks for existing key material first:
// tpm, the cloud KMS providers and password.
type hasDataProber interface {
	SetHasDataProbe(probe func() (bool, error))
}

// wireHasDataProbe installs the has-data probe on a provider that generates
// its KEK file (hasDataProber); any other provider is left alone. A TPM
// provider built without this (for example by buildSingleProvider alone) has
// no probe and never seals a new KEK; a KMS or password provider without one
// generates as before (a bare provider in tests).
func wireHasDataProbe(p crypto.KeyProvider, use providerUse, baseDir, dekPath string) {
	hp, ok := p.(hasDataProber)
	if !ok {
		return
	}
	switch use {
	case useMigrationTarget:
		hp.SetHasDataProbe(func() (bool, error) { return false, nil })
	default:
		hp.SetHasDataProbe(func() (bool, error) { return keyMaterialExists(baseDir, dekPath) })
	}
}

// keyMaterialExists reports whether this key directory already holds key
// material wrapped under the current KEK: the wrapped DEK, a pending DEK
// write, or a key-set manifest (written only after a DEK commit). A stat
// error other than "does not exist" is returned, so the caller refuses rather
// than guessing, the same rule wrappedDEKExists follows.
func keyMaterialExists(baseDir, dekPath string) (bool, error) {
	if dekPath == "" {
		return false, errors.New("dek_path is not configured, so existing key material cannot be ruled out")
	}
	dekFull := filepath.Join(baseDir, dekPath)
	for _, path := range []string{
		dekFull,
		dekFull + ".pending",
		filepath.Join(filepath.Dir(dekFull), keyfiles.ManifestFileName),
	} {
		_, err := os.Lstat(path)
		switch {
		case err == nil:
			return true, nil
		case !os.IsNotExist(err):
			return false, fmt.Errorf("check %s: %w", path, err)
		}
	}
	return false, nil
}
