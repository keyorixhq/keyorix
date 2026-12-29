// leftover_keys.go — the copies of key files that stay readable under an older
// KEK (INFOSEC-KEK-CLEANUP-1, FABLE-INFOSEC-REDTEAM-1 C-3).
//
// `admin encryption rotate-kek` re-wraps the same DEK under a new KEK and leaves
// nothing of its own behind, but it does not touch the copies other commands
// left beside the live key files: `<dek>.migrate-backup.*` (migrate-provider),
// `<dek>.backup.*` (an old DEK rotation), `<dek>.unbound-pending-*` (a pending
// DEK an interrupted key change left, moved aside) and `<file>.pre-restore-*`
// (the files `admin restore --overwrite-existing` replaced). Each wrapped-DEK
// copy still opens with the passphrase and salt it was wrapped under, and
// after a rotate-kek it usually yields the CURRENT DEK. Not always: a legacy
// backup holds the DEK before a DEK rotation, and a pre-restore copy the DEK
// the database restore moved aside is under. FindLeftoverKeyCopies lists
// them; `admin encryption cleanup-old-keys` reports them and removes only the
// copies shown to yield the current DEK (OpenLeftoverWithPassphrase,
// OpenLeftoverWithCurrentKEK).
//
// Never listed: the live key files, every rotation staging file
// (`*.pending`, the only copy of a new key until boot promotes it), the
// manifest's staging files (no key material), backup archives and anything
// outside the configured key directories.
package encryption

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// Kinds of a LeftoverKeyCopy.
const (
	LeftoverWrappedDEK = "wrapped DEK"
	LeftoverKEKSalt    = "KEK salt"
	LeftoverKeyFile    = "key file"
)

// LeftoverKeyCopy is one copy of a key file left beside the live one.
type LeftoverKeyCopy struct {
	Path   string // as resolved from the configured key paths
	Of     string // the live file it is a copy of
	Kind   string // LeftoverWrappedDEK, LeftoverKEKSalt or LeftoverKeyFile
	Origin string // the command that leaves this name
	// MovedAside: a pending DEK an interrupted key change left, moved aside
	// because boot could not tell what it is. Like every wrapped-DEK copy it
	// may hold a DEK other than the current one, so it is removed only once
	// shown to hold the current DEK.
	MovedAside bool
}

// leftoverOrigins are the name infixes, after the live file's name, of every
// copy a command leaves. Only the DEK has the first three.
var leftoverOrigins = []struct {
	infix, origin string
	dekOnly       bool
}{
	{".migrate-backup.", "`admin encryption migrate-provider` (the DEK as wrapped before the migration)", true},
	{".backup.", "an earlier DEK rotation (legacy backup copy)", true},
	{unboundPendingDEKInfix, "an interrupted `rotate-kek` or `migrate-provider` (its pending DEK, moved aside)", true},
	{".pre-restore-", "`admin restore --overwrite-existing` (the file it replaced)", false},
}

// FindLeftoverKeyCopies lists the leftover copies of this service's key files,
// sorted by path. Only regular files are listed; nothing is read or changed.
// Call it under AcquireExclusiveKeyLock so no key command writes beside it.
func (s *Service) FindLeftoverKeyCopies() ([]LeftoverKeyCopy, error) {
	km := s.keyManager
	dek := filepath.Clean(filepath.Join(km.baseDir, km.dekPath))
	salt := ""
	if km.saltPath != "" {
		salt = filepath.Clean(filepath.Join(km.baseDir, km.saltPath))
	}
	live := []string{dek}
	specs, err := keyfiles.Registry(s.config, s.keyBaseDir)
	if err != nil {
		return nil, err
	}
	for _, f := range specs {
		if !strings.HasSuffix(f.Path, ".pending") {
			live = append(live, filepath.Clean(f.Path))
		}
	}
	if m, err := keyfiles.ManifestPath(s.config, s.keyBaseDir); err != nil {
		return nil, err
	} else if m != "" {
		live = append(live, filepath.Clean(m))
	}

	seen := map[string]bool{}
	var out []LeftoverKeyCopy
	for _, of := range live {
		entries, err := os.ReadDir(filepath.Dir(of))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("list %s: %w", filepath.Dir(of), err)
		}
		kind := LeftoverKeyFile
		switch of {
		case dek:
			kind = LeftoverWrappedDEK
		case salt:
			kind = LeftoverKEKSalt
		}
		for _, e := range entries {
			if !e.Type().IsRegular() {
				continue
			}
			for _, o := range leftoverOrigins {
				if (o.dekOnly && of != dek) || !strings.HasPrefix(e.Name(), filepath.Base(of)+o.infix) {
					continue
				}
				p := filepath.Join(filepath.Dir(of), e.Name())
				if !seen[p] {
					seen[p] = true
					out = append(out, LeftoverKeyCopy{Path: p, Of: of, Kind: kind, Origin: o.origin,
						MovedAside: o.infix == unboundPendingDEKInfix})
				}
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// LeftoverOpening says whether a wrapped-DEK copy opens with a passphrase.
type LeftoverOpening struct {
	Opens      bool
	Salt       string // the salt it opened with
	CurrentDEK bool   // it yields the DEK the data is under now
}

// OpenLeftoverWithPassphrase tries passphrase with every salt in salts on the
// wrapped-DEK copy c, the way the password provider derives a KEK, and says
// whether it opens and whether it yields the current DEK. Only the answer
// leaves this function: the KEK and the unwrapped key are wiped. A salt that
// is missing is skipped, never generated. The service must be initialized.
func (s *Service) OpenLeftoverWithPassphrase(c LeftoverKeyCopy, passphrase []byte, salts []string) (LeftoverOpening, error) {
	if c.Kind != LeftoverWrappedDEK {
		return LeftoverOpening{}, fmt.Errorf("%s is a %s, not a wrapped DEK", c.Path, c.Kind)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.initialized {
		return LeftoverOpening{}, fmt.Errorf("encryption service not initialized")
	}
	// A FIFO swapped in since FindLeftoverKeyCopies is refused, not waited on.
	wrapped, err := secretenv.ReadRegularFile("leftover key copy", c.Path)
	if err != nil {
		return LeftoverOpening{}, fmt.Errorf("read %s: %w", c.Path, err)
	}
	for _, salt := range salts {
		if _, err := os.Stat(salt); err != nil {
			continue
		}
		p := crypto.NewPasswordKeyProvider(string(passphrase), filepath.Dir(salt), filepath.Base(salt))
		p.SetHasDataProbe(func() (bool, error) { return true, nil }) // never mint a salt
		kek, err := p.KEK()
		if err != nil {
			return LeftoverOpening{}, fmt.Errorf("derive a KEK with %s: %w", salt, err)
		}
		key, uerr := unwrapKey(wrapped, kek)
		wipeBytes(kek)
		if uerr != nil {
			continue
		}
		current := subtle.ConstantTimeCompare(key, s.keyManager.published().dek) == 1
		wipeBytes(key)
		return LeftoverOpening{Opens: true, Salt: salt, CurrentDEK: current}, nil
	}
	return LeftoverOpening{}, nil
}

// OpenLeftoverWithCurrentKEK says whether the wrapped-DEK copy c opens under
// the KEK this service's key provider yields now and whether it yields the
// current DEK: the proof a copy needs under a provider without a passphrase
// (KMS, TPM, file). The KEK and the unwrapped key are wiped. The service must
// be initialized.
func (s *Service) OpenLeftoverWithCurrentKEK(c LeftoverKeyCopy) (LeftoverOpening, error) {
	if c.Kind != LeftoverWrappedDEK {
		return LeftoverOpening{}, fmt.Errorf("%s is a %s, not a wrapped DEK", c.Path, c.Kind)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.initialized {
		return LeftoverOpening{}, fmt.Errorf("encryption service not initialized")
	}
	wrapped, err := secretenv.ReadRegularFile("leftover key copy", c.Path)
	if err != nil {
		return LeftoverOpening{}, fmt.Errorf("read %s: %w", c.Path, err)
	}
	kek, err := s.keyManager.deriveKEK("")
	if err != nil {
		return LeftoverOpening{}, fmt.Errorf("obtain the current KEK: %w", err)
	}
	key, uerr := unwrapKey(wrapped, kek)
	wipeBytes(kek)
	defer wipeBytes(key)
	if uerr != nil {
		return LeftoverOpening{}, nil
	}
	current := subtle.ConstantTimeCompare(key, s.keyManager.published().dek) == 1
	return LeftoverOpening{Opens: true, CurrentDEK: current}, nil
}

// KEKChangeSettled reports whether the database records that its last KEK
// change finished on the KEK this host holds: kek.epoch is present and own.
// A change whose last database step was lost leaves kek.epoch on the old KEK
// until a server on the new key set starts and completes it, so that state is
// refused. A kek.epoch.next row beside an own kek.epoch names a KEK no key file
// holds (an aborted change, AbortKEKEpochChange is best effort) and is not.
// Nothing records a server start, so this and an Initialize with the current
// passphrase are the closest facts that the key set here is the one servers
// start on. A failed read is an error.
func KEKChangeSettled(db *gorm.DB, own string) error {
	seeded, err := kekEpochTableSeeded(db)
	if err != nil {
		return err
	}
	if !seeded {
		return fmt.Errorf("the database has no system_metadata table, so no server has started on it")
	}
	v, found, err := readMetadata(db, kekEpochKey)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("the database records no KEK epoch (%s), so no server on this key set has started on it", kekEpochKey)
	}
	if v != own {
		return fmt.Errorf("%w: the database's KEK epoch is %q, this host's is %q", ErrKEKEpochMismatch, v, own)
	}
	return nil
}
