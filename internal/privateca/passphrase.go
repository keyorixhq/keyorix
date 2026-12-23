package privateca

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// PassphraseEnv holds the root-key export passphrase for a start without a TTY
// (ADR-126 2.3). Its _FILE form works like every other Keyorix secret variable.
// A passphrase is never a command-line argument and never a config value.
const PassphraseEnv = "KEYORIX_CA_ROOT_KEY_PASSPHRASE" // #nosec G101 -- environment variable name, not a credential

// PassphraseFileEnv names a file holding the passphrase (secretenv's _FILE form).
const PassphraseFileEnv = "KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE" // #nosec G101 -- environment variable name, not a credential

// errNoPassphrase is the fail-closed refusal when no source is set.
var errNoPassphrase = errors.New("no root-key passphrase is available")

// readPassphrase returns the export passphrase from PassphraseEnv (or its
// _FILE form) or from server.certificates.private_ca.root_key_passphrase_file.
// Exactly one source may be set. A file must be regular, 0600/0400 and owned by
// the server user or root, judged on the descriptor that is read. Errors name
// the source, never the contents.
func readPassphrase(pc config.PrivateCAConfig) (localca.Secret, error) {
	v, found, err := secretenv.LookupChecked(PassphraseEnv)
	if err != nil {
		return nil, err
	}
	if found && pc.RootKeyPassphraseFile != "" {
		return nil, fmt.Errorf("both %s and server.certificates.private_ca.root_key_passphrase_file are set: set exactly one", PassphraseEnv)
	}
	if found {
		return localca.Secret(v), nil
	}
	if pc.RootKeyPassphraseFile == "" {
		return nil, errNoPassphrase
	}
	f, info, err := secretenv.OpenRegular(pc.RootKeyPassphraseFile, 0)
	if err != nil {
		return nil, fmt.Errorf("server.certificates.private_ca.root_key_passphrase_file: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := secretenv.CheckInfo(info); err != nil {
		return nil, fmt.Errorf("server.certificates.private_ca.root_key_passphrase_file: %w", err)
	}
	data, err := secretenv.ReadCapped(f, info)
	if err != nil {
		return nil, fmt.Errorf("server.certificates.private_ca.root_key_passphrase_file: %w", err)
	}
	// One trailing line terminator, as secretenv strips for the _FILE form, so
	// both sources give the same passphrase for the same file.
	s := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	clear(data)
	if s == "" {
		return nil, errors.New("server.certificates.private_ca.root_key_passphrase_file is empty")
	}
	return localca.Secret(s), nil
}

// CheckExportPath is the server's rule for a root-key export path, for callers
// that must refuse the same path earlier (admin init, before it writes a config).
func CheckExportPath(path string, dataDirs []string) error {
	return checkExportPath(path, dataDirs)
}

// checkExportPath refuses an export path that is empty, relative, already
// exists, or lies inside one of the server's own data directories: the export
// is the only copy of the root key and belongs on removable media, off the box.
func checkExportPath(path string, dataDirs []string) error {
	const key = "server.certificates.private_ca.root_key_export_path"
	if path == "" {
		return fmt.Errorf("%s is empty", key)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be an absolute path (removable media, for example /media/usb/keyorix-root.key), got a relative one", key)
	}
	clean := filepath.Clean(path)
	// Compared with symlinks resolved on both sides (the export's directory
	// must exist), so a link from the media path into a data directory, or a
	// data directory reached through a link, is still caught. The filesystem
	// root is never a data directory (a working directory of / would refuse
	// every path).
	target := clean
	if dir, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
		target = filepath.Join(dir, filepath.Base(clean))
	}
	for _, d := range dataDirs {
		if d == "" {
			continue
		}
		abs, err := filepath.Abs(d)
		if err != nil {
			continue
		}
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			abs = r
		}
		if abs == string(filepath.Separator) {
			continue
		}
		for _, cand := range []string{clean, target} {
			if rel, err := filepath.Rel(abs, cand); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("%s (%s) is inside the server's data directory %s: the root key must leave this box; write it to removable media", key, clean, abs)
			}
		}
	}
	if _, err := os.Lstat(clean); err == nil {
		return fmt.Errorf("%s (%s) already exists: Keyorix never overwrites a root-key export; move it away or name a new file", key, clean)
	}
	return nil
}

// writeExport writes the encrypted root key to path (0600, new file only,
// synced), reads it back and checks that it decrypts with passphrase to the
// root of rootDER. On any failure the file is removed and an error returned:
// the CA is then not created (ADR-126 2.3, fail closed).
func writeExport(path string, blob []byte, passphrase localca.Secret, rootDER []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-configured export path, checked by checkExportPath
	if err != nil {
		return fmt.Errorf("the root-key export could not be created at %s: %w", path, err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if _, err = f.Write(blob); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("the root-key export could not be written to %s: %w", path, err)
	}
	rf, info, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		return fmt.Errorf("the root-key export at %s could not be read back: %w", path, err)
	}
	back, err := secretenv.ReadCapped(rf, info)
	_ = rf.Close()
	if err != nil {
		return fmt.Errorf("the root-key export at %s could not be read back: %w", path, err)
	}
	if err = localca.VerifyRootKeyExport(back, passphrase, rootDER); err != nil {
		return fmt.Errorf("the root-key export read back from %s does not decrypt to this CA's root: %w", path, err)
	}
	// The directory entry must be durable before the row is committed, or a
	// power cut on removable media could leave a CA whose export is gone.
	if err = syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("the directory of the root-key export %s could not be synced: %w", path, err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the export's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
