// recovery_sheet.go writes the printable recovery sheet of the key ceremony
// (ADR-108 Amendment 1, "Saving to a file"): a plain-text file at a path the
// operator names, never inside one of the server's data directories, never
// over an existing file or through a symlink, mode 0600, synced, then read back
// and compared with the key in memory before the ceremony goes on.
package admin

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/internal/securefiles"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

// recoverySheetDataDirs are the directories a recovery sheet may not be
// written into, or below: the config file's directory, the SQLite database's,
// the key material's (dek_path, salt_path, and for the key provider and each
// fallback its KEK file, wrapped KEK and Shamir share files), the TLS and
// certificate directories (HTTP, gRPC, BYO with its CA bundle, the cert cache,
// the private CA's root key export, passphrase file and public root copy, the
// ACME EAB files, the TSA CA bundle, the identity-provider CA bundles), the
// directories Keyorix writes for others to collect (audit anchor publication,
// SIEM spool, evidence output), and the directories of the *_FILE secrets. A relative path counts against
// both the config directory (what the key files resolve against) and the
// working directory (what the TLS files resolve against). The server has no
// configured log or backup directory: its log goes to stderr, and a backup
// goes where `admin backup --output` says.
// TestRecoverySheetDataDirs_EveryPathField fails when a path-typed config
// field is neither refused here nor exempted there with a reason.
// sheetDataDir is one refused directory and how a refusal names it.
type sheetDataDir struct {
	path string
	name string
}

// secretFileDirName names a directory taken from a *_FILE secret's path: a
// relative X_FILE value may be the secret itself, so it is never echoed.
const secretFileDirName = "(the directory of a *_FILE secret)"

func recoverySheetDataDirs(cfg *config.Config) []sheetDataDir {
	cfgDir := filepath.Dir(config.ResolvedPath(configPathFlag))
	dirs := []sheetDataDir{{cfgDir, cfgDir}}
	enc := cfg.Storage.Encryption
	certs := cfg.Server.Certificates
	dbFile, _ := sqlitepath.DatabaseFile(cfg.Storage.Database.Path) // "" for in-memory: no directory
	files := []string{
		dbFile, enc.DEKPath, enc.SaltPath,
		cfg.Server.HTTP.TLS.CertFile, cfg.Server.HTTP.TLS.KeyFile,
		cfg.Server.GRPC.TLS.CertFile, cfg.Server.GRPC.TLS.KeyFile,
		certs.BYO.CertFile, certs.BYO.KeyFile, certs.BYO.CABundleFile,
		certs.PrivateCA.RootKeyExportPath, certs.PrivateCA.ExportCAFile,
		cfg.Audit.CheckpointNotary.CACertPath,
		cfg.IdentityProviders.CABundleFile,
	}
	for _, iss := range cfg.OIDC.Issuers {
		files = append(files, iss.CABundleFile)
	}
	for _, p := range cfg.SSO.Providers {
		files = append(files, p.CABundleFile)
	}
	// Secret files named in the config: a refusal names their directory as
	// secretFileDirName too, like the *_FILE secrets.
	secrets := []string{certs.PrivateCA.RootKeyPassphraseFile, certs.ACME.EABKeyIDFile, certs.ACME.EABHMACKeyFile}
	for _, kp := range append([]config.KeyProviderConfig{enc.KeyProvider}, enc.KeyProvider.Fallbacks...) {
		files = append(files, kp.FilePath, kp.WrappedKeyPath)
		secrets = append(secrets, kp.ShamirShareFiles...)
	}
	secrets = append(secrets, cfg.SecretFilePaths()...)
	add := func(dir string, secret bool) {
		name := func(p string) string {
			if secret {
				return secretFileDirName
			}
			return p
		}
		if filepath.IsAbs(dir) {
			dirs = append(dirs, sheetDataDir{dir, name(dir)})
			return
		}
		joined := filepath.Join(cfgDir, dir)
		dirs = append(dirs, sheetDataDir{joined, name(joined)})
		if abs, err := filepath.Abs(dir); err == nil {
			dirs = append(dirs, sheetDataDir{abs, name(abs)})
		}
	}
	for _, f := range files {
		if f != "" && f != ":memory:" {
			add(filepath.Dir(f), false)
		}
	}
	for _, f := range secrets {
		if f != "" {
			add(filepath.Dir(f), true)
		}
	}
	for _, d := range []string{
		cfg.Server.HTTP.TLS.CertCacheDir, cfg.Server.GRPC.TLS.CertCacheDir,
		cfg.Audit.AnchorPublication.Dir, cfg.Audit.SIEM.SpoolDir, cfg.EvidenceDelivery.OutputDir,
	} {
		if d != "" {
			add(d, false)
		}
	}
	return dirs
}

// refuseSheetInsideDataDirs returns an error naming the data directory when
// dir (already symlink-resolved) is one of dataDirs or below one. Each data
// directory is compared after resolving its own symlinks, and every ancestor of
// dir is also compared by identity (os.SameFile), so a bind mount or another
// case spelling on a case-insensitive filesystem is caught too.
func refuseSheetInsideDataDirs(dir string, dataDirs []sheetDataDir) error {
	for _, dd := range dataDirs {
		d := dd.path
		rd, err := filepath.EvalSymlinks(d)
		if err != nil {
			if rd, err = filepath.Abs(d); err != nil {
				continue
			}
		}
		if rel, err := filepath.Rel(rd, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s is inside the server's data directory %s: save the sheet on other media (for example a USB stick)", dir, dd.name)
		}
		for a := dir; ; a = filepath.Dir(a) {
			if sameDir(a, rd) {
				return fmt.Errorf("%s is inside the server's data directory %s: save the sheet on other media (for example a USB stick)", dir, dd.name)
			}
			if filepath.Dir(a) == a {
				break
			}
		}
	}
	return nil
}

// readBackRecoverySheet reads a sheet back for the compare. A variable so a
// test can inject a read-back mismatch.
var readBackRecoverySheet = func(path string) ([]byte, error) {
	f, _, err := secretenv.OpenRegular(path, syscall.O_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// writeRecoveryKeyFile writes a recovery sheet or an encrypted key into its
// file. A variable so a test can inject a failed write (a full disk).
var writeRecoveryKeyFile = func(f *os.File, content []byte) (int, error) { return f.Write(content) }

// writeRecoverySheet writes content to path under the rules above and returns
// the absolute path it wrote. On any error nothing is left behind: a file this
// call created is removed before it returns.
func writeRecoverySheet(path string, dataDirs []sheetDataDir, content []byte) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("no path given")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", fmt.Errorf("directory %s: %w", filepath.Dir(abs), err)
	}
	if err := refuseSheetInsideDataDirs(parent, dataDirs); err != nil {
		return "", err
	}
	target := filepath.Join(parent, filepath.Base(abs))

	// O_EXCL never opens an existing name (a file, a FIFO, a device or a
	// symlink, dangling or not), so the file opened here is one this call
	// created; O_NOFOLLOW says the same for the last path component.
	f, err := reserveRecoveryKeyOutputFile(target)
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		_ = f.Close()
		if rerr := os.Remove(target); rerr != nil && !os.IsNotExist(rerr) {
			return "", fmt.Errorf("%w; and it could not be deleted (%v): destroy %s, it holds a key that was never activated", err, rerr, target)
		}
		return "", err
	}
	info, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !info.Mode().IsRegular() {
		return fail(fmt.Errorf("%s is not a regular file", target))
	}
	if info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			return fail(fmt.Errorf("set mode 0600 on %s: %w", target, err))
		}
	}
	if _, err := writeRecoveryKeyFile(f, content); err != nil {
		return fail(fmt.Errorf("write %s: %w", target, err))
	}
	if err := f.Sync(); err != nil {
		return fail(fmt.Errorf("sync %s: %w", target, err))
	}
	if err := f.Close(); err != nil {
		return fail(fmt.Errorf("close %s: %w", target, err))
	}
	_ = securefiles.SyncDir(parent)
	back, err := readBackRecoverySheet(target)
	same := err == nil && bytes.Equal(back, content)
	clear(back)
	if !same {
		if err == nil {
			err = errors.New("the file read back differs from what was written")
		}
		return fail(fmt.Errorf("read back %s: %w; the file was deleted", target, err))
	}
	return target, nil
}
