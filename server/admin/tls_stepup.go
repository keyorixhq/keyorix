package admin

// tls_stepup.go: the step-up every state-changing `keyorix-server admin tls`
// command takes before it changes anything, the same one the other admin key
// commands take (`admin encryption rotate`, `rotate-kek`):
//
//  1. --confirm (checked by each command before this, with nothing opened);
//  2. this tree's exclusive database lock: refused next to a live server or
//     another admin command;
//  3. the key encryption key unlocked with the master passphrase
//     (--passphrase-fd/-file/-stdin, or KEYORIX_MASTER_PASSWORD; the key
//     provider's own material for file/env/KMS providers). A host account that
//     can run the binary but does not hold the key material is refused here,
//     with nothing changed and no audit record.
//
// The private CA's issuer key is sealed under the DEK this unlocks, so the
// rotate and reissue commands need it anyway; names and migrate take it too,
// because they change what clients are told to trust.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/serverguard"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/version"
	"gorm.io/gorm"
)

// tlsPassphraseSource is the master passphrase source of the tls subcommands.
var tlsPassphraseSource crypto.PassphraseSource

func init() {
	fdFlag, fileFlag, stdinFlag := crypto.RegisterPassphraseFlags(tlsCmd.PersistentFlags(), &tlsPassphraseSource, "", "master passphrase")
	tlsCmd.MarkFlagsMutuallyExclusive(fdFlag, fileFlag, stdinFlag)
}

// errTLSNotConfirmed refuses a state-changing tls command without --confirm.
var errTLSNotConfirmed = errors.New("nothing was changed: this command changes what clients trust, so it needs --confirm")

// tlsAdmin is an opened step-up: the lock, the unlocked key service and the database.
type tlsAdmin struct {
	cfg   *config.Config
	lock  *serverguard.Exclusive
	svc   *encryption.Service
	db    *gorm.DB
	store *privateca.GormStore
}

// openTLSAdmin takes the step-up described in this file's header.
func openTLSAdmin(cfg *config.Config) (_ *tlsAdmin, err error) {
	if !cfg.Storage.Encryption.Enabled {
		return nil, errors.New("nothing was changed: the admin tls commands unlock the encryption keys to prove the operator holds them (and the private CA's issuer key is sealed under them), but storage.encryption is off")
	}
	a := &tlsAdmin{cfg: cfg}
	defer func() {
		if err != nil {
			a.Close()
		}
	}()
	// A streamed passphrase before the database lock (ADMIN-ORDER-TAILS-1).
	passphrase := &passphraseOnce{src: tlsPassphraseSource}
	defer passphrase.wipe()
	if err := passphrase.preloadStream(cfg); err != nil {
		return nil, err
	}
	if a.lock, err = acquireDatabaseLock(cfg); err != nil {
		return nil, err
	}
	pass, err := passphrase.masterPassphrase(cfg)
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: no master passphrase (%w); pass --passphrase-fd/--passphrase-file/--passphrase-stdin or set KEYORIX_MASTER_PASSWORD", err)
	}
	if a.svc, err = encryptionops.InitLocalKeyOpService(cfg, ".", pass, false); err != nil {
		return nil, fmt.Errorf("nothing was changed: the encryption keys could not be unlocked: %w", err)
	}
	if a.db, err = storage.OpenGormDB(cfg); err != nil {
		return nil, err
	}
	a.store = &privateca.GormStore{DB: a.db, Cfg: cfg}
	return a, nil
}

// Close releases everything openTLSAdmin took, in reverse order.
func (a *tlsAdmin) Close() {
	closeGormDB(a.db)
	if a.svc != nil {
		a.svc.Shutdown()
	}
	if a.lock != nil {
		_ = a.lock.Release()
	}
}

func (a *tlsAdmin) deps() privateca.RotateDeps {
	return privateca.RotateDeps{
		Store: a.store, Sealer: privateca.ServiceSealer{Svc: a.svc},
		BuildDate: version.BuildDate, DataDirs: tlsDataDirs(a.cfg),
	}
}

// serverURL is the URL the printed login command uses, "" without HTTP.
func (a *tlsAdmin) serverURL(names []string) string {
	if !a.cfg.Server.HTTP.Enabled {
		return ""
	}
	return privateca.ServerURL(names, a.cfg.Server.HTTP.Port)
}

// tlsDataDirs are the directories a new root-key export may not be written
// into: the same set the server refuses at first start (server/boot_private_ca.go
// serverDataDirs).
func tlsDataDirs(cfg *config.Config) []string {
	return exportDataDirs(cfg, config.ResolvedPath(configPathFlag))
}

// exportDataDirs is tlsDataDirs for a config file at configPath (admin init
// asks it before that file exists).
func exportDataDirs(cfg *config.Config, configPath string) []string {
	dirs := []string{filepath.Dir(configPath)}
	dbFile, _ := sqlitepath.DatabaseFile(cfg.Storage.Database.Path) // the file the server opens; "" for in-memory
	for _, p := range []string{dbFile, cfg.Storage.Encryption.DEKPath, cfg.Storage.Encryption.SaltPath} {
		if p != "" {
			dirs = append(dirs, filepath.Dir(p))
		}
	}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	return dirs
}

// requirePrivateCA refuses a CA command on a config that does not use the CA.
func requirePrivateCA(cfg *config.Config, what string) error {
	if cfg.Server.Certificates.Source != config.CertSourcePrivateCA {
		return fmt.Errorf("nothing was changed: %s works on the private CA, but server.certificates.source is %q (use `keyorix-server admin tls migrate --to private-ca` first)", what, cfg.Server.Certificates.Source)
	}
	return nil
}
