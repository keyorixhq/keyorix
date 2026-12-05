package bootchecks

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// KeyFilePermissions refuses to start (or, by default, loudly warns) when sensitive
// key material on disk — the wrapped DEK, the KEK salt, and TLS private keys — is readable
// by group or other, or is owned by anyone but the server's own uid or root (#3410: the
// owner can replace the file whatever its mode; the rule is secretenv.CheckOwner's, the one
// the KEYORIX_*_FILE secrets follow). Key writes are already 0600, but a file restored from a
// backup with a bad umask, or one left 0644 by an operator, would otherwise expose the wrapped
// DEK / TLS key to any local user with no signal. A wrong owner follows the same
// warn-or-refuse matrix as a wrong mode. Fails closed only when
// security.enable_file_permission_check is set (and not overridden by
// insecure_allow_unsafe_file_permissions); otherwise it warns. A not-yet-created key file (first
// boot) is skipped — it is created at 0600.
//
// ADR-112 implicit default (the key absent from the config): the encryption key material,
// which the server writes itself, fails closed (a fresh install) or warns (an upgrade in the
// grace period). A TLS private key is an input the orchestrator mounts (a Kubernetes Secret
// is root-owned 0644 by default), so under the implicit default it only warns, naming the
// file, its mode and the fix; an explicit enable_file_permission_check: true refuses on it
// as before.
//
// graceSoftened is true when the ADR-112 upgrade grace
// (cfg.Security.EnableFilePermissionCheckUpgradeGrace, decided by the caller from the
// database) turned a refusal into a warning, so the server can avoid recording that boot as
// "enforced". The server's enforceKeyFilePermissions and `admin diagnose` both call this.
func KeyFilePermissions(cfg *config.Config) (graceSoftened bool, err error) { // NOSONAR -- cognitive complexity 16, suppress go:S3776
	resolve := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(".", p)
	}
	var keyPaths, tlsPaths []string
	if cfg.Storage.Encryption.Enabled {
		keyPaths = append(keyPaths, resolve(cfg.Storage.Encryption.DEKPath), resolve(cfg.Storage.Encryption.EffectiveSaltPath()))
	}
	if cfg.Server.HTTP.TLS.Enabled {
		tlsPaths = append(tlsPaths, cfg.Server.HTTP.TLS.KeyFile)
	}
	if cfg.Server.GRPC.TLS.Enabled {
		tlsPaths = append(tlsPaths, cfg.Server.GRPC.TLS.KeyFile)
	}
	tlsPaths = appendBYOServedKey(cfg, tlsPaths)

	insecureKeys := untrustedKeyFiles(keyPaths)
	insecureTLS := untrustedKeyFiles(tlsPaths)
	if insecureKeys.empty() && insecureTLS.empty() {
		return false, nil
	}
	sec := cfg.Security
	if !sec.EnableFilePermissionCheck || sec.AllowUnsafeFilePermissions {
		log.Printf("WARNING: %s — chmod 600 and chown to the server's user. Set security.enable_file_permission_check to fail closed instead of warning.", insecureKeys.merge(insecureTLS).describe())
		return false, nil
	}
	if sec.EnableFilePermissionCheckImplicitDefault {
		for _, f := range insecureTLS.readable {
			log.Printf("WARNING: TLS private key %s is readable beyond its owner — chmod 600 it (Kubernetes: mount the Secret with defaultMode 0400), or set security.enable_file_permission_check: true explicitly to refuse to start on this (ADR-112: on the implicit default an orchestrator-mounted TLS key only warns).", f)
		}
		for _, f := range insecureTLS.foreign {
			log.Printf("WARNING: TLS private key %s — chown it to the server's user or to root (Kubernetes Secret volumes are root-owned, which is trusted), or set security.enable_file_permission_check: true explicitly to refuse to start on this (ADR-112: on the implicit default an orchestrator-mounted TLS key only warns).", f)
		}
		insecureTLS = keyFileProblems{}
		if insecureKeys.empty() {
			return false, nil
		}
	}
	msg := insecureKeys.merge(insecureTLS).describe()
	if sec.EnableFilePermissionCheckUpgradeGrace {
		// ADR-112 grace period: an upgraded deployment that never explicitly opted into
		// the check — it's failing closed only because of the new secure default. Don't
		// turn a pre-existing bad-permission file (present before this upgrade, previously
		// only warned about) into a boot-blocking regression. Warn loudly instead, naming
		// exactly how to comply. A fresh install never gets here (see
		// upgradegrace.FilePermissionGrace).
		log.Printf("WARNING: %s — this now fails closed by default (ADR-112); set to warn-only, which is what the pre-upgrade behavior was, with security.insecure_allow_unsafe_file_permissions, or (preferred) chmod the files to 0600, chown them to the server's user, and set security.enable_file_permission_check: true explicitly once compliant.", msg)
		return true, nil
	}
	return false, fmt.Errorf("%s — refusing to start (chmod 600 and chown the files to the server's user, or set security.insecure_allow_unsafe_file_permissions to override)", msg)
}

// appendBYOServedKey adds byo.key_file to the TLS key paths when it is the key the
// listeners serve (server.certificates.source: byo with a TLS listener enabled,
// ADR-126 2.5, servercert.ListenerCertificate). The listener's own tls.key_file is
// then not served; it stays checked, and a byo key that is one of those paths is
// not named twice.
func appendBYOServedKey(cfg *config.Config, tlsPaths []string) []string {
	byoKey := cfg.Server.Certificates.BYO.KeyFile
	if cfg.Server.Certificates.Source != config.CertSourceBYO || len(tlsPaths) == 0 || byoKey == "" || slices.Contains(tlsPaths, byoKey) {
		return tlsPaths
	}
	return append(tlsPaths, byoKey)
}

// keyFileProblems is what untrustedKeyFiles found: files readable beyond their owner
// ("path (mode NNN)") and files owned by an account the server does not trust
// ("path (owned by uid N, ...)").
type keyFileProblems struct {
	readable, foreign []string
}

func (k keyFileProblems) empty() bool { return len(k.readable)+len(k.foreign) == 0 }

func (k keyFileProblems) merge(o keyFileProblems) keyFileProblems {
	return keyFileProblems{readable: append(slices.Clone(k.readable), o.readable...), foreign: append(slices.Clone(k.foreign), o.foreign...)}
}

// describe is the operator-facing sentence: one clause per kind of problem.
func (k keyFileProblems) describe() string {
	var parts []string
	if len(k.readable) > 0 {
		parts = append(parts, "key material is readable beyond its owner: "+strings.Join(k.readable, ", "))
	}
	if len(k.foreign) > 0 {
		parts = append(parts, "key material is owned by an account the server does not trust: "+strings.Join(k.foreign, ", "))
	}
	return strings.Join(parts, "; ")
}

// untrustedKeyFiles judges every existing path by mode (any group or other bit) and by
// owner (secretenv.CheckOwner, #3410: the running user or root; any other owner can
// replace the file whatever its mode). The path is stat'd through symlinks, so a
// Kubernetes Secret volume's target is what is judged. Empty and absent paths are skipped.
func untrustedKeyFiles(paths []string) keyFileProblems {
	var out keyFileProblems
	for _, p := range paths {
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			continue // absent (e.g. created at 0600 on first boot) — nothing to check yet
		}
		if info.Mode().Perm()&0o077 != 0 {
			out.readable = append(out.readable, fmt.Sprintf("%s (mode %o)", p, info.Mode().Perm()))
		}
		if err := secretenv.CheckOwner(info); err != nil {
			if foe, ok := errors.AsType[*secretenv.ForeignOwnerError](err); ok {
				out.foreign = append(out.foreign, fmt.Sprintf("%s (owned by uid %d; the server runs as uid %d and trusts only that uid and root, because the owner can replace the file)", p, foe.UID, foe.ProcessUID))
			} else {
				out.foreign = append(out.foreign, fmt.Sprintf("%s (%v)", p, err))
			}
		}
	}
	return out
}
