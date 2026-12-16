package core

import (
	"context"
	"errors"
	"log"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// RefusedAdminDSNConfig is a dynamic-secret config whose stored admin_dsn names
// an option #3952 refuses (dsn.CheckLocalFileOptions): such a config can no
// longer issue. Its live leases still revoke with the option removed, except for
// the options revoke cannot remove (internal/dynamic/revoke_dsn.go), which leave
// them revoke_failed.
type RefusedAdminDSNConfig struct {
	ConfigID      uint
	ProjectID     uint
	EnvironmentID uint
	Name          string
	BackendType   string
	// Option is the first refused option found; the DSN may name more.
	Option string
	// Options names every refused option in the DSN (dsn.RefusedLocalFileOptions):
	// option names only, never a value or any other part of the DSN.
	Options []string
	// LiveLeases counts the config's active and revoke_failed leases.
	LiveLeases int
}

// RefusedAdminDSNReport is the result of ListConfigsWithRefusedAdminDSN.
type RefusedAdminDSNReport struct {
	Configs []RefusedAdminDSNConfig
	// Unreadable counts configs whose admin_dsn could not be decrypted, so they
	// were not checked.
	Unreadable int
}

// ListConfigsWithRefusedAdminDSN finds the configs, in every project including
// soft-deleted ones (their leases are still swept), whose stored admin_dsn would
// be refused at issue time (#3980). For the operator at upgrade: a startup
// warning, read-only. A storage error stops the scan and is returned.
func (c *KeyorixCore) ListConfigsWithRefusedAdminDSN(ctx context.Context) (*RefusedAdminDSNReport, error) {
	projects, err := c.storage.ListProjectsWithCounts(ctx, true)
	if err != nil {
		return nil, err
	}
	rep := &RefusedAdminDSNReport{}
	for _, p := range projects {
		if err := c.collectRefusedAdminDSNConfigs(ctx, p.ID, rep); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

// ListProjectConfigsWithRefusedAdminDSN is ListConfigsWithRefusedAdminDSN for one
// project, for an operator who must find the configs to fix with
// UpdateDynamicSecretConfigAdminDSN (DYNAMIC-ADMIN-DSN-1). It is gated like that
// update: actorID needs dynamic-secret admin authority on the project, because the
// report is derived from the decrypted admin DSNs. It names configs and refused
// option names only, never a DSN.
func (c *KeyorixCore) ListProjectConfigsWithRefusedAdminDSN(ctx context.Context, actorID, projectID uint) (*RefusedAdminDSNReport, error) {
	if projectID == 0 {
		return nil, validationErrorf("project_id is required")
	}
	if err := c.requireDynamicSecretAdminAuthority(ctx, actorID, projectID, 0); err != nil {
		return nil, err
	}
	rep := &RefusedAdminDSNReport{}
	if err := c.collectRefusedAdminDSNConfigs(ctx, projectID, rep); err != nil {
		return nil, &storageReadFault{cause: err}
	}
	return rep, nil
}

// collectRefusedAdminDSNConfigs appends projectID's configs with a refused
// admin_dsn option to rep.
func (c *KeyorixCore) collectRefusedAdminDSNConfigs(ctx context.Context, projectID uint, rep *RefusedAdminDSNReport) error {
	cfgs, err := c.storage.ListDynamicSecretConfigs(ctx, projectID, 0)
	if err != nil {
		return err
	}
	for _, cfg := range cfgs {
		adminDSN, derr := c.decryptAuthSecret(cfg.AdminDSNEnc, cfg.AdminDSNMeta, ports.DynamicSecretConfigAAD(cfg.ID, cfg.ProjectID, cfg.EnvironmentID))
		if derr != nil {
			rep.Unreadable++
			continue
		}
		fe, ok := errors.AsType[*dsn.ForbiddenOptionError](dsn.CheckLocalFileOptions(cfg.BackendType, adminDSN))
		if !ok {
			continue
		}
		leases, err := c.storage.ListDynamicSecretLeases(ctx, cfg.ID)
		if err != nil {
			return err
		}
		live := 0
		for _, l := range leases {
			if l.Status == "active" || l.Status == "revoke_failed" {
				live++
			}
		}
		rep.Configs = append(rep.Configs, RefusedAdminDSNConfig{
			ConfigID: cfg.ID, ProjectID: cfg.ProjectID, EnvironmentID: cfg.EnvironmentID, Name: cfg.Name, BackendType: cfg.BackendType,
			Option: fe.Option, Options: dsn.RefusedLocalFileOptions(cfg.BackendType, adminDSN), LiveLeases: live,
		})
	}
	return nil
}

// storedAdminDSNRefusedLine is the startup SECURITY line for one stored config;
// the only variable part is the config id, never the DSN, a host or an option value.
const storedAdminDSNRefusedLine = "SECURITY: dynamic secrets: config %d stores an admin_dsn with an option or transport setting (for example no TLS for redis or mongodb) that is refused at create and at issue; issue from this config fails until its admin_dsn is replaced"

// LogStoredAdminDSNRefusals logs, once at startup, one SECURITY line per stored
// dynamic-secret config (every project, soft-deleted ones included) whose admin_dsn
// carries an option that create and issue refuse: a local-file option
// (dsn.CheckLocalFileOptions), or a transport option the operator's policy refuses
// with no soft period (redis skip_verify, mongodb tlsInsecure; postgres and mysql
// once dsn.StoredSQLTransportGrace ends). It returns how many lines it logged.
// Read-only; a config whose DSN cannot be decrypted is skipped (the startup
// WARNING counts those); a storage error stops the scan and is returned.
func (c *KeyorixCore) LogStoredAdminDSNRefusals(ctx context.Context) (int, error) {
	projects, err := c.storage.ListProjectsWithCounts(ctx, true)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, p := range projects {
		cfgs, err := c.storage.ListDynamicSecretConfigs(ctx, p.ID, 0)
		if err != nil {
			return n, err
		}
		for _, cfg := range cfgs {
			adminDSN, derr := c.decryptAuthSecret(cfg.AdminDSNEnc, cfg.AdminDSNMeta, ports.DynamicSecretConfigAAD(cfg.ID, cfg.ProjectID, cfg.EnvironmentID))
			if derr != nil || !c.storedAdminDSNRefused(cfg.BackendType, adminDSN) {
				continue
			}
			log.Printf(storedAdminDSNRefusedLine, cfg.ID)
			n++
		}
	}
	return n, nil
}

// storedAdminDSNRefused reports whether IssueLease refuses adminDSN for one of its
// options: the local-file check, or checkAdminDSNTransportOnIssue's transport
// policy. A backend with no engine has no transport check.
func (c *KeyorixCore) storedAdminDSNRefused(backendType, adminDSN string) bool {
	if dsn.CheckLocalFileOptions(backendType, adminDSN) != nil {
		return true
	}
	engine, err := c.dynamicEngine(backendType)
	if err != nil {
		return false
	}
	w := adminDSNTransportWeakness(engine, adminDSN)
	return w != nil && !c.dynamicAllowInsecureTransport && !c.storedTransportGrace(w)
}

// storedAdminDSNHostlessLine is the startup WARNING line for one stored config whose
// postgres, mysql, redis or mongodb admin_dsn names no host; the only variable part is
// the config id.
const storedAdminDSNHostlessLine = "WARNING: dynamic secrets: config %d stores a %s admin_dsn that names no host, which is refused when saved since DSN-SAVE-TAILS-2; the drivers use the local host, which the egress guard refuses, so issue from this config fails until its admin_dsn is replaced"

// LogStoredHostlessAdminDSNs logs, once at startup, a WARNING for each stored
// postgres, mysql, redis or mongodb dynamic-secret config (every project, soft-deleted ones
// included) whose admin_dsn names no host (dsn.CheckNamesHost), at most limit lines
// and then one line with the rest. It returns how many configs it found. Read-only,
// never fatal; a config whose DSN cannot be decrypted is skipped (the startup
// WARNING counts those); a storage error stops the scan and is returned.
func (c *KeyorixCore) LogStoredHostlessAdminDSNs(ctx context.Context, limit int) (int, error) {
	projects, err := c.storage.ListProjectsWithCounts(ctx, true)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, p := range projects {
		cfgs, err := c.storage.ListDynamicSecretConfigs(ctx, p.ID, 0)
		if err != nil {
			return n, err
		}
		for _, cfg := range cfgs {
			adminDSN, derr := c.decryptAuthSecret(cfg.AdminDSNEnc, cfg.AdminDSNMeta, ports.DynamicSecretConfigAAD(cfg.ID, cfg.ProjectID, cfg.EnvironmentID))
			if derr != nil || dsn.CheckNamesHost(cfg.BackendType, adminDSN) == nil {
				continue
			}
			if n < limit {
				log.Printf(storedAdminDSNHostlessLine, cfg.ID, cfg.BackendType)
			}
			n++
		}
	}
	if n > limit {
		log.Printf("WARNING: dynamic secrets: ... and %d more config(s) store an admin_dsn that names no host", n-limit)
	}
	return n, nil
}
