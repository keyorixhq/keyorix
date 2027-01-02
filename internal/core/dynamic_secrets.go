// dynamic_secrets.go — on-demand database credentials (ADR-035): an operator
// registers a target (DynamicSecretConfig); callers issue short-lived leases that
// mint a role on the target; an auto-revoke sweep drops them at expiry. The admin
// DSN and each issued credential are encrypted at rest.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/netutil"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const defaultDynamicTTL = 1 * time.Hour

// defaultMaxLeaseTTL is the install-wide lease TTL ceiling used when
// KeyorixCore.dynamicMaxLeaseTTL is unset (mirrors config.DynamicSecretsConfig's
// own default so behaviour is identical whether or not the server wired
// SetDynamicMaxLeaseTTL, e.g. in tests that construct KeyorixCore directly).
const defaultMaxLeaseTTL = 90 * 24 * time.Hour

// maxDynamicTTLSeconds bounds a raw seconds value (ttl_seconds override) before it's
// multiplied into a time.Duration (mirrors MaxInactiveDays' overflow guard in
// inactivity_suspend.go). time.Duration is an int64 count of nanoseconds, so
// time.Duration(seconds) * time.Second overflows for seconds beyond roughly 2^63/1e9
// (~9.22e9s); a caller-supplied ttl_seconds above that wraps around to an arbitrary —
// possibly NEGATIVE — Duration that neither the per-config MaxTTLSeconds nor the
// install-wide ceiling clamp below can catch (both are plain ">" comparisons against a
// positive max, so a negative wrapped value sails through both). 100 years in seconds
// is comfortably below the overflow threshold while still far beyond any legitimate
// lease TTL, matching the generous-headroom style of MaxInactiveDays.
const maxDynamicTTLSeconds = 100 * 365 * 24 * 3600

// maxDynamicTTLSecondsAsInt is maxDynamicTTLSeconds clamped to the platform's int
// for comparing against int-typed TTL fields. On a 32-bit target (linux/arm) the
// 100-year bound does not fit in an int, which is a compile error, and no int can
// exceed math.MaxInt32 anyway, so the clamp changes no verdict there; on 64-bit
// targets it is the bound itself.
const maxDynamicTTLSecondsAsInt = min(maxDynamicTTLSeconds, math.MaxInt)

// parseDSNHost extracts the FIRST host (without port) from an admin DSN in any
// of the supported formats -- see parseDSNHosts, which this delegates to. Kept
// for callers (and existing tests) that only ever dealt with a single-host DSN;
// validateAdminDSNHost itself uses parseDSNHosts directly so a multi-host DSN
// gets every host checked, not just this first one.
//
// Returns "" when the format is unrecognised or no host can be extracted.
func parseDSNHost(dsn string) string {
	hosts := parseDSNHosts(dsn)
	if len(hosts) == 0 {
		return ""
	}
	return hosts[0]
}

// parseDSNHosts extracts every host named in an admin DSN, in any of the
// supported formats:
//   - URL-form: postgres://user:pass@host:port/db, mysql://…, mongodb://…, redis://…
//   - PostgreSQL key-value: host=xxx port=yyy user=zzz dbname=www
//   - MySQL tcp-wrapper: user:pass@tcp(host:port)/db or user:pass@(host:port)/db
//
// PostgreSQL supports a MULTI-HOST DSN for client-side failover, in both forms
// this function recognises: key-value (host=h1,h2,h3 port=p1,p2,p3 ...) and URL
// (postgres://user@h1:5432,h2:5432,h3:5432/db) -- pgconn.ParseConfig accepts
// both and tries each host in order (see internal/dynamic/postgres.go's
// dialPostgres). A guard that extracts only DSN.Host, or naively runs
// net.SplitHostPort/net.LookupHost against the whole comma-joined string
// (which fails with "too many colons in address" for the URL form, or a bogus
// hostname lookup for the key-value form), silently skips validation for EVERY
// host in the list -- not just the ones after the first. Every returned host is
// checked by validateAdminDSNHost, in list order, so a private/IMDS address
// anywhere in a multi-host DSN is still caught before the failover behavior
// ever gets a chance to dial it.
//
// Returns nil when the format is unrecognised or no host can be extracted.
// Thin wrapper over dsn.ParseDSNHosts (internal/core/dsn), moved there so this
// logic can be fuzzed cheaply as a leaf package — see that package's doc.go.
func parseDSNHosts(dsnStr string) []string { return dsn.ParseDSNHosts(dsnStr) }

// DynamicSecretTargetRefusedError is the egress/private-network policy refusing a
// dynamic-secret admin_dsn host (netutil.AdminDSNHostRefusedError; the guard moved
// to internal/netutil/admindsn_host.go, SEP S-g1-05). The API shows ClientMessage.
type DynamicSecretTargetRefusedError = netutil.AdminDSNHostRefusedError

// validateAdminDSNHost rejects an admin DSN naming a private or link-local host:
// every host parseDSNHosts extracts goes through netutil.ValidateAdminDSNHosts
// (internal/netutil/admindsn_host.go).
func validateAdminDSNHost(adminDSN string) error {
	return netutil.ValidateAdminDSNHosts(parseDSNHosts(adminDSN))
}

// CreateDynamicSecretConfigRequest registers a dynamic-secrets target.
type CreateDynamicSecretConfigRequest struct {
	Name              string
	ProjectID         uint
	EnvironmentID     uint
	BackendType       string
	AdminDSN          string
	CreationTemplate  string
	DefaultTTLSeconds int
	MaxTTLSeconds     int
	MaxActiveLeases   int
	CreatedBy         string
	// ActorID is the authenticated caller, used for the admin-authority check on
	// binding a backend (#162) — CreatedBy is a display username, not a resolvable
	// principal ID.
	ActorID uint
	// Classification is an optional data-sensitivity label (A.5.12) for the
	// credentials this config mints: "" or one of public|internal|confidential|restricted.
	Classification string
}

// IssuedLease is the credential returned to the caller once, on issue. Database
// backends populate Username/Password; cloud-IAM backends (AWS STS) leave those
// empty and populate Fields (access_key_id, secret_access_key, session_token, …).
type IssuedLease struct {
	LeaseID   string            `json:"lease_id"`
	Username  string            `json:"username,omitempty"`
	Password  string            `json:"password,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
	ExpiresAt time.Time         `json:"expires_at"`
}

// CreateDynamicSecretConfig validates the backend, encrypts the admin DSN, and
// stores the config.
func (c *KeyorixCore) CreateDynamicSecretConfig(ctx context.Context, req *CreateDynamicSecretConfigRequest) (*models.DynamicSecretConfig, error) {
	if err := validateCreateDynamicSecretConfigRequest(req); err != nil {
		return nil, err
	}
	// Verify the environment belongs to the stated project — same cross-reference
	// check CreateSecret already applies (secrets.go), and for the same reason:
	// without it, a project-admin on project A could bind a dynamic-secret config
	// whose EnvironmentID points at project B's environment. Downstream reads/leases
	// stay keyed off the config's own stored ProjectID (not the environment's), so
	// this wasn't a cross-project value leak, but it's real reference confusion — a
	// config an operator believes is scoped to (A, envX) is actually associated with
	// an environment that belongs to a project the creator may have no visibility
	// into at all.
	//
	// EnvironmentID == 0 is the documented project-wide sentinel (CLI's own
	// --environment-id help: "0 = project-wide") and must skip this lookup
	// entirely — GetEnvironment(ctx, 0) always fails (no environment has
	// primary key 0), so without this guard every project-wide config create
	// unconditionally failed with "environment 0 not found", regardless of
	// actor or project. Found while writing scripts/e2e/journeys/journey7.
	if req.EnvironmentID != 0 {
		if env, err := c.storage.GetEnvironment(ctx, req.EnvironmentID); err != nil {
			return nil, classifyReadErrorAs(err, ErrDynamicSecretNotFound, fmt.Sprintf("environment %d not found", req.EnvironmentID))
		} else if env.ProjectID != req.ProjectID {
			return nil, fmt.Errorf("environment %d does not belong to project %d", req.EnvironmentID, req.ProjectID)
		}
	}
	if _, err := c.dynamicEngine(req.BackendType); err != nil {
		return nil, err
	}
	// #162: binding a backend hands out standing access to mint live credentials
	// against it (a DB admin DSN or a cloud-IAM role) — the route only requires
	// secrets.write at the project/environment scope, which is too weak a gate for
	// that authority on its own (exact sibling of #90's rotation-backend check).
	if err := c.requireDynamicSecretAdminAuthority(ctx, req.ActorID, req.ProjectID, req.EnvironmentID); err != nil {
		return nil, err
	}
	if err := validateCreationTemplate(req.BackendType, req.CreationTemplate); err != nil {
		return nil, err
	}
	// SSRF guard: reject an admin_dsn whose host is a private or link-local address
	// unless the operator has explicitly opted in (allow_private_network_targets).
	// Prevents an internal operator from using Keyorix as a proxy to scan/reach
	// other services at its network position, including cloud IMDS.
	if err := c.enforceDynamicSecretSSRFGuard(req.AdminDSN); err != nil {
		return nil, err
	}
	// admin_dsn is project-admin input: refuse options that make the driver read the
	// server's local files (mysql allowAllFiles, mongodb tls*File, postgres ssl*/passfile).
	if err := dsn.CheckLocalFileOptions(req.BackendType, req.AdminDSN); err != nil {
		return nil, err
	}
	// A postgres/mysql admin_dsn with no host can never connect (DSN-SAVE-TAILS-2).
	if err := dsn.CheckNamesHost(req.BackendType, req.AdminDSN); err != nil {
		return nil, validationError(err)
	}
	// A redis/mongodb admin_dsn its parser refuses is never stored: the parser's
	// text quotes the DSN, password included (INFOSEC-DSN-REFUSE-1). After the host
	// check, so a hostless DSN gets its own refusal; that check stays silent on a
	// DSN net/url cannot read, and this one speaks.
	if err := c.checkAdminDSNParsesOnSave(req.BackendType, req.AdminDSN); err != nil {
		return nil, err
	}
	// #4374: a postgres/mysql admin_dsn whose connection does not verify the server
	// certificate is refused unless the operator allowed insecure transport.
	transportWeakness, err := c.checkAdminDSNTransportOnSave(req.BackendType, req.AdminDSN)
	if err != nil {
		return nil, err
	}
	// #94: the admin DSN is encrypted bound to DynamicSecretConfigAAD(cfg.ID, ...), so
	// it must be encrypted AFTER the row exists (cfg.ID is an auto-increment PK, not
	// known beforehand) — insert first with the DSN columns empty, then encrypt and
	// persist them in a second write. The inserted row IS visible between the two
	// writes: the insert commits on its own, and DeleteProject's #369 cascade disables
	// it by project, not by ID. So the second write touches ONLY the DSN columns
	// (SetDynamicSecretConfigAdminDSN, #2651); a full-row Save here wrote
	// disabled=false back over a concurrent DeleteProject.
	//
	// #3108: both writes run in ONE transaction, so a failure of the second (or of the
	// encryption between them) rolls the insert back instead of leaving a config row
	// with no DSN behind an error. The concurrency guard is unchanged:
	// CreateDynamicSecretConfig's lockLiveParent takes FOR SHARE on the project row
	// inside this transaction, so DeleteProject's cascade waits for our commit and
	// then disables the committed row.
	//
	// #4718: the config_created row (and, for an allowed weak transport, the
	// config_insecure_transport row) are written through the same transaction,
	// last (withAuditedMutation, fail closed): binding a backend is a grant of
	// standing authority to mint credentials, so a refused row binds nothing.
	var cfg *models.DynamicSecretConfig
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		row, err := insertDynamicSecretConfigRow(ctx, tx, c.now(), req)
		if err != nil {
			return err
		}
		dsnEnc, dsnMeta, err := c.encryptAuthSecret(req.AdminDSN, ports.DynamicSecretConfigAAD(row.ID, row.ProjectID, row.EnvironmentID))
		if err != nil {
			return fmt.Errorf("failed to encrypt admin DSN: %w", err)
		}
		row.AdminDSNEnc = dsnEnc
		row.AdminDSNMeta = dsnMeta
		// A direct read of row.AdminDSNEnc (the field every issue/renew-time decrypt
		// site later reads) passed to a validator-named call, distinct from
		// enforceDynamicSecretSSRFGuard(req.AdminDSN) above which validates the
		// pre-encryption plaintext parameter, not this field -- a static analyzer can
		// only recognize the field itself as validated via a call shaped like this one.
		if err := validateEncryptedAdminDSNField(row.AdminDSNEnc); err != nil {
			return fmt.Errorf("encrypted admin DSN is invalid: %w", err)
		}
		if err := tx.SetDynamicSecretConfigAdminDSN(ctx, row.ID, row.AdminDSNEnc, row.AdminDSNMeta); err != nil {
			return fmt.Errorf("failed to persist encrypted admin DSN: %w", err)
		}
		pid, actor := row.ProjectID, req.ActorID
		c.writeAuditEventFullOn(ctx, tgt, "dynamic_secret.config_created", &actor, nil, &pid, "",
			fmt.Sprintf("dynamic-secret config %q (%s) created in project %d", row.Name, row.BackendType, row.ProjectID))
		c.auditAdminDSNTransportAllowedOnSave(ctx, tgt, req.ActorID, row, transportWeakness)
		cfg = row
		return nil
	}); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateCreateDynamicSecretConfigRequest(req *CreateDynamicSecretConfigRequest) error {
	if req.Name == "" || req.ProjectID == 0 || req.AdminDSN == "" {
		return validationErrorf("name, project_id and admin_dsn are required")
	}
	if err := checkNameText("dynamic-secret config name", "name", req.Name); err != nil {
		return validationError(err)
	}
	if req.MaxTTLSeconds > 0 && req.DefaultTTLSeconds > req.MaxTTLSeconds {
		return validationErrorf("default_ttl_seconds (%d) cannot exceed max_ttl_seconds (%d)", req.DefaultTTLSeconds, req.MaxTTLSeconds)
	}
	// Sibling of dynamicTTL's override bound: DefaultTTLSeconds/MaxTTLSeconds are also
	// multiplied by time.Second (in dynamicTTL's clamp and RenewLease's per-lease hardCap
	// computation) with no upper bound otherwise, so an oversized value set here at
	// config-create time would overflow int64 nanoseconds just the same as an oversized
	// caller-supplied ttl_seconds override does. Reject both at the door.
	if req.DefaultTTLSeconds > maxDynamicTTLSecondsAsInt {
		return fmt.Errorf("default_ttl_seconds (%d) exceeds the maximum of %d seconds", req.DefaultTTLSeconds, int64(maxDynamicTTLSeconds))
	}
	if req.MaxTTLSeconds > maxDynamicTTLSecondsAsInt {
		return fmt.Errorf("max_ttl_seconds (%d) exceeds the maximum of %d seconds", req.MaxTTLSeconds, int64(maxDynamicTTLSeconds))
	}
	if !IsValidClassification(req.Classification) {
		return validationErrorf("classification must be one of public, internal, confidential, restricted (or empty)")
	}
	return nil
}

// requireDynamicSecretAdminAuthority refuses an actor without admin authority at the
// config's scope with an ErrPermissionDenied (403 / PermissionDenied). Failing to
// resolve the actor's roles is not a refusal: it is a storage read fault
// (ErrStorageReadUnavailable, 503 / Unavailable), and still fails closed.
func (c *KeyorixCore) requireDynamicSecretAdminAuthority(ctx context.Context, actorID, projectID, environmentID uint) error {
	ids, err := c.scopedRoleIDs(ctx, actorID, Scope{ProjectID: projectID, EnvironmentID: environmentID})
	if err != nil {
		return &storageReadFault{cause: fmt.Errorf("failed to resolve actor authority: %w", err)}
	}
	containsAdmin, err := c.roleSetContainsAdmin(ctx, ids)
	if err != nil {
		return &storageReadFault{cause: fmt.Errorf("failed to resolve actor authority: %w", err)}
	}
	if !containsAdmin {
		return permissionDeniedf("binding a dynamic-secret backend requires admin authority on this project")
	}
	return nil
}

func (c *KeyorixCore) enforceDynamicSecretSSRFGuard(adminDSN string) error {
	if c.dynamicAllowPrivateTargets {
		return nil
	}
	return validateAdminDSNHost(adminDSN)
}

// revalidateAdminDSN re-checks a just-decrypted admin DSN against the same SSRF guard
// applied once at config-create time (enforceDynamicSecretSSRFGuard), and returns dsn
// unchanged on success. Defense-in-depth: a config created before this guard existed, or
// before an operator tightened dynamic_secrets.allow_private_network_targets, would
// otherwise be trusted forever from its original create-time check alone.
func (c *KeyorixCore) revalidateAdminDSN(dsn string) (string, error) {
	if err := c.enforceDynamicSecretSSRFGuard(dsn); err != nil {
		return "", err
	}
	return dsn, nil
}

// validateEncryptedAdminDSNField checks that a just-encrypted admin DSN ciphertext is
// non-empty before it's persisted to DynamicSecretConfig.AdminDSNEnc — a direct read of
// that exact field (see CreateDynamicSecretConfig above), distinct from
// enforceDynamicSecretSSRFGuard's validation of the pre-encryption plaintext parameter.
// The real SSRF guard already ran on the plaintext before this; this only catches a
// degenerate empty-ciphertext bug before it's ever written to storage.
func validateEncryptedAdminDSNField(dsnEnc []byte) error {
	if len(dsnEnc) == 0 {
		return fmt.Errorf("admin_dsn: encrypted value is unexpectedly empty")
	}
	return nil
}

func insertDynamicSecretConfigRow(ctx context.Context, st storage.Storage, now time.Time, req *CreateDynamicSecretConfigRequest) (*models.DynamicSecretConfig, error) {
	cfg, err := st.CreateDynamicSecretConfig(ctx, &models.DynamicSecretConfig{
		Name:              req.Name,
		ProjectID:         req.ProjectID,
		EnvironmentID:     req.EnvironmentID,
		BackendType:       req.BackendType,
		CreationTemplate:  req.CreationTemplate,
		DefaultTTLSeconds: req.DefaultTTLSeconds,
		MaxTTLSeconds:     req.MaxTTLSeconds,
		MaxActiveLeases:   req.MaxActiveLeases,
		Classification:    req.Classification,
		CreatedBy:         req.CreatedBy,
		CreatedAt:         now,
		UpdatedAt:         now,
	})
	if err != nil {
		// #462: DynamicSecretConfig's doc comment states "one per (project, env,
		// name)"; the unique index uniq_dynamic_secret_configs_project_env_name backs
		// that up at the DB layer and CreateDynamicSecretConfig wraps a violation in
		// storage.ErrDuplicateDynamicSecretConfig. Surface a clean validation error
		// instead of a raw constraint-violation message.
		if errors.Is(err, storage.ErrDuplicateDynamicSecretConfig) {
			return nil, fmt.Errorf("a dynamic-secret config named %q already exists in this project and environment", req.Name)
		}
		return nil, err
	}
	return cfg, nil
}

func (c *KeyorixCore) GetDynamicSecretConfig(ctx context.Context, id uint) (*models.DynamicSecretConfig, error) {
	return c.storage.GetDynamicSecretConfig(ctx, id)
}

func (c *KeyorixCore) ListDynamicSecretConfigs(ctx context.Context, projectID, environmentID uint) ([]*models.DynamicSecretConfig, error) {
	cfgs, err := c.storage.ListDynamicSecretConfigs(ctx, projectID, environmentID)
	if err != nil {
		return nil, err
	}
	c.auditMachineNameListing(ctx, machineNamesListedDetail{ // D-C: one row per machine listing call
		Action: machineNamesListedDynamicConfigs, ProjectID: projectID, EnvironmentID: environmentID, NamesReturned: len(cfgs),
	})
	return cfgs, nil
}

// ClassifyDynamicSecretConfig sets (or clears, with "") the data-classification
// label on a dynamic-secret config and audits the change with a before/after diff.
func (c *KeyorixCore) ClassifyDynamicSecretConfig(ctx context.Context, actorID uint, configID uint, level string) (*models.DynamicSecretConfig, error) {
	if configID == 0 {
		return nil, validationErrorf("config id is required")
	}
	if !IsValidClassification(level) {
		return nil, validationErrorf("classification must be one of public, internal, confidential, restricted (or empty to clear)")
	}
	cfg, err := c.storage.GetDynamicSecretConfig(ctx, configID)
	if err != nil {
		return nil, classifyReadErrorAs(err, ErrDynamicSecretNotFound, "dynamic-secret config not found")
	}
	if cfg.Classification == level {
		return cfg, nil // no-op
	}
	old := cfg.Classification
	// #2698: a column-scoped write of `classification` alone, conditional on the
	// value this function read. The previous full-row Save carried the whole
	// pre-read struct back — `disabled` included — so a SetDynamicSecretConfigEnabled(false)
	// (the incident kill switch, which also revokes the config's live leases) or a
	// DeleteProject #369 cascade committing between the read above and this write was
	// silently undone, and IssueLease could mint real database credentials again. A
	// no-match means another classifier moved the label; fail closed rather than
	// clobber it, and write no audit event (nothing of ours was persisted).
	//
	// #4718: the label and its row commit together (fail closed), like
	// ClassifyMachineToken.
	aid := actorID
	pid := cfg.ProjectID
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		matched, terr := tx.SetDynamicSecretConfigClassification(ctx, cfg.ID, old, level, c.now())
		if terr != nil {
			return terr
		}
		if !matched {
			return fmt.Errorf("dynamic-secret config classification changed concurrently; re-read and retry")
		}
		diff := fmt.Sprintf(`{"classification":{"before":%q,"after":%q}}`, old, level)
		c.writeAuditEventDiffOn(ctx, tgt, "dynamic_secret.config_classified", &aid, nil, &pid, "",
			fmt.Sprintf("dynamic-secret config %q classification set to %q", cfg.Name, level), diff)
		return nil
	}); err != nil {
		return nil, err
	}
	cfg.Classification = level
	return cfg, nil
}

func (c *KeyorixCore) ListDynamicSecretLeases(ctx context.Context, configID uint) ([]*models.DynamicSecretLease, error) {
	return c.storage.ListDynamicSecretLeases(ctx, configID)
}

// SetDynamicSecretConfigEnabled toggles a config's Disabled flag and audits the
// change with a before/after diff (mirrors ClassifyDynamicSecretConfig). A
// disabled config refuses new IssueLease/RenewLease calls (#369). DeleteProject's
// cascade sets this automatically when the owning project is soft-deleted; this
// is also how an admin deliberately disables a config directly (e.g. incident
// response short of a full RevokeLeasesForConfig kill switch) or re-enables one
// afterward — including after restoring a project, which deliberately does NOT
// re-enable its configs on its own (see RestoreProject).
func (c *KeyorixCore) SetDynamicSecretConfigEnabled(ctx context.Context, actorID uint, configID uint, enabled bool) (*models.DynamicSecretConfig, error) {
	if configID == 0 {
		return nil, validationErrorf("config id is required")
	}
	cfg, err := c.storage.GetDynamicSecretConfig(ctx, configID)
	if err != nil {
		return nil, classifyReadErrorAs(err, ErrDynamicSecretNotFound, "dynamic-secret config not found")
	}
	disabled := !enabled
	if cfg.Disabled == disabled {
		return cfg, nil // no-op
	}
	// #2806: ENABLING requires the parent project to be live. #369's rule is
	// that a project's configs stay disabled across a delete AND across a
	// later RestoreProject, so that re-enabling one is always a fresh,
	// deliberate, audited decision taken while the project is live. Without
	// this check that decision can be taken while the project is soft-deleted
	// — invisible in every project-scoped view — and it then takes effect
	// silently the moment someone restores the project, with no
	// re-authorization at that point and nothing in the restore's own audit
	// trail about a credential-minting config coming back. Same shape as
	// #370's "a share silently reactivates on restore".
	//
	// GetProject is soft-delete-scoped, which is what makes this a liveness
	// check and not merely an existence check.
	//
	// Checked BEFORE the write and not after, unlike the parent-liveness
	// checks #2675 adds at the storage layer (lockLiveParent, write-then-
	// re-read-under-FOR-SHARE). That asymmetry is deliberate: those guard a
	// RACE against a concurrent cascade, where checking first leaves a window
	// for the cascade to run entirely between check and write. This one
	// guards a SERIAL path — one API call, no concurrency — so a pre-check is
	// sufficient and is the readable place for it. The racing case (a
	// DeleteProject committing between this check and the write) is closed in
	// the store: TransitionDynamicSecretConfigDisabled re-checks the project
	// with lockLiveParent in the enable's own transaction and refuses with
	// storage.ErrParentDeleted (INFOSEC-LIVENESS-RECHECK-1, C1).
	//
	// DISABLING is deliberately NOT gated: it is the safe direction, and
	// refusing it would make a deleted project's configs un-disableable,
	// which is strictly worse than the bug. One direction narrowed, not both.
	if enabled {
		if _, perr := c.storage.GetProject(ctx, cfg.ProjectID); perr != nil {
			return nil, classifyReadErrorAs(perr, ErrDynamicSecretNotFound, fmt.Sprintf("cannot enable a dynamic-secret config under project %d: project not found or deleted — restore the project first", cfg.ProjectID))
		}
	}
	old := cfg.Disabled
	cfg.Disabled = disabled
	cfg.UpdatedAt = c.now()
	aid := actorID
	pid := cfg.ProjectID
	state := "enabled"
	if disabled {
		state = "disabled"
	}
	// #4718: the flag and its row commit together. Enabling lets the config mint
	// credentials again, a grant: fail closed. Disabling is the kill switch, a
	// revocation: never blocked by the audit log, its row owed.
	if err := c.withAuditedOrOwedMutation(ctx, enabled, func(tx storage.Storage, tgt auditTarget) error {
		matched, terr := tx.TransitionDynamicSecretConfigDisabled(ctx, cfg, old)
		if terr != nil {
			return terr
		}
		if !matched {
			// Lost the race: the row's persisted disabled value moved away from old
			// between the GetDynamicSecretConfig read and this write (a concurrent
			// enable/disable, or an unrelated concurrent edit) — treat as a rejected
			// write, not silently applied, exactly like TransitionMachineIdentityState's
			// #388/#518 lost-race handling.
			return fmt.Errorf("dynamic-secret config %d's enabled state changed concurrently; retry", configID)
		}
		diff := fmt.Sprintf(`{"disabled":{"before":%t,"after":%t}}`, old, disabled)
		c.writeAuditEventDiffOn(ctx, tgt, "dynamic_secret.config_"+state, &aid, nil, &pid, "",
			fmt.Sprintf("dynamic-secret config %q %s", cfg.Name, state), diff)
		return nil
	}); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *KeyorixCore) GetDynamicSecretLease(ctx context.Context, leaseID string) (*models.DynamicSecretLease, error) {
	return c.storage.GetDynamicSecretLease(ctx, leaseID)
}

// IssueLease mints a short-lived credential on the target and persists the lease.
// The plaintext credential is returned ONCE; only its encrypted form is stored.
// ttlSeconds<=0 uses the config default (or 1h).
//
// LOW (#97): a genuine process crash (SIGKILL/OOM/panic bypassing defers) between
// engine.Issue minting the credential on the target and this function persisting the
// lease row leaves an orphan invisible to every list/revoke/sweep path (all keyed off
// the lease table) — cleanupOrphanedRole only covers synchronous Go-level errors
// returned by the steps AFTER Issue, not a hard crash. Fully closing this needs
// crash-safe two-phase persistence (write a pre-mint marker, reconcile it against the
// target on restart) across all 8 backend engines — out of proportion for a LOW
// finding. The log line below is a partial mitigation: it gives an operator a
// searchable breadcrumb (config, backend, target-ish role hint) to correlate against
// server logs during incident response if a mint never resulted in a lease row.
func (c *KeyorixCore) IssueLease(ctx context.Context, configID uint, ttlSeconds int, userID uint) (*IssuedLease, error) { // NOSONAR -- cognitive complexity 19, suppress go:S3776
	// #4159: a suspended or deprovisioned human actor is refused here too, not
	// only at the transports' authentication (a machine actor is not checked).
	if err := c.requireActorActive(ctx, userID); err != nil {
		return nil, err
	}
	cfg, err := c.storage.GetDynamicSecretConfig(ctx, configID)
	if err != nil {
		return nil, classifyReadErrorAs(err, ErrDynamicSecretNotFound, "dynamic-secret config not found")
	}
	// ADR-061 A1 §4: the agent and MCP rules hold on every route that mints, by id
	// as well as by reference. A machine actor without its identity type refuses.
	issuer, err := leaseCallerFromContext(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := c.requireAgentLeaseRules(ctx, issuer, Scope{ProjectID: cfg.ProjectID, EnvironmentID: cfg.EnvironmentID}); err != nil {
		return nil, err
	}
	// #369: refuse to mint against a config DeleteProject's cascade (or an admin)
	// disabled, and refuse when the owning project/environment has since been
	// soft-deleted directly — a principal who still holds a role scoped to a
	// "deleted" project must not be able to keep minting fresh database
	// credentials against it just because the RBAC join that resolved their
	// authority doesn't itself check project liveness.
	if cfg.Disabled {
		return nil, dynamicPreconditionf("dynamic-secret config is disabled")
	}
	if err := c.requireLiveProjectAndEnvironment(ctx, cfg.ProjectID, cfg.EnvironmentID); err != nil {
		return nil, err
	}
	engine, err := c.dynamicEngine(cfg.BackendType)
	if err != nil {
		return nil, err
	}
	// A backend with no DB-level expiry (MySQL/MongoDB) relies entirely on the
	// auto-revoke sweeper to enforce the lease TTL. Issuing from it while the
	// sweeper is disabled would mint a credential whose advertised expiry is never
	// enforced — a false promise — so refuse and point the operator at the fix.
	if !engine.SupportsNativeExpiry() && !c.dynamicSweepEnabled {
		return nil, dynamicPreconditionf("cannot issue from the %s backend while the auto-revoke sweeper is disabled: its lease TTL is enforced only by the sweeper, so the credential would never expire — enable dynamic_secrets.sweep_enabled", cfg.BackendType)
	}
	// Enforce the config's active-lease ceiling so a caller can't mint unbounded real DB
	// roles/users (resource exhaustion on the target). A small race under concurrency is
	// acceptable for a soft resource cap.
	if cfg.MaxActiveLeases > 0 {
		active, cerr := c.storage.CountActiveLeases(ctx, configID)
		if cerr != nil {
			return nil, &storageReadFault{cause: fmt.Errorf("failed to check active lease count: %w", cerr)}
		}
		if active >= int64(cfg.MaxActiveLeases) {
			return nil, dynamicPreconditionf("active-lease limit reached for this config (%d); revoke a lease before issuing another", cfg.MaxActiveLeases)
		}
	}
	adminDSN, err := c.decryptAuthSecret(cfg.AdminDSNEnc, cfg.AdminDSNMeta, ports.DynamicSecretConfigAAD(cfg.ID, cfg.ProjectID, cfg.EnvironmentID))
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt admin DSN: %w", err)
	}
	adminDSN, err = c.revalidateAdminDSN(adminDSN)
	if err != nil {
		return nil, err
	}
	if issuer.agent {
		ttlSeconds = agentLeaseTTLSeconds(ttlSeconds)
	}
	ttl, err := c.dynamicTTL(cfg, ttlSeconds)
	if err != nil {
		return nil, err
	}
	if err := c.checkAdminDSNTransportOnIssue(ctx, engine, cfg, adminDSN, userID); err != nil {
		return nil, err
	}

	// Logged BEFORE the mint (not after) so the breadcrumb survives a crash during or
	// immediately after engine.Issue — see the crash-orphan note on IssueLease's doc
	// comment (#97).
	log.Printf("dynamic-secrets: issuing a %s credential (config=%q id=%d project=%d ttl=%s)", cfg.BackendType, cfg.Name, cfg.ID, cfg.ProjectID, ttl)
	issueCtx, reported := withIssuedRoleCapture(ctx)
	cred, roleName, err := engine.Issue(issueCtx, adminDSN, cfg.CreationTemplate, ttl)
	if err != nil {
		// The engine named an account before its first target write, so a failure (a
		// contained client panic above all) may have left it behind with no lease.
		if name := reported(); name != "" {
			c.cleanupAbortedIssue(ctx, cfg, engine, adminDSN, name, userID)
		}
		return nil, fmt.Errorf("failed to issue credential: %w", err)
	}
	// leaseID is generated BEFORE encryption (not after, as in the pre-#94 order) so
	// DynamicSecretLeaseAAD can bind the credential's ciphertext to it — leaseID is a
	// random token assigned by us, not an auto-increment PK, so it's available without
	// a two-phase insert-then-update (contrast CreateDynamicSecretConfig above).
	leaseID, err := generateSecureToken()
	if err != nil {
		c.cleanupOrphanedRole(ctx, cfg, engine, adminDSN, roleName, userID)
		return nil, err
	}
	credJSON, _ := json.Marshal(cred) // #nosec G117 -- intentional: serialized only to be immediately encrypted at rest below, never persisted or logged in cleartext
	credEnc, credMeta, err := c.encryptAuthSecret(string(credJSON), ports.DynamicSecretLeaseAAD(leaseID, cfg.ID))
	if err != nil {
		// The role exists on the target — revoke it so we don't leak it.
		c.cleanupOrphanedRole(ctx, cfg, engine, adminDSN, roleName, userID)
		return nil, fmt.Errorf("failed to encrypt credential: %w", err)
	}
	// #97: cloud-IAM engines (AWS STS, Kubernetes) floor the REQUESTED ttl up to their
	// own provider minimum (900s/600s) when minting, so the credential returned is
	// valid for longer than a short-ttl caller asked for — but ExpiresAt computed from
	// the requested ttl alone would understate that, making Keyorix believe (and the
	// auto-revoke sweep act on) an earlier expiry than the credential's true,
	// provider-enforced one. Both engines surface the actual granted expiry in
	// cred.Fields["expiration"] (RFC3339); trust it over the requested-ttl computation
	// whenever the engine provides it.
	expiresAt := c.now().Add(ttl)
	if raw := cred.Fields["expiration"]; raw != "" {
		if actual, perr := time.Parse(time.RFC3339, raw); perr == nil {
			expiresAt = actual
		}
	}
	issuedByUser, issuedByMachine := issuer.issuerColumns()
	// ADR-139: the issuer's liveness again, on its locked row (actorActiveFence),
	// in the transaction that records the lease. A suspension committed since the
	// check at the top refuses the lease, and the credential minted for it is
	// revoked below like any lease that does not persist.
	var lease *models.DynamicSecretLease
	err = txConflictFault(c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		if aerr := requireActorActiveInTx(ctx, tx, userID); aerr != nil {
			return aerr
		}
		var cerr error
		lease, cerr = tx.CreateDynamicSecretLease(ctx, &models.DynamicSecretLease{
			ConfigID:       cfg.ID,
			LeaseID:        leaseID,
			ProjectID:      cfg.ProjectID,
			EnvironmentID:  cfg.EnvironmentID,
			RoleName:       roleName,
			CredentialEnc:  credEnc,
			CredentialMeta: credMeta,
			Status:         "active",
			IssuedAt:       c.now(),
			ExpiresAt:      expiresAt,

			IssuedByUserID:            issuedByUser,
			IssuedByMachineIdentityID: issuedByMachine,
		})
		return cerr
	}))
	if err != nil {
		if errors.Is(err, ErrPermissionDenied) {
			c.cleanupOrphanedRole(ctx, cfg, engine, adminDSN, roleName, userID)
			return nil, err
		}
		// Also the #2652 path: storage refuses an active lease whose config a
		// concurrent DeleteProject (#369) or disable committed after the cfg.Disabled
		// check above, so the credential minted for it is revoked here, not leaked.
		c.cleanupOrphanedRole(ctx, cfg, engine, adminDSN, roleName, userID)
		if errors.Is(err, storage.ErrDynamicSecretConfigDisabled) {
			return nil, dynamicPreconditionf("dynamic-secret config is disabled")
		}
		return nil, fmt.Errorf("failed to persist lease: %w", err)
	}
	uid := userID
	pid := cfg.ProjectID
	// Audit-before-disclosure (#4716), like LogSecretReadWithProject and
	// LogCryptoInventoryRead: the credential leaves this function only if its
	// dynamic_lease.issued event was committed. The lease id and expiry exist only
	// after the mint, so the audit cannot come first; checking the committed result
	// before the return is equivalent for the disclosure, because nothing has been
	// shown to the caller yet. A panic in the writer comes back as false.
	if !c.writeAuditEventFull(ctx, "dynamic_lease.issued", &uid, nil, &pid, "",
		fmt.Sprintf("issued dynamic credential (lease=%s, config=%q, ttl=%s)", lease.LeaseID, cfg.Name, ttl)) {
		c.abortUnauditedLease(ctx, cfg, engine, adminDSN, lease, userID)
		return nil, fmt.Errorf("%w: audit event %q was not recorded; the credential was revoked and not returned, retry", ErrMutationAuditUnavailable, "dynamic_lease.issued")
	}
	return &IssuedLease{LeaseID: lease.LeaseID, Username: cred.Username, Password: cred.Password, Fields: cred.Fields, ExpiresAt: expiresAt}, nil
}

// cleanupOrphanedRole drops a just-minted role after a post-mint failure aborts the
// issue (encryption / token-gen / lease-persist failed). If the drop itself fails,
// the role would otherwise be a LIVE credential with no lease row — invisible to
// every list/sweep/revoke path (all keyed off the lease table) and therefore
// permanent and undrop-able. To keep it visible, we record a revoke_failed lease
// capturing the role name and audit it, mirroring RevokeLease's failure handling.
func (c *KeyorixCore) cleanupOrphanedRole(ctx context.Context, cfg *models.DynamicSecretConfig, engine ports.DynamicBackendEngine, adminDSN, roleName string, userID uint) {
	c.revokeOrRecordOrphan(ctx, cfg, engine, adminDSN, roleName, userID)
}

// revokeOrRecordOrphan is the body of cleanupOrphanedRole. It reports whether the role
// was dropped cleanly (true) or a revoke_failed row was recorded instead (false), for the
// one caller that must also close a lease row it already persisted (abortUnauditedLease).
func (c *KeyorixCore) revokeOrRecordOrphan(ctx context.Context, cfg *models.DynamicSecretConfig, engine ports.DynamicBackendEngine, adminDSN, roleName string, userID uint) (revoked bool) {
	if err := engine.Revoke(ctx, adminDSN, roleName); err == nil {
		return true // role dropped cleanly — nothing to track
	} else {
		now := c.now()
		leaseID, gerr := generateSecureToken()
		if gerr != nil {
			leaseID = "orphan-" + roleName // last-resort id so the row still persists
		}
		// No credential is stored — the issue was aborted; only the role name
		// matters so an operator can drop it. CredentialEnc is intentionally empty.
		// RevokeError is fixed wording: err is a driver error that can quote the DSN or a
		// row value (INV-CORE-audit-description-no-external-error-text); the log line
		// below has it.
		// Through besteffort.Run: a PANIC in this write must not skip the
		// revoke_failed audit event below, which is the operator's only other
		// signal that a live, unleased role exists.
		besteffort.Run(ctx, "dynamic_secrets.cleanupOrphanedRole.CreateDynamicSecretLease", func() error {
			_, lerr := c.storage.CreateDynamicSecretLease(ctx, &models.DynamicSecretLease{
				ConfigID:      cfg.ID,
				LeaseID:       leaseID,
				ProjectID:     cfg.ProjectID,
				EnvironmentID: cfg.EnvironmentID,
				RoleName:      roleName,
				Status:        "revoke_failed",
				RevokeError:   "orphaned on aborted issue: the role was not dropped (see the server log)",
				IssuedAt:      now,
				ExpiresAt:     now,
				RevokedAt:     &now,
			})
			return lerr
		})
		var uidPtr *uint
		if userID != 0 {
			uidPtr = &userID
		}
		var pidPtr *uint
		if cfg.ProjectID != 0 {
			pid := cfg.ProjectID
			pidPtr = &pid
		}
		log.Printf("SECURITY: failed to clean up orphaned dynamic role %s after an aborted issue (config=%q): %s", roleName, cfg.Name, ports.SanitizeErrorMessage(err))
		c.writeAuditEventFailedFull(ctx, "dynamic_lease.revoke_failed", uidPtr, nil, pidPtr, "",
			fmt.Sprintf("FAILED to clean up orphaned dynamic role %s after an aborted issue (config=%q) — drop it manually", roleName, cfg.Name))
		return false
	}
}

// errLeaseRowGone is RevokeLease's revocation write matching no lease row: the row
// was deleted concurrently, after the target drop.
var errLeaseRowGone = errors.New("no lease row remained to record the revocation")

// RevokeLease revokes a lease on the target and marks it revoked (or
// revoke_failed if the target drop fails, surfacing it to an operator).
func (c *KeyorixCore) RevokeLease(ctx context.Context, leaseID string, userID uint, reason string) error {
	lease, err := c.loadLeaseForRevoke(ctx, leaseID)
	if err != nil {
		return err
	}
	// ADR-061 A1 §4: an agent identity revokes only the leases it issued, on
	// every route, whatever else its roles say (secrets.write from an admin role
	// widens nothing for an agent).
	if caller := leaseIssuerFromContext(ctx, userID); caller.agent && !caller.owns(lease) {
		return ErrLeaseNotOwn
	}
	return c.revokeLoadedLease(ctx, lease, userID, reason)
}

// revokeLeaseByID is RevokeLease without the agent ownership rule, for a
// revocation the server makes on its own account: the project-deletion cascade
// must revoke every lease of the project whoever deleted it.
func (c *KeyorixCore) revokeLeaseByID(ctx context.Context, leaseID string, userID uint, reason string) error {
	lease, err := c.loadLeaseForRevoke(ctx, leaseID)
	if err != nil {
		return err
	}
	return c.revokeLoadedLease(ctx, lease, userID, reason)
}

func (c *KeyorixCore) loadLeaseForRevoke(ctx context.Context, leaseID string) (*models.DynamicSecretLease, error) {
	lease, err := c.storage.GetDynamicSecretLease(ctx, leaseID)
	if err != nil {
		// A fault is ErrStorageReadUnavailable, never "lease not found": the
		// underlying credential may still be live and the revoke must be retried.
		return nil, classifyReadErrorAs(err, ErrDynamicSecretNotFound, "lease not found")
	}
	return lease, nil
}

func (c *KeyorixCore) revokeLoadedLease(ctx context.Context, lease *models.DynamicSecretLease, userID uint, reason string) error {
	// Admit revoke_failed too: a prior revoke whose target drop failed left the underlying
	// credential LIVE, so it must remain retryable (manually or via the sweep). Only an
	// already-revoked/expired lease is a no-op.
	if lease.Status != "active" && lease.Status != "revoke_failed" {
		return dynamicPreconditionf("lease is not active (status %s)", lease.Status)
	}
	cfg, err := c.storage.GetDynamicSecretConfig(ctx, lease.ConfigID)
	if err != nil {
		return classifyReadErrorAs(err, ErrDynamicSecretNotFound, "config not found")
	}
	engine, err := c.dynamicEngine(cfg.BackendType)
	if err != nil {
		return err
	}
	adminDSN, err := c.decryptAuthSecret(cfg.AdminDSNEnc, cfg.AdminDSNMeta, ports.DynamicSecretConfigAAD(cfg.ID, cfg.ProjectID, cfg.EnvironmentID))
	if err != nil {
		return fmt.Errorf("failed to decrypt admin DSN: %w", err)
	}
	adminDSN, err = c.revalidateAdminDSN(adminDSN)
	if err != nil {
		return err
	}
	now := c.now()
	var uidPtr *uint
	if userID != 0 {
		uidPtr = &userID
	}
	pid := lease.ProjectID
	if rerr := engine.Revoke(ctx, adminDSN, lease.RoleName); rerr != nil {
		lease.Status = "revoke_failed"
		log.Printf("failed to revoke dynamic secret lease %s: %s", lease.LeaseID, ports.SanitizeErrorMessage(rerr))
		lease.RevokeError = "backend revoke failed — see the server log for details"
		// #3980: an admin_dsn option revoke cannot strip is the whole reason. The column
		// names the option (a name, never a value) and the one thing an operator can do;
		// fe's own text, with its per-backend reason, is in the log line above, not in the
		// row an admin reads in the UI and API.
		refusedOption := "" // named in the audit row; the driver error is not
		// #5597: the target answered "already gone" but that answer could not be confirmed as
		// the real API's or database's. The lease stays revoke_failed (unrevoked, retried by the
		// sweep, counted live), marked as unconfirmed so an operator can tell it from a plain failure.
		if errors.Is(rerr, dsn.ErrRevokeUnconfirmed) {
			lease.RevokeError = "revocation unconfirmed: the target answered that the credential is already gone, but that answer could not be confirmed; the credential may still be live and the revoke is retried"
			refusedOption = ": revocation unconfirmed (the target's not-found answer could not be confirmed)"
		}
		// #6124: the target refused the admin role the privilege to drop the role (PostgreSQL 16+
		// without INHERIT and SET on it). Fixed wording; the driver error is in the log line above.
		if errors.Is(rerr, dsn.ErrRevokeAccessDenied) {
			lease.RevokeError = "backend revoke refused: the admin role lacks the privilege to drop the role (PostgreSQL 16 or later: grant it INHERIT and SET on the role, see docs/dynamic-secrets-postgresql.md); the credential may still be live and the revoke is retried"
			refusedOption = ": the admin role lacks the privilege to drop the role"
		}
		if fe, ok := errors.AsType[*dsn.ForbiddenOptionError](rerr); ok {
			lease.RevokeError = fmt.Sprintf("backend revoke refused: admin_dsn option %q blocks the revoke; drop the lease's role by hand (the reason is in the server log)", fe.Option)
			refusedOption = fmt.Sprintf(": admin_dsn option %q refused", fe.Option)
		}
		// Deliberately NOT stamping RevokedAt here: the target drop failed, so the
		// credential is still live. Stamping it would make the audit trail / API
		// falsely claim the role was dropped at this time, even though it wasn't —
		// and it wasn't dropped at all yet, so there is no "revoked at" moment to
		// record. RevokedAt is set only on the success path below.
		// #2698: record only the revocation columns. The former full-row Save also
		// rewrote expires_at from this call's pre-read copy.
		//
		// #2836 review: the outcome is checked rather than discarded. This branch
		// already fails closed for the caller (it returns the target-revoke error
		// below, which is the more important fact and must not be replaced), but a
		// no-match or a storage error means the `revoke_failed` marker — the thing
		// that tells an operator this credential is STILL LIVE and needs dropping
		// by hand — never reached the database. There is no row left to carry that
		// warning, so the log is the only place it can go.
		if matched, rrerr := c.storage.RecordDynamicSecretLeaseRevocation(ctx, lease.LeaseID, lease.Status, lease.RevokeReason, lease.RevokeError, lease.RevokedAt); rrerr != nil || !matched {
			log.Printf("dynamic secret lease %s: target revoke FAILED and the revoke_failed marker could not be "+
				"persisted (matched=%v, err=%s) — the credential is still live with no row recording it",
				lease.LeaseID, matched, ports.SanitizeErrorMessage(rrerr))
		}
		c.writeAuditEventFailedFull(ctx, "dynamic_lease.revoke_failed", uidPtr, nil, &pid, "",
			fmt.Sprintf("FAILED to revoke dynamic lease %s (role %s) on its target%s", lease.LeaseID, lease.RoleName, refusedOption))
		return fmt.Errorf("failed to revoke on target: %w", rerr)
	}
	lease.Status = "revoked"
	lease.RevokeReason = reason
	lease.RevokeError = "" // clear any error from a prior failed attempt — this retry succeeded
	lease.RevokedAt = &now
	// #97: for most ephemeral backends (AWS STS, Azure, GCP, and Kubernetes unless
	// opted into bound-token revocation) engine.Revoke above is a documented no-op
	// — the credential cannot be invalidated early at the provider, only marked
	// dead in Keyorix's own bookkeeping. Saying "revoked" outright would
	// misleadingly imply the credential is dead; it remains live until its own
	// provider-enforced expiry (lease.ExpiresAt, corrected to the actual granted
	// expiry at issue — see IssueLease). RevokeInvalidatesCredential tells us
	// whether THIS lease's specific adminDSN actually got a real revoke (e.g. a
	// Kubernetes config with "revocable":true), so that case is audited honestly
	// as a genuine revoke rather than lumped in with the no-op backends.
	msg := fmt.Sprintf("revoked dynamic lease %s (reason=%s)", lease.LeaseID, reason)
	if engine.IsEphemeralBackend() && !engine.RevokeInvalidatesCredential(adminDSN) {
		msg = fmt.Sprintf("marked dynamic lease %s revoked locally (reason=%s); the %s credential cannot be invalidated early and remains live until its provider-enforced expiry at %s",
			lease.LeaseID, reason, cfg.BackendType, lease.ExpiresAt.UTC().Format(time.RFC3339))
	}
	// The target credential IS already dropped (engine.Revoke above succeeded):
	// that cannot be undone, and must not be. FIX-AUDIT-OUTAGE-NARROWING-1 (G18,
	// ADR-112 Amendment 9 rules 2 and 9): a revocation is never failed by the audit
	// log, so the lease's revocation columns (#2698: those only) and a pending record
	// of its dynamic_lease.revoked row commit together (commitOwingAudit), and the
	// row is then appended or left for the backfill. Before, a refused row was
	// stamped on the lease as an audit gap and failed the call (#2406), which made
	// RevokeLeasesForConfig and the bulk-revoke handlers report a revocation that
	// had happened as failed, with no record left to complete the trail.
	revokedEvent := func() *models.AuditEvent {
		return buildAuditEvent(ctx, "dynamic_lease.revoked", uidPtr, nil, &pid, "", msg, "")
	}
	record := func(st storage.Storage) error {
		matched, err := st.RecordDynamicSecretLeaseRevocation(ctx, lease.LeaseID, lease.Status, lease.RevokeReason, lease.RevokeError, lease.RevokedAt)
		if err == nil && !matched {
			return errLeaseRowGone
		}
		return err
	}
	if err := c.commitOwingAudit(ctx, record, revokedEvent()); err != nil {
		// A commit whose acknowledgement was lost reports an error although the
		// revocation and its pending record are durable: read the row back, and owe
		// nothing more when it records this revocation (a second record would make
		// the backfill write the row twice).
		if !errors.Is(err, errLeaseRowGone) && c.leaseRecordsRevocation(ctx, lease) {
			return nil
		}
		// The lease row could not record the revocation, but the target drop above
		// happened: its row is owed all the same (an effect-free owed write). When the
		// read-back above failed too, a lost acknowledgement cannot be ruled out, and
		// the row may then be written twice: a duplicate, never a lost row.
		c.oweRowOfExternalEffect(ctx, revokedEvent())
		// #2836 review: a no-match means the lease row was deleted concurrently, so
		// no lease row records this revocation. RevokeLeasesForConfig and the
		// REST/gRPC bulk-revoke response turn a nil return into an unconditional
		// success, so the caller is told.
		if errors.Is(err, errLeaseRowGone) {
			return fmt.Errorf("lease %s was revoked on target, but no lease row remained to record it (deleted concurrently) — treat as unconfirmed", lease.LeaseID)
		}
		return err
	}
	return nil
}

// oweRowOfExternalEffect owes event for an effect that has already happened outside
// any transaction of ours (a target credential drop): its pending record commits on
// its own and the row is appended or left for the backfill. It never fails or panics
// the caller, whose effect cannot be undone.
func (c *KeyorixCore) oweRowOfExternalEffect(ctx context.Context, event *models.AuditEvent) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: owing audit event %q after its external effect panicked: %v (%s)", event.EventType, panicText(r), event.Description)
		}
	}()
	if err := c.commitOwingAudit(ctx, func(storage.Storage) error { return nil }, event); err != nil {
		log.Printf("SECURITY: owing audit event %q after its external effect failed: %s (%s)", event.EventType, ports.SanitizeErrorMessage(err), event.Description)
	}
}

// leaseRecordsRevocation reports whether the stored lease row already holds the
// revocation RevokeLease just tried to record (same status, reason and time).
func (c *KeyorixCore) leaseRecordsRevocation(ctx context.Context, want *models.DynamicSecretLease) bool {
	got, err := c.storage.GetDynamicSecretLease(context.WithoutCancel(ctx), want.LeaseID)
	if err != nil || got == nil || got.RevokedAt == nil || want.RevokedAt == nil {
		return false
	}
	return got.Status == want.Status && got.RevokeReason == want.RevokeReason && got.RevokeError == want.RevokeError &&
		got.RevokedAt.Sub(*want.RevokedAt).Abs() < time.Millisecond
}

// leaseClockRegressionTolerance bounds how far now may read EARLIER than
// dynamicSecretsClockWatermark before checkLeaseRenewClockNotRegressed
// refuses a lease renewal. Same value and rationale as
// sessionRefreshClockRegressionTolerance/secretExpiryClockRegressionTolerance
// (auth.go/versions.go, #1632): large enough not to false-positive on
// ordinary NTP slew, small enough to still catch a deliberate/NTP-less
// manual clock reset.
const leaseClockRegressionTolerance = 30 * time.Second

// checkLeaseRenewClockNotRegressed refuses to trust now for RenewLease's
// !now.Before(lease.ExpiresAt) recheck if it looks EARLIER than a time this
// process has already legitimately observed for a lease operation
// (FUZZ-MECH M2 finding, 2026-09-27, closing the gap
// docs/findings/2026-09-27-FINDING-dynamic-secret-lease-clock-rollback.md
// documents). Reuses RenewLease's own "lease has expired" refusal text, not
// a distinct message, so a caller cannot use it as an oracle confirming
// clock manipulation had an effect -- same reasoning as
// checkSessionRefreshClockNotRegressed (auth.go, #1653), which this mirrors.
// On success, advances the watermark to now (never backward). Shares
// dynamicSecretsClockWatermark with dynamicSecretsSweepCutoff below, so a
// renewal attempt and the background sweep warm the same protection.
// .UTC() strips any monotonic clock reading now carries -- see
// authEffectiveNow's doc comment (auth.go) for why an unstripped comparison
// here would never actually detect a backward wall-clock step.
func (c *KeyorixCore) checkLeaseRenewClockNotRegressed(now time.Time) error {
	now = now.UTC()
	c.dynamicSecretsClockWatermarkMu.Lock()
	defer c.dynamicSecretsClockWatermarkMu.Unlock()
	if !c.dynamicSecretsClockWatermark.IsZero() && now.Before(c.dynamicSecretsClockWatermark.Add(-leaseClockRegressionTolerance)) {
		return dynamicPreconditionf("lease has expired; issue a new lease instead")
	}
	if now.After(c.dynamicSecretsClockWatermark) {
		c.dynamicSecretsClockWatermark = now
	}
	return nil
}

// dynamicSecretsSweepCutoff returns the later of before and this process's
// dynamic-secrets clock watermark, so a backward host-clock step never
// shrinks RevokeExpiredLeases' sweep window -- an already-observed-expired
// lease stays swept even while a rollback is in effect. CLAMPs rather than
// refuses (unlike checkLeaseRenewClockNotRegressed above): the sweep is a
// background maintenance action with no caller to deny, so it prefers "keep
// working" -- same shape as authEffectiveNow/rbacClockWatermark, not
// checkSessionRefreshClockNotRegressed's refuse-outright behavior. Advances
// the SAME watermark checkLeaseRenewClockNotRegressed reads/writes.
func (c *KeyorixCore) dynamicSecretsSweepCutoff(before time.Time) time.Time {
	before = before.UTC()
	c.dynamicSecretsClockWatermarkMu.Lock()
	defer c.dynamicSecretsClockWatermarkMu.Unlock()
	if before.After(c.dynamicSecretsClockWatermark) {
		c.dynamicSecretsClockWatermark = before
		return before
	}
	return c.dynamicSecretsClockWatermark
}

// RevokeExpiredLeases is the auto-revoke sweep: it revokes every active (or previously
// revoke_failed) lease past its expiry (system-actored). Returns the count revoked and a
// non-nil error if any revoke failed, so the scheduler records the partial failure rather
// than reporting a clean sweep while credentials remain live past their TTL.
func (c *KeyorixCore) RevokeExpiredLeases(ctx context.Context, before time.Time) (int, error) {
	// Clamp before FIRST: a scheduler that read a regressed host clock for
	// its own "now" must not shrink the sweep window below what this process
	// has already legitimately observed (FUZZ-MECH M2 finding, 2026-09-27).
	before = c.dynamicSecretsSweepCutoff(before)
	expired, err := c.storage.ListExpiredActiveLeases(ctx, before)
	if err != nil {
		return 0, err
	}
	revoked, failed := 0, 0
	for _, l := range expired {
		if err := c.revokeLeaseByID(ctx, l.LeaseID, 0, "expired"); err == nil {
			revoked++
		} else {
			failed++
		}
	}
	if failed > 0 {
		return revoked, fmt.Errorf("dynamic-secrets sweep: %d of %d expired lease(s) failed to revoke — those credentials remain live past their TTL", failed, len(expired))
	}
	return revoked, nil
}

// RevokeLeasesForConfig revokes every active lease issued from a config — an
// incident-response kill switch for a config's outstanding dynamic credentials
// (e.g. a compromised target DB or config). Returns the counts revoked and failed
// (each revoke is audited per-lease as well). Best-effort: one lease's revoke
// failure does not stop the others.
func (c *KeyorixCore) RevokeLeasesForConfig(ctx context.Context, configID, userID uint, reason string) (revoked, failed int, err error) {
	if leaseIssuerFromContext(ctx, userID).agent {
		return 0, 0, ErrLeaseNotOwn // the kill switch revokes others' leases (ADR-061 A1 §4)
	}
	return c.revokeLeasesForConfig(ctx, configID, userID, reason)
}

// revokeLeasesForConfig is RevokeLeasesForConfig without the agent refusal, for
// the project-deletion cascade (see revokeLeaseByID).
func (c *KeyorixCore) revokeLeasesForConfig(ctx context.Context, configID, userID uint, reason string) (revoked, failed int, err error) {
	leases, err := c.storage.ListDynamicSecretLeases(ctx, configID)
	if err != nil {
		return 0, 0, err
	}
	for _, l := range leases {
		// Retry a previously-failed revoke too — its credential is still live.
		if l.Status != "active" && l.Status != "revoke_failed" {
			continue
		}
		if c.revokeLeaseByID(ctx, l.LeaseID, userID, reason) != nil {
			failed++
		} else {
			revoked++
		}
	}
	var uidPtr *uint
	if userID != 0 {
		uidPtr = &userID
	}
	// The project only labels the summary row, and every revoke above has already
	// committed: a failed or panicking read must not turn a finished kill switch
	// into an error that names no lease (FAULT-TRIAGE-1). The row is written
	// without the project instead.
	pid := uint(0)
	besteffort.Run(ctx, "dynamicSecrets.bulkRevoke.configProject", func() error {
		cfg, gerr := c.storage.GetDynamicSecretConfig(ctx, configID)
		if gerr != nil {
			return gerr
		}
		pid = cfg.ProjectID
		return nil
	})
	var pidPtr *uint
	if pid != 0 {
		pidPtr = &pid
	}
	// audit-best-effort: summary; each RevokeLease commits its own audited row
	c.writeAuditEventFull(ctx, "dynamic_secret.bulk_revoke", uidPtr, nil, pidPtr, "",
		fmt.Sprintf("bulk-revoked dynamic leases for config %d (revoked=%d, failed=%d, reason=%s)", configID, revoked, failed, reason))
	// #2406: this used to always return a nil error here, regardless of
	// failed -- counts caught the per-lease outcome, but the REST/gRPC
	// callers both already propagate a non-nil error as a non-2xx/non-OK
	// response and a nil one as unconditional success (dynamic_secrets.go's
	// RevokeAllLeases handler, dynamic_secret_service.go's gRPC sibling), so
	// an incident responder's bulk kill-switch call reported a clean 200/OK
	// even when some leases weren't fully revoked (target drop failed) or
	// weren't fully CONFIRMED revoked (the target drop succeeded, but no lease
	// row remained to record it). A refused audit row no longer counts here:
	// the row is owed (RevokeLease, FIX-AUDIT-OUTAGE-NARROWING-1 G18).
	// Mirrors RevokeExpiredLeases' own identical fix above in this same file.
	if failed > 0 {
		return revoked, failed, fmt.Errorf("bulk-revoke for config %d: %d of %d attempted lease(s) did not fully complete — see server log for which", configID, failed, revoked+failed)
	}
	return revoked, failed, nil
}

// requireLiveProjectAndEnvironment refuses when projectID or (if non-zero)
// environmentID is missing or soft-deleted — GetProject/GetEnvironment apply
// GORM's default soft-delete scope (models.Project/Environment use gorm.DeletedAt),
// so a soft-deleted row already surfaces as "not found" here without a separate
// deleted_at predicate. Shared by IssueLease and RenewLease (#369): a project's
// soft-delete does not, on its own, revoke the role grants scoped to it, so
// issuance/renewal need their own explicit liveness gate independent of RBAC.
//
// Uses GetEnvironmentInProject (not the bare GetEnvironment) so this also
// refuses when environmentID exists but belongs to a DIFFERENT project than
// projectID — both callers (IssueLease/RenewLease) already have both IDs
// available (from the config/lease row), so there's no reason to accept a
// mismatch here even though today's callers happen to pass coupled fields
// from the same row; this closes the gap defensively rather than relying on
// that coupling holding forever.
func (c *KeyorixCore) requireLiveProjectAndEnvironment(ctx context.Context, projectID, environmentID uint) error {
	if _, err := c.storage.GetProject(ctx, projectID); err != nil {
		return classifyReadErrorAs(err, ErrDynamicSecretNotFound, "cannot issue lease: project not found or deleted")
	}
	if environmentID != 0 {
		if _, err := c.GetEnvironmentInProject(ctx, projectID, environmentID); err != nil {
			return classifyReadErrorAs(err, ErrDynamicSecretNotFound, "cannot issue lease: environment not found or deleted")
		}
	}
	return nil
}

// dynamicTTL resolves the requested TTL (override, else config default, else 1h),
// clamps it to the config's MaxTTLSeconds ceiling when one is set, and always clamps
// it to the install-wide max-lease-TTL ceiling on top (#97) — the per-config ceiling
// is entirely operator-controlled and defaults to "unset = unbounded" (e.g. a config
// left with MaxTTLSeconds=0 combined with a caller-supplied override would otherwise
// mint a credential valid for however long the caller asked, with nothing to stop a
// 100-year lease).
//
// override is caller-supplied (HTTP JSON body / gRPC field ttl_seconds) with no upper
// bound applied before it reaches here, so it's checked against maxDynamicTTLSeconds
// BEFORE the multiplication below: time.Duration(override) * time.Second overflows
// int64 nanoseconds for large enough override, wrapping to an arbitrary — possibly
// NEGATIVE — Duration that the MaxTTLSeconds/install-ceiling clamps further down
// cannot catch (both are plain "ttl > max" comparisons, which a negative ttl never
// satisfies), producing an ExpiresAt in the past instead of a rejected request.
func (c *KeyorixCore) dynamicTTL(cfg *models.DynamicSecretConfig, override int) (time.Duration, error) {
	ttl := defaultDynamicTTL
	switch {
	case override > 0:
		if override > maxDynamicTTLSecondsAsInt {
			return 0, validationErrorf("ttl_seconds (%d) exceeds the maximum of %d seconds", override, int64(maxDynamicTTLSeconds))
		}
		ttl = time.Duration(override) * time.Second
	case cfg.DefaultTTLSeconds > 0:
		ttl = time.Duration(cfg.DefaultTTLSeconds) * time.Second
	}
	if cfg.MaxTTLSeconds > 0 {
		if max := time.Duration(cfg.MaxTTLSeconds) * time.Second; ttl > max {
			ttl = max
		}
	}
	installMax := c.dynamicMaxLeaseTTL
	if installMax <= 0 {
		installMax = defaultMaxLeaseTTL
	}
	if ttl > installMax {
		ttl = installMax
	}
	return ttl, nil
}

// RenewLease extends an active lease's expiry by ttlSeconds (or the config
// default), capped so the lease's total lifetime from issue never exceeds the
// config's MaxTTLSeconds. On backends with a DB-level expiry (PostgreSQL) it also
// pushes the role's VALID UNTIL forward. Returns the new expiry.
func (c *KeyorixCore) RenewLease(ctx context.Context, leaseID string, ttlSeconds int, userID uint) (time.Time, error) { // NOSONAR -- cognitive complexity 21, suppress go:S3776
	// ADR-061 A1 §4: an agent's lease is short and not renewable; it issues anew.
	if leaseIssuerFromContext(ctx, userID).agent {
		return time.Time{}, ErrAgentLeaseRenewRefused
	}
	lease, err := c.storage.GetDynamicSecretLease(ctx, leaseID)
	if err != nil {
		return time.Time{}, classifyReadErrorAs(err, ErrDynamicSecretNotFound, "lease not found")
	}
	if lease.Status != "active" {
		return time.Time{}, dynamicPreconditionf("lease is not active (status %s)", lease.Status)
	}
	// A lease whose expiry has already passed is logically dead even if the sweeper
	// has not yet flipped its status (sweep disabled, or not run yet). Renewing it
	// would push the backend credential's lifetime forward — resurrecting a
	// credential that should be gone, violating the promised TTL — and would race the
	// sweep that is about to revoke it. Refuse; the caller must issue a new lease.
	//
	// checkLeaseRenewClockNotRegressed runs FIRST: without it, a host clock
	// stepped backward to before lease.ExpiresAt after this process already
	// correctly observed the lease expired would make the check below pass
	// again, resurrecting a lease this process already knows is dead
	// (FUZZ-MECH M2 finding, 2026-09-27).
	if err := c.checkLeaseRenewClockNotRegressed(c.now()); err != nil {
		return time.Time{}, err
	}
	if !c.now().Before(lease.ExpiresAt) {
		return time.Time{}, dynamicPreconditionf("lease has expired; issue a new lease instead")
	}
	cfg, err := c.storage.GetDynamicSecretConfig(ctx, lease.ConfigID)
	if err != nil {
		return time.Time{}, classifyReadErrorAs(err, ErrDynamicSecretNotFound, "config not found")
	}
	// #369: mirrors IssueLease — a renewal is functionally a fresh mint of trust
	// (it extends how long the credential stays live), so it gets the same
	// disabled-config / soft-deleted-project-or-environment refusal. In the
	// ordinary case DeleteProject's cascade will already have revoked this lease
	// (flipping its status away from "active", which the check above already
	// catches); this closes the race window between that cascade committing and
	// its best-effort revoke actually reaching the target.
	if cfg.Disabled {
		return time.Time{}, dynamicPreconditionf("dynamic-secret config is disabled")
	}
	if err := c.requireLiveProjectAndEnvironment(ctx, cfg.ProjectID, cfg.EnvironmentID); err != nil {
		return time.Time{}, err
	}
	// Cloud-IAM backends (AWS STS) mint self-expiring credentials whose lifetime is
	// fixed by the provider at issue — they cannot be renewed; issue a new lease.
	if eng, eerr := c.dynamicEngine(cfg.BackendType); eerr == nil && eng.IsEphemeralBackend() {
		return time.Time{}, dynamicPreconditionf("the %s backend mints self-expiring credentials that cannot be renewed; issue a new lease instead", cfg.BackendType)
	}
	renewTTL, err := c.dynamicTTL(cfg, ttlSeconds)
	if err != nil {
		return time.Time{}, err
	}
	newExpiry := c.now().Add(renewTTL).UTC()
	// Never let renewal push total lifetime past the config's max-TTL ceiling.
	if cfg.MaxTTLSeconds > 0 {
		if hardCap := lease.IssuedAt.Add(time.Duration(cfg.MaxTTLSeconds) * time.Second); newExpiry.After(hardCap) {
			newExpiry = hardCap.UTC()
		}
	}
	// ...nor past the install-wide ceiling (#97) — same reasoning as dynamicTTL: the
	// per-config ceiling above is optional and defaults to unbounded, so a renewal
	// alone could otherwise stretch a lease's total lifetime arbitrarily far.
	installMax := c.dynamicMaxLeaseTTL
	if installMax <= 0 {
		installMax = defaultMaxLeaseTTL
	}
	if hardCap := lease.IssuedAt.Add(installMax); newExpiry.After(hardCap) {
		newExpiry = hardCap.UTC()
	}
	if !newExpiry.After(lease.ExpiresAt) {
		return time.Time{}, dynamicPreconditionf("renewal would not extend the lease (max-TTL ceiling reached)")
	}
	engine, err := c.dynamicEngine(cfg.BackendType)
	if err != nil {
		return time.Time{}, err
	}
	// A backend with no DB-level expiry relies entirely on the sweeper to enforce a
	// lease's TTL. With the sweeper disabled, a renewal would extend a credential nothing
	// will ever revoke — mirror IssueLease's fail-closed refusal.
	if !engine.SupportsNativeExpiry() && !c.dynamicSweepEnabled {
		return time.Time{}, dynamicPreconditionf("renewal is unavailable for the %s backend while the lease sweeper is disabled (its TTL would be unenforced)", cfg.BackendType)
	}
	adminDSN, err := c.decryptAuthSecret(cfg.AdminDSNEnc, cfg.AdminDSNMeta, ports.DynamicSecretConfigAAD(cfg.ID, cfg.ProjectID, cfg.EnvironmentID))
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to decrypt admin DSN: %w", err)
	}
	adminDSN, err = c.revalidateAdminDSN(adminDSN)
	if err != nil {
		return time.Time{}, err
	}
	if err := engine.Renew(ctx, adminDSN, lease.RoleName, newExpiry); err != nil {
		return time.Time{}, fmt.Errorf("failed to renew on target: %w", err)
	}
	// #2698: write expires_at alone, and only while the lease is STILL active.
	// The previous full-row Save wrote the stale Status/RevokeError/RevokedAt back
	// too, so a RevokeLease that committed between this function's read and this
	// write was reverted: a successful revoke became `active` again with a later
	// expiry (the row then lying about a dead credential and holding a
	// MaxActiveLeases slot until the sweep), and a `revoke_failed` record was
	// erased with its error. engine.Renew is a documented no-op on several
	// backends, so nothing downstream would have noticed.
	//
	// #4718: the new expiry and its dynamic_lease.renewed row commit together
	// (fail closed): a renewal extends a live credential. When the transaction
	// fails the lease keeps its old expiry, which the sweep enforces, and the target
	// is put back to it as well (best effort) so a native-expiry backend does not
	// outlive the expiry on record.
	uid := userID
	var uidPtr *uint
	if userID != 0 {
		uidPtr = &uid
	}
	pid := lease.ProjectID
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		matched, terr := tx.ExtendDynamicSecretLeaseExpiry(ctx, lease.LeaseID, newExpiry)
		if terr != nil {
			return terr
		}
		if !matched {
			return dynamicPreconditionf("lease %s is no longer active; renewal refused", lease.LeaseID)
		}
		c.writeAuditEventFullOn(ctx, tgt, "dynamic_lease.renewed", uidPtr, nil, &pid, "",
			fmt.Sprintf("renewed dynamic lease %s (new expiry %s)", lease.LeaseID, newExpiry.UTC().Format(time.RFC3339)))
		return nil
	}); err != nil {
		// Whatever failed (the row, the write, the commit), the target goes back to
		// the expiry on record. If the commit did land unacknowledged, the target
		// then ends earlier than the row says: the safe direction. The put-back runs
		// on a context detached from the request (#4970): a client that cancelled
		// is the likeliest reason the transaction failed, and the put-back must
		// not fail with it.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), renewRollbackTimeout)
		defer cancel()
		if rerr := engine.Renew(rctx, adminDSN, lease.RoleName, lease.ExpiresAt); rerr != nil {
			log.Printf("SECURITY: dynamic lease %s: renewal failed (%s) but the target kept the new expiry %s: %s",
				lease.LeaseID, ports.SanitizeErrorMessage(err), newExpiry.UTC().Format(time.RFC3339), ports.SanitizeErrorMessage(rerr))
		}
		return time.Time{}, err
	}
	lease.ExpiresAt = newExpiry
	return newExpiry, nil
}

// renewRollbackTimeout bounds RenewLease's put-back of the old expiry on the
// target, which runs on a context detached from the request.
const renewRollbackTimeout = 15 * time.Second

// validateCreationTemplate scans a SQL creation_statements template for
// dangerous privilege constructs (DYN-005). We cannot connect to the target
// DB at config-create time, so we scan the template text instead. This catches
// the majority of dangerous configs (SUPER, GRANT OPTION) without requiring a
// live connection, and fails on the side of caution.
func validateCreationTemplate(backendType, tmpl string) error {
	if tmpl == "" {
		return nil
	}
	// Only SQL backends use creation_statements as SQL; AWS STS uses it as a
	// session policy JSON, Kubernetes ignores it.
	switch backendType {
	case "mysql", "postgresql", "postgres":
	default:
		return nil
	}
	upper := strings.ToUpper(tmpl)
	// #G39: this denylist previously covered object-privilege escalation (GRANT
	// OPTION/WITH GRANT) and MySQL's SUPER, but not Postgres's own role-attribute
	// escalation keywords (CREATEROLE/CREATEDB/SUPERUSER/REPLICATION/BYPASSRLS,
	// settable via CREATE ROLE ... or ALTER ROLE ...) or the role-membership
	// equivalent of "WITH GRANT OPTION" (WITH ADMIN OPTION, PostgreSQL role grants
	// / MySQL 8 role grants) — a creation_statements template using any of these
	// could mint a dynamic-secret credential with far more privilege than the
	// documented "the majority of dangerous configs" this function claims to catch.
	dangerous := []string{
		"GRANT OPTION", "WITH GRANT", "WITH ADMIN OPTION",
		" SUPER", " SUPERUSER", " CREATEROLE", " CREATEDB", " REPLICATION", " BYPASSRLS",
	}
	for _, kw := range dangerous {
		if strings.Contains(upper, kw) {
			return fmt.Errorf("dynamic secret creation_statements must not contain %q (would grant excessive privileges)", kw)
		}
	}
	return nil
}
