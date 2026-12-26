package core

import (
	"context"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The operator's transport policy (dynamic_secrets.insecure_allow_plaintext_dynamic_
// secret_transport) for postgres and mysql admin_dsns (#4374), and for the redis and
// mongodb options that turn verification off (DSN-EGRESS-TAILS-1): a connection that
// does not verify the server certificate is refused unless the operator allowed
// insecure transport. The engine decides from the parsed driver config
// (ports.DynamicAdminDSNTransportInspector); core applies it where the admin gets
// the answer at once (save) and records every issue that goes through a weak one.
// The engine checks the same config again when it connects.

// adminDSNTransportWeakness asks engine whether adminDSN connects without verifying
// the server certificate. nil for an engine with no such setting.
func adminDSNTransportWeakness(engine ports.DynamicBackendEngine, adminDSN string) *dsn.TransportWeakness {
	if inspector, ok := engine.(ports.DynamicAdminDSNTransportInspector); ok {
		return inspector.AdminDSNTransportWeakness(adminDSN)
	}
	return nil
}

// checkAdminDSNTransportOnSave refuses a new or replacing admin_dsn whose connection
// does not verify the server certificate, whatever dsn.StoredSQLTransportGrace says
// (the soft period is for DSNs stored before the upgrade only). With the operator's
// flag it returns the weakness so the caller audits the save.
func (c *KeyorixCore) checkAdminDSNTransportOnSave(backendType, adminDSN string) (*dsn.TransportWeakness, error) {
	engine, err := c.dynamicEngine(backendType)
	if err != nil {
		return nil, err
	}
	w := adminDSNTransportWeakness(engine, adminDSN)
	if w == nil {
		return nil, nil
	}
	if !c.dynamicAllowInsecureTransport {
		return nil, transportRefusal(w, ErrValidation)
	}
	return w, nil
}

// checkAdminDSNParsesOnSave refuses a new or replacing admin_dsn that the engine's
// parser refuses (ports.DynamicAdminDSNParseChecker: redis, mongodb), so no
// unparsable DSN is stored (INFOSEC-DSN-REFUSE-1). The engine's error names a fixed
// reason and no part of the DSN; it reaches the API client as a validation error.
// An engine without the check answers nil (postgres and mysql are refused by
// dsn.CheckNamesHost and their own save checks).
func (c *KeyorixCore) checkAdminDSNParsesOnSave(backendType, adminDSN string) error {
	engine, err := c.dynamicEngine(backendType)
	if err != nil {
		return err
	}
	if checker, ok := engine.(ports.DynamicAdminDSNParseChecker); ok {
		if err := checker.CheckAdminDSNParses(adminDSN); err != nil {
			return validationError(err)
		}
	}
	return nil
}

// transportRefusal is the error for an admin_dsn the policy refuses: the
// ForbiddenOptionError, which names the option and the fix but no host, so the API
// client sees it. A DSN with no TLS at all (redis://, mongodb:// without tls=true)
// is also typed by kind, which the other weaknesses never were: ErrValidation at
// save (HTTP 400), ErrDynamicSecretPrecondition at issue, where the stored config
// is at fault and only its admin can replace it (HTTP 409).
func transportRefusal(w *dsn.TransportWeakness, kind error) error {
	if w.NoTLS {
		return refuseAs(kind, w.Refusal())
	}
	return w.Refusal()
}

// auditAdminDSNTransportAllowedOnSave records that a saved admin_dsn does not
// verify the server certificate and was accepted under the operator's flag. It
// names the config, backend and option, never the DSN. It is written through the
// save's own audit target, so it commits with the config or not at all (#4718).
func (c *KeyorixCore) auditAdminDSNTransportAllowedOnSave(ctx context.Context, tgt auditTarget, actorID uint, cfg *models.DynamicSecretConfig, w *dsn.TransportWeakness) {
	if w == nil {
		return
	}
	pid := cfg.ProjectID
	c.writeAuditEventFullOn(ctx, tgt, "dynamic_secret.config_insecure_transport", &actorID, nil, &pid, "",
		fmt.Sprintf("dynamic-secret config %d %q (%s) saved with admin_dsn option %s: %s; allowed by %s",
			cfg.ID, cfg.Name, w.Backend, w.Option, w.Effect(), dsn.TransportPolicyKey))
}

// checkAdminDSNTransportOnIssue runs before every issue. A weak stored admin_dsn
// is refused unless the operator's flag is set or the soft period holds
// (dsn.StoredSQLTransportGrace); when it is let through, every issue writes an
// audit event naming the config and option (the engine logs the WARNING when it
// connects). That event is the only record that a credential was issued over a
// connection that does not verify the server, so it fails closed like
// dynamic_lease.issued (#4716): it runs before engine.Issue, and if it was not
// committed the issue is refused with ErrMutationAuditUnavailable before anything
// is minted (AUDIT-DISCLOSURE-NOV-1).
func (c *KeyorixCore) checkAdminDSNTransportOnIssue(ctx context.Context, engine ports.DynamicBackendEngine, cfg *models.DynamicSecretConfig, adminDSN string, userID uint) error {
	w := adminDSNTransportWeakness(engine, adminDSN)
	if w == nil {
		return nil
	}
	grace := c.storedTransportGrace(w)
	if !c.dynamicAllowInsecureTransport && !grace {
		return transportRefusal(w, ErrDynamicSecretPrecondition)
	}
	why := "allowed by " + dsn.TransportPolicyKey
	if !c.dynamicAllowInsecureTransport {
		why = "accepted only during the upgrade grace period, refused from the next release: set sslmode=verify-full (postgres) or tls=true (mysql), or the operator flag " + dsn.TransportPolicyKey
	}
	uid, pid := userID, cfg.ProjectID // attributed like dynamic_lease.issued
	if !c.writeAuditEventFull(ctx, "dynamic_lease.insecure_transport", &uid, nil, &pid, "",
		fmt.Sprintf("issuing from dynamic-secret config %d %q (%s) whose admin_dsn has %s: %s; %s",
			cfg.ID, cfg.Name, w.Backend, w.Option, w.Effect(), why)) {
		return fmt.Errorf("%w: audit event %q was not recorded; no credential was issued, retry", ErrMutationAuditUnavailable, "dynamic_lease.insecure_transport")
	}
	return nil
}

// storedTransportGrace reports whether a stored admin_dsn with weakness w is in the
// dsn.StoredSQLTransportGrace soft period. Only postgres and mysql have one: redis
// and mongodb refused an option that turns verification off when they connected
// before any save check existed, so such a stored DSN never issued.
func (c *KeyorixCore) storedTransportGrace(w *dsn.TransportWeakness) bool {
	return dsn.StoredSQLTransportGrace && !c.dynamicSQLTransportGraceEnded && w.SQL()
}
