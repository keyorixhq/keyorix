// local_purge_environment_refs.go — the rows PurgeDeletedEnvironmentsBefore
// deletes with a purged environment, and the rows that hold an environment back
// from the purge (ENV-PURGE-REFS-1, the environment twin of
// local_purge_project_refs.go).
//
// An environment soft-deleted on its own keeps its project. Every column that
// references an environment has exactly one answer:
//
//   - CASCADE: deleted in the purge's transaction (EnvironmentPurgeCascades, plus
//     EnvironmentPurgeIndirectCascades for the children of a cascaded table).
//     Role grants scoped to the environment go with it, so no grant can come to
//     life on a later environment that is given the same id; a restore keeps the
//     id vacant anyway (server/admin restore_historical_id_floor.go).
//   - HELD BACK: a row that keeps the environment out of the purge while it
//     exists (EnvironmentPurgeHolds): a secret node, live or still waiting for
//     its own purge date. A lease that may still hold a credential on the target
//     (active or revoke_failed) holds it back too, as it holds back a project
//     (environmentHasNoLiveLease); the lease rows themselves are CASCADE.
//   - HISTORICAL: a record with its own lifetime that keeps naming the purged
//     environment (access_review_items.environment_id: a campaign's snapshot);
//     backupfmt.HistoricalReferences lists it with a reason and restore's
//     dangling-reference check skips exactly it.
//
// TestEnvironmentReferencesAreClassified (backupfmt/environment_purge_refs_guard_test.go)
// fails when a column referencing an environment is in none of these.
package store

import (
	"fmt"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// EnvironmentPurgeCascade is one column holding an environments.id whose rows
// PurgeDeletedEnvironmentsBefore deletes.
type EnvironmentPurgeCascade struct {
	Model  any
	Table  string
	Column string
}

// EnvironmentPurgeIndirectCascade is a table that references a CASCADED table
// (not the environment itself): its rows go before the rows they reference.
type EnvironmentPurgeIndirectCascade struct {
	Model       any
	Table       string
	Column      string
	ParentTable string // the cascaded table the column references
}

// EnvironmentPurgeHold is one column holding an environments.id whose rows keep
// the environment out of the purge while any of them exists.
type EnvironmentPurgeHold struct {
	Table  string
	Column string
}

// EnvironmentPurgeCascades lists every mutable table whose rows belong to a
// purged environment and are deleted with it. Order is the deletion order.
//
//   - user_roles, group_roles, machine_identity_roles: a grant scoped to the
//     environment (with its project, or the legacy {project_id: 0} shape of
//     ROLE-SHAPE-1) can only ever apply inside it.
//   - dynamic_secret_leases, dynamic_secret_configs: a config carries its
//     encrypted admin DSN and a lease its issued credential; nothing else ever
//     removes them. The environment is held back while a lease may still hold a
//     credential on the target, so only finished leases are deleted here.
//   - rotation_policies: configuration of the environment's secrets.
func EnvironmentPurgeCascades() []EnvironmentPurgeCascade {
	return []EnvironmentPurgeCascade{
		{&models.UserRole{}, "user_roles", "environment_id"},
		{&models.GroupRole{}, "group_roles", "environment_id"},
		{&models.MachineIdentityRole{}, "machine_identity_roles", "environment_id"},
		{&models.DynamicSecretLease{}, "dynamic_secret_leases", "environment_id"},
		{&models.DynamicSecretConfig{}, "dynamic_secret_configs", "environment_id"},
		{&models.RotationPolicy{}, "rotation_policies", "environment_id"},
	}
}

// EnvironmentPurgeIndirectCascades lists the children of cascaded tables. They
// are deleted BEFORE the cascades above (children first): a lease is revoked
// through its config, so a lease of an environment's config goes with the config
// even if its own environment_id says otherwise.
func EnvironmentPurgeIndirectCascades() []EnvironmentPurgeIndirectCascade {
	return []EnvironmentPurgeIndirectCascade{
		{&models.DynamicSecretLease{}, "dynamic_secret_leases", "config_id", "dynamic_secret_configs"},
	}
}

// EnvironmentPurgeHolds lists the columns whose rows keep an environment out of
// the purge.
//
// secret_nodes.environment_id: DeleteEnvironment refuses only on active secrets,
// so a folder or a suspended secret can stay live in a deleted environment, and a
// soft-deleted secret keeps its own purge date (frozen at delete, or a per-secret
// override) which can fall after the environment's. Deleting the environment
// first would leave the node naming it and restore would refuse the archive. The
// secret purge runs before the environment purge in the same retention run
// (core.PurgeExpiredSoftDeletes), so the usual case, every secret of the
// environment already past its date, takes the environment in that run.
func EnvironmentPurgeHolds() []EnvironmentPurgeHold {
	return []EnvironmentPurgeHold{
		{"secret_nodes", "environment_id"},
	}
}

// environmentHasNoLiveLease is true for an environments row none of whose leases
// may still hold a credential on the target database: no lease in status active
// or revoke_failed names the environment or one of its configs. Correlated on
// environments.id; NOT EXISTS, so a NULL never turns it unknown. Same rule as
// projectHasNoLiveLease.
const environmentHasNoLiveLease = `NOT EXISTS (SELECT 1 FROM dynamic_secret_leases l WHERE l.status IN ('active', 'revoke_failed') AND ` +
	`(l.environment_id = environments.id OR l.config_id IN (SELECT c.id FROM dynamic_secret_configs c WHERE c.environment_id = environments.id)))`

// environmentHolds returns the WHERE clause that keeps an environments row out of
// the purge: a live lease, or a row of an EnvironmentPurgeHolds table.
func environmentHolds() string {
	w := environmentHasNoLiveLease
	for _, h := range EnvironmentPurgeHolds() {
		w += fmt.Sprintf(" AND NOT EXISTS (SELECT 1 FROM %s h WHERE h.%s = environments.id)", h.Table, h.Column)
	}
	return w
}

// purgeEnvironmentReferences deletes every row classified CASCADE above.
// eligible returns a fresh subquery of the environment ids being purged (a
// *gorm.DB is stateful, so one per use).
func purgeEnvironmentReferences(tx *gorm.DB, eligible func() *gorm.DB) error {
	cascades := EnvironmentPurgeCascades()
	for _, c := range EnvironmentPurgeIndirectCascades() {
		var parents *gorm.DB
		for _, d := range cascades {
			if d.Table == c.ParentTable {
				parents = tx.Unscoped().Table(d.Table).Select("id").Where(d.Column+" IN (?)", eligible())
			}
		}
		if parents == nil {
			return fmt.Errorf("environment purge: indirect cascade %s.%s names parent table %q, which is not an environment-keyed cascade",
				c.Table, c.Column, c.ParentTable)
		}
		if e := tx.Unscoped().Where(c.Column+" IN (?)", parents).Delete(c.Model).Error; e != nil {
			return e
		}
	}
	for _, c := range cascades {
		if e := tx.Unscoped().Where(c.Column+" IN (?)", eligible()).Delete(c.Model).Error; e != nil {
			return e
		}
	}
	return nil
}

// environmentOrphanKeep are the rows the orphan sweep keeps although their
// environment is gone: a lease that may still hold a credential on the target (the
// expired-lease sweep revokes it, and a later run takes it), and a config that a
// kept lease still names.
//
// #nosec G101 -- table names and SQL predicates, not credentials.
var environmentOrphanKeep = map[string]string{
	"dynamic_secret_leases":  "status IN ('active', 'revoke_failed')",
	"dynamic_secret_configs": "EXISTS (SELECT 1 FROM dynamic_secret_leases l WHERE l.config_id = dynamic_secret_configs.id)",
}

// environmentMissing is true for a row of table whose column names an environment
// id with no environments row. 0 means "no environment" and NULL compares unknown,
// so neither is an orphan.
func environmentMissing(table, column string) string {
	return fmt.Sprintf("%[1]s.%[2]s <> 0 AND NOT EXISTS (SELECT 1 FROM environments e WHERE e.id = %[1]s.%[2]s)", table, column)
}

// purgeOrphanedEnvironmentReferences deletes the CASCADE rows (and their indirect
// children) of environments that no longer exist at all. Before ENV-PURGE-REFS-1 the
// environment purge deleted only the environments row, so a database that purged
// an environment on an older version still holds its grants, configs, leases and
// rotation policies, and restore refuses every backup of it. The sweep runs in
// every environment purge, so the first retention run after the upgrade cleans
// them; once clean it deletes nothing. environmentOrphanKeep applies.
func purgeOrphanedEnvironmentReferences(tx *gorm.DB) error {
	keep := func(table string) string {
		if k, ok := environmentOrphanKeep[table]; ok {
			return " AND NOT (" + k + ")"
		}
		return ""
	}
	cascades := EnvironmentPurgeCascades()
	for _, c := range EnvironmentPurgeIndirectCascades() {
		var parents *gorm.DB
		for _, d := range cascades {
			if d.Table == c.ParentTable {
				parents = tx.Unscoped().Table(d.Table).Select("id").Where(environmentMissing(d.Table, d.Column))
			}
		}
		if parents == nil {
			return fmt.Errorf("environment purge: indirect cascade %s.%s names parent table %q, which is not an environment-keyed cascade",
				c.Table, c.Column, c.ParentTable)
		}
		if e := tx.Unscoped().Where(c.Column+" IN (?)"+keep(c.Table), parents).Delete(c.Model).Error; e != nil {
			return e
		}
	}
	for _, c := range cascades {
		if e := tx.Unscoped().Where(environmentMissing(c.Table, c.Column) + keep(c.Table)).Delete(c.Model).Error; e != nil {
			return e
		}
	}
	return nil
}
