package backupfmt

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// projectRefColumnNames are the DB column names that, anywhere in the schema,
// hold a projects.id. As for users and secrets, the enumeration has two
// independent sources so neither one's blind spot hides a column: every
// classified reference edge whose parent is projects (what restore's check
// walks), and every column with one of these names.
var projectRefColumnNames = map[string]bool{
	"project_id": true,
}

// projectPurgedDirectly are the references PurgeDeletedProjectsBefore and
// purgeProjectChildren delete with their own statements (they predate
// ProjectPurgeCascades).
var projectPurgedDirectly = map[tableColumn]bool{
	{"user_roles", "project_id"}:             true,
	{"group_roles", "project_id"}:            true,
	{"machine_identity_roles", "project_id"}: true,
	{"dynamic_secret_configs", "project_id"}: true,
	{"dynamic_secret_leases", "project_id"}:  true,
	{"project_invitations", "project_id"}:    true,
	{"project_memberships", "project_id"}:    true,
}

// projectPurgedChildren are the references to a table PurgeDeletedProjectsBefore
// deletes from, removed by purgeProjectChildren's own statements: a lease is
// deleted through its config as well as through its project, and an invitation's
// accept token through the invitation.
var projectPurgedChildren = map[tableColumn]bool{
	{"dynamic_secret_leases", "config_id"}: true,
	{"setup_tokens", "invitation_id"}:      true,
}

// projectSweptByOwnStep are the references that outlive PurgeDeletedProjectsBefore
// by design and are removed by the next step of the SAME retention run
// (core.PurgeExpiredSoftDeletes: projects, then secrets, then environments): a
// project's soft-delete cascades a deleted_at onto its environments and secrets,
// and each has its own purge. TestProjectPurge_LeavesNoDanglingReference runs the
// three steps in that order.
var projectSweptByOwnStep = map[tableColumn]bool{
	{"environments", "project_id"}: true,
	{"secret_nodes", "project_id"}: true,
}

// envOnlyGrantTables are the tables whose rows may legally name an environment
// WITHOUT its project: legacy grants scoped {project_id: 0, environment_id: X}
// (ROLE-SHAPE-1, never migrated). The project purge deletes them through the
// environment, not through project_id, and
// TestProjectPurge_LeavesNoDanglingReference seeds that shape for each of them.
var envOnlyGrantTables = map[string]bool{
	"user_roles":             true,
	"group_roles":            true,
	"machine_identity_roles": true,
}

// projectAlwaysSetTables name an environment only together with their project: the
// product writes the project id on every row, so deleting by project_id reaches
// the row whenever its environment is purged.
var projectAlwaysSetTables = map[string]bool{
	"dynamic_secret_configs": true,
	"dynamic_secret_leases":  true,
	"rotation_policies":      true,
}

func discoverProjectRefColumns(t *testing.T) map[tableColumn]bool {
	t.Helper()
	found := map[tableColumn]bool{}
	edges, err := referenceEdges()
	require.NoError(t, err)
	for _, e := range edges {
		if e.ParentTable == "projects" {
			found[tableColumn{e.ChildTable, e.ChildColumn}] = true
		}
	}
	for _, m := range storage.AllModels() {
		s, err := parseSchema(m)
		require.NoError(t, err)
		for _, f := range s.Fields {
			if projectRefColumnNames[f.DBName] {
				found[tableColumn{s.Table, f.DBName}] = true
			}
		}
	}
	return found
}

// TestProjectReferencesAreClassified (PURGE-LIFECYCLE-2 item 1) is the project
// twin of TestUserReferencesAreClassified: every column that references a
// project is classified as exactly one of
//
//   - purged directly (projectPurgedDirectly above),
//   - swept by its own purge step in the same run (projectSweptByOwnStep),
//   - CASCADE (store.ProjectPurgeCascades: the purge deletes the rows),
//   - NULLIFIED (store.ProjectPurgeNullifies: the purge clears the marker),
//   - HISTORICAL (HistoricalReferences with Parent "projects": kept, with a
//     reason, and skipped by restore's dangling-reference check),
//
// and the children of every table the purge deletes from are cascaded too. A new
// table with a project reference fails here until someone decides which, so a
// project purge cannot leave a reference that makes `admin restore` refuse the
// archive.
func TestProjectReferencesAreClassified(t *testing.T) {
	found := discoverProjectRefColumns(t)
	require.NotEmpty(t, found)

	cascade := map[tableColumn]bool{}
	deletedFrom := map[string]bool{"projects": true}
	for _, c := range store.ProjectPurgeCascades() {
		k := tableColumn{c.Table, c.Column}
		require.False(t, cascade[k], "%s.%s is listed twice in ProjectPurgeCascades", c.Table, c.Column)
		cascade[k] = true
		deletedFrom[c.Table] = true
	}
	for k := range projectPurgedDirectly {
		deletedFrom[k.Table] = true
	}
	nullified := map[tableColumn]bool{}
	for _, n := range store.ProjectPurgeNullifies() {
		ns, err := parseSchema(n.Model)
		require.NoError(t, err)
		k := tableColumn{ns.Table, n.Column}
		require.False(t, nullified[k], "%s.%s is listed twice in ProjectPurgeNullifies", ns.Table, n.Column)
		nullified[k] = true
	}
	historical := map[tableColumn]bool{}
	for _, h := range HistoricalReferences() {
		if h.Parent != "projects" {
			continue
		}
		require.NotEmpty(t, h.Why, "%s.%s is a historical reference with no stated reason", h.Table, h.Column)
		historical[tableColumn{h.Table, h.Column}] = true
	}

	sets := []map[tableColumn]bool{cascade, nullified, historical, projectPurgedDirectly, projectSweptByOwnStep}
	var unclassified, ambiguous, stale []string
	for k := range found {
		n := 0
		for _, set := range sets {
			if set[k] {
				n++
			}
		}
		switch n {
		case 0:
			unclassified = append(unclassified, k.Table+"."+k.Column)
		case 1:
		default:
			ambiguous = append(ambiguous, k.Table+"."+k.Column)
		}
	}
	for _, set := range sets {
		for k := range set {
			if !found[k] {
				stale = append(stale, k.Table+"."+k.Column)
			}
		}
	}
	sort.Strings(unclassified)
	sort.Strings(ambiguous)
	sort.Strings(stale)
	require.Empty(t, unclassified, "these columns reference a project but are not classified: add each to "+
		"store.ProjectPurgeCascades (the project purge deletes the rows), store.ProjectPurgeNullifies (the purge clears it) "+
		"or historical_refs.go (a record, with a reason)")
	require.Empty(t, ambiguous, "these columns are classified more than once")
	require.Empty(t, stale, "these classification entries name a column that no longer references a project")

	// Children of a table the purge deletes from: their rows must go with it, or
	// be a historical record of it.
	indirect := map[tableColumn]bool{}
	for _, c := range store.ProjectPurgeIndirectCascades() {
		indirect[tableColumn{c.Table, c.Column}] = true
	}
	edges, err := referenceEdges()
	require.NoError(t, err)
	var childOfDeleted []string
	seen := map[tableColumn]bool{}
	for _, e := range edges {
		k := tableColumn{e.ChildTable, e.ChildColumn}
		if e.ParentTable == "projects" || !deletedFrom[e.ParentTable] || isHistoricalReference(e.ChildTable, e.ChildColumn) {
			continue
		}
		seen[k] = true
		if !indirect[k] && !projectPurgedChildren[k] {
			childOfDeleted = append(childOfDeleted, e.ChildTable+"."+e.ChildColumn+" -> "+e.ParentTable)
		}
	}
	sort.Strings(childOfDeleted)
	require.Empty(t, childOfDeleted, "these columns reference a table the project purge deletes from, but are not in "+
		"store.ProjectPurgeIndirectCascades: the purge would orphan them")
	for k := range indirect {
		require.True(t, seen[k], "ProjectPurgeIndirectCascades entry %s.%s no longer references a deleted table", k.Table, k.Column)
	}
	for k := range projectPurgedChildren {
		require.True(t, seen[k], "projectPurgedChildren entry %s.%s no longer references a deleted table", k.Table, k.Column)
	}

	requireSweptChildrenClassified(t, edges, deletedFrom)
}

// requireSweptChildrenClassified (REVFIX-6076-2 item 2) closes the gap that let
// F-1 through: the same retention run that purges a project also purges its
// environments and secrets (projectSweptByOwnStep), so a column that references
// one of THOSE rows from a row the project purge keeps dangles just the same.
// Every such column must be one of
//
//   - in a table the project purge deletes from (the row also carries the project
//     id: grants, dynamic-secret configs and leases, rotation policies),
//   - in a table swept by its own step of the run (secret_nodes.environment_id),
//   - deleted by the secret purge (store.SecretPurgeCascades or its own
//     statements, purgedDirectly; the full secret classification is
//     TestSecretReferencesAreClassified's),
//   - HISTORICAL (historical_refs.go, with a reason).
//
// It covers a project purge only. An environment deleted on its own, with its
// project kept, is TestEnvironmentReferencesAreClassified's (ENV-PURGE-REFS-1).
func requireSweptChildrenClassified(t *testing.T, edges []referenceEdge, deletedFrom map[string]bool) {
	t.Helper()
	swept := map[string]bool{}
	for k := range projectSweptByOwnStep {
		swept[k.Table] = true
	}
	secretCascade := map[tableColumn]bool{}
	for _, c := range store.SecretPurgeCascades() {
		secretCascade[tableColumn{c.Table, c.Column}] = true
	}
	var open []string
	for _, e := range edges {
		if !swept[e.ParentTable] || e.ChildTable == e.ParentTable {
			continue
		}
		k := tableColumn{e.ChildTable, e.ChildColumn}
		switch {
		case e.ParentTable == "environments" && deletedFrom[e.ChildTable] &&
			!envOnlyGrantTables[e.ChildTable] && !projectAlwaysSetTables[e.ChildTable] &&
			!isHistoricalReference(e.ChildTable, e.ChildColumn):
			// Deleting by project_id reaches the row only if it carries the project.
			// Classify the table: envOnlyGrantTables (seeded without a project by
			// TestProjectPurge_LeavesNoDanglingReference) or projectAlwaysSetTables.
			open = append(open, e.ChildTable+"."+e.ChildColumn+" -> "+e.ParentTable+" (project-id premise unclassified)")
		case deletedFrom[e.ChildTable], swept[e.ChildTable], isHistoricalReference(e.ChildTable, e.ChildColumn):
		case e.ParentTable == "secret_nodes" && (secretCascade[k] || purgedDirectly[[2]string{k.Table, k.Column}]):
		default:
			open = append(open, e.ChildTable+"."+e.ChildColumn+" -> "+e.ParentTable)
		}
	}
	sort.Strings(open)
	require.Empty(t, open, "these columns reference an environment or secret that the project's retention run purges, "+
		"from a row the project purge keeps: cascade the row with the project, or add the column to historical_refs.go "+
		"(a record, with a reason) so restore's check skips it and the restore id floor keeps the id vacant")
}
