package backupfmt

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// environmentRefColumnNames are the DB column names that, anywhere in the
// schema, hold an environments.id. As for users, projects and secrets the
// enumeration has two independent sources: every classified reference edge whose
// parent is environments (what restore's check walks), and every column with one
// of these names.
var environmentRefColumnNames = map[string]bool{
	"environment_id": true,
}

func discoverEnvironmentRefColumns(t *testing.T) map[tableColumn]bool {
	t.Helper()
	found := map[tableColumn]bool{}
	edges, err := referenceEdges()
	require.NoError(t, err)
	for _, e := range edges {
		if e.ParentTable == "environments" {
			found[tableColumn{e.ChildTable, e.ChildColumn}] = true
		}
	}
	for _, m := range storage.AllModels() {
		s, err := parseSchema(m)
		require.NoError(t, err)
		for _, f := range s.Fields {
			if environmentRefColumnNames[f.DBName] {
				found[tableColumn{s.Table, f.DBName}] = true
			}
		}
	}
	return found
}

// TestEnvironmentReferencesAreClassified (ENV-PURGE-REFS-1 item 1) is the
// environment twin of TestProjectReferencesAreClassified, for an environment
// deleted on its own with its project kept: every column that references an
// environment is classified as exactly one of
//
//   - CASCADE (store.EnvironmentPurgeCascades: the purge deletes the rows),
//   - HELD BACK (store.EnvironmentPurgeHolds: a row keeps the environment out of
//     the purge, so the reference never dangles),
//   - HISTORICAL (HistoricalReferences with Parent "environments": kept, with a
//     reason, and skipped by restore's dangling-reference check),
//
// and the children of every table the purge deletes from are cascaded too (or
// historical). A new column referencing an environment fails here until someone
// decides which, so an environment purge cannot leave a reference that makes
// `admin restore` refuse the archive. TestEnvironmentPurge_LeavesNoDanglingReference
// shows the classification does what it says against restore's own check.
func TestEnvironmentReferencesAreClassified(t *testing.T) {
	found := discoverEnvironmentRefColumns(t)
	require.NotEmpty(t, found)
	g := guardrules.Rollout(t) // report-only until its first green nightly (docs/guard-rollout.d)

	cascade := map[tableColumn]bool{}
	deletedFrom := map[string]bool{"environments": true}
	for _, c := range store.EnvironmentPurgeCascades() {
		k := tableColumn{c.Table, c.Column}
		require.False(t, cascade[k], "%s.%s is listed twice in EnvironmentPurgeCascades", c.Table, c.Column)
		s, err := parseSchema(c.Model)
		require.NoError(t, err)
		require.Equal(t, c.Table, s.Table, "EnvironmentPurgeCascades: Model and Table disagree")
		cascade[k] = true
		deletedFrom[c.Table] = true
	}
	held := map[tableColumn]bool{}
	for _, h := range store.EnvironmentPurgeHolds() {
		k := tableColumn{h.Table, h.Column}
		require.False(t, held[k], "%s.%s is listed twice in EnvironmentPurgeHolds", h.Table, h.Column)
		held[k] = true
	}
	historical := map[tableColumn]bool{}
	for _, h := range HistoricalReferences() {
		if h.Parent != "environments" {
			continue
		}
		require.NotEmpty(t, h.Why, "%s.%s is a historical reference with no stated reason", h.Table, h.Column)
		historical[tableColumn{h.Table, h.Column}] = true
	}

	sets := []map[tableColumn]bool{cascade, held, historical}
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
	require.Empty(g, unclassified, "these columns reference an environment but are not classified: add each to "+
		"store.EnvironmentPurgeCascades (the environment purge deletes the rows), store.EnvironmentPurgeHolds (a row "+
		"keeps the environment from being purged) or historical_refs.go (a record, with a reason)")
	require.Empty(g, ambiguous, "these columns are classified more than once")
	require.Empty(g, stale, "these classification entries name a column that no longer references an environment")

	// Children of a table the purge deletes from: their rows must go first, or be
	// a historical record of it.
	indirect := map[tableColumn]bool{}
	for _, c := range store.EnvironmentPurgeIndirectCascades() {
		require.True(g, deletedFrom[c.ParentTable], "EnvironmentPurgeIndirectCascades %s.%s: parent %s is not cascaded",
			c.Table, c.Column, c.ParentTable)
		indirect[tableColumn{c.Table, c.Column}] = true
	}
	edges, err := referenceEdges()
	require.NoError(t, err)
	var childOfDeleted []string
	seen := map[tableColumn]bool{}
	for _, e := range edges {
		k := tableColumn{e.ChildTable, e.ChildColumn}
		if e.ParentTable == "environments" || !deletedFrom[e.ParentTable] || isHistoricalReference(e.ChildTable, e.ChildColumn) {
			continue
		}
		seen[k] = true
		if !indirect[k] {
			childOfDeleted = append(childOfDeleted, e.ChildTable+"."+e.ChildColumn+" -> "+e.ParentTable)
		}
	}
	sort.Strings(childOfDeleted)
	require.Empty(g, childOfDeleted, "these columns reference a table the environment purge deletes from, but are not in "+
		"store.EnvironmentPurgeIndirectCascades: the purge would orphan them")
	for k := range indirect {
		require.True(g, seen[k], "EnvironmentPurgeIndirectCascades entry %s.%s no longer references a deleted table", k.Table, k.Column)
	}
}
