package backupfmt

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// userRefColumnNames are the DB column names that, anywhere in the schema, hold
// a users.id. As for secrets, the enumeration has two independent sources so
// neither one's blind spot hides a column:
//
//  1. every classified reference edge whose parent table is users
//     (referenceEdges, the same data restore's check walks);
//  2. every column with one of these names.
//
// What it does NOT see: an actor-attribution column (created_by, revoked_by,
// invited_by, decided_by, ...) that classifyAll records as not-a-reference.
// Restore does not check those either, so the purge cannot make an archive
// unrestorable through them; they keep a bare number, not personal data.
var userRefColumnNames = map[string]bool{
	"user_id":         true,
	"subject_user_id": true,
	"target_user_id":  true,
}

// userPurgedDirectly are the references PurgeDeletedUsersBefore deletes with its
// own statements (they predate UserPurgeCascades and carry extra predicates:
// share_records matches both sides, sessions also impersonated_by).
var userPurgedDirectly = map[tableColumn]bool{
	{"user_roles", "user_id"}:             true,
	{"user_groups", "user_id"}:            true,
	{"share_records", "owner_id"}:         true,
	{"personal_access_tokens", "user_id"}: true,
	{"secret_acls", "user_id"}:            true,
	{"sessions", "user_id"}:               true,
}

func discoverUserRefColumns(t *testing.T) map[tableColumn]bool {
	t.Helper()
	found := map[tableColumn]bool{}
	edges, err := referenceEdges()
	require.NoError(t, err)
	for _, e := range edges {
		if e.ParentTable == "users" {
			found[tableColumn{e.ChildTable, e.ChildColumn}] = true
		}
	}
	for _, m := range storage.AllModels() {
		s, err := parseSchema(m)
		require.NoError(t, err)
		for _, f := range s.Fields {
			if userRefColumnNames[f.DBName] {
				found[tableColumn{s.Table, f.DBName}] = true
			}
		}
	}
	return found
}

// TestUserReferencesAreClassified is the F1 guard (FABLE-INFOSEC-DATA-1): every
// column that references a user is classified as exactly one of
//
//   - purged directly (userPurgedDirectly above),
//   - CASCADE (store.UserPurgeCascades: the purge deletes the rows),
//   - NULLIFIED (store.UserPurgeNullifies: the row stays, the purge sets the
//     column to 0 because it is an authority grant a reused id would inherit),
//   - HISTORICAL (HistoricalReferences with Parent "users": kept, with a reason,
//     and skipped by restore's dangling-reference check),
//
// and the children of every table the purge deletes from are cascaded too. A new
// table with a user reference fails here until someone decides which, so the
// purge cannot silently keep a purged user's credentials or personal data, and
// cannot leave a reference that makes `admin restore` refuse the archive.
func TestUserReferencesAreClassified(t *testing.T) {
	found := discoverUserRefColumns(t)
	require.NotEmpty(t, found)

	cascade := map[tableColumn]bool{}
	deletedFrom := map[string]bool{"users": true}
	for _, c := range store.UserPurgeCascades() {
		k := tableColumn{c.Table, c.Column}
		require.False(t, cascade[k], "%s.%s is listed twice in UserPurgeCascades", c.Table, c.Column)
		cascade[k] = true
		deletedFrom[c.Table] = true
	}
	for k := range userPurgedDirectly {
		deletedFrom[k.Table] = true
	}
	nullified := map[tableColumn]bool{}
	for _, n := range store.UserPurgeNullifies() {
		ns, err := parseSchema(n.Model)
		require.NoError(t, err)
		k := tableColumn{ns.Table, n.Column}
		require.False(t, nullified[k], "%s.%s is listed twice in UserPurgeNullifies", ns.Table, n.Column)
		nullified[k] = true
	}
	historical := map[tableColumn]bool{}
	for _, h := range HistoricalReferences() {
		if h.Parent != "users" {
			continue
		}
		require.NotEmpty(t, h.Why, "%s.%s is a historical reference with no stated reason", h.Table, h.Column)
		historical[tableColumn{h.Table, h.Column}] = true
	}

	var unclassified, ambiguous, stale []string
	for k := range found {
		n := 0
		for _, set := range []map[tableColumn]bool{cascade, nullified, historical, userPurgedDirectly} {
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
	for _, set := range []map[tableColumn]bool{cascade, nullified, historical, userPurgedDirectly} {
		for k := range set {
			if !found[k] {
				stale = append(stale, k.Table+"."+k.Column)
			}
		}
	}
	sort.Strings(unclassified)
	sort.Strings(ambiguous)
	sort.Strings(stale)
	require.Empty(t, unclassified, "these columns reference a user but are not classified: add each to "+
		"store.UserPurgeCascades (the user purge deletes the rows), store.UserPurgeNullifies (the purge sets it to 0) "+
		"or historical_refs.go (a record, with a reason)")
	require.Empty(t, ambiguous, "these columns are classified more than once")
	require.Empty(t, stale, "these classification entries name a column that no longer references a user")

	// Children of a table the purge deletes from: their rows must go with it,
	// or be a historical record of it.
	indirect := map[tableColumn]bool{}
	for _, c := range store.UserPurgeIndirectCascades() {
		indirect[tableColumn{c.Table, c.Column}] = true
	}
	edges, err := referenceEdges()
	require.NoError(t, err)
	var childOfDeleted []string
	seen := map[tableColumn]bool{}
	for _, e := range edges {
		k := tableColumn{e.ChildTable, e.ChildColumn}
		if e.ParentTable == "users" || !deletedFrom[e.ParentTable] || isHistoricalReference(e.ChildTable, e.ChildColumn) {
			continue
		}
		seen[k] = true
		if !indirect[k] {
			childOfDeleted = append(childOfDeleted, e.ChildTable+"."+e.ChildColumn+" -> "+e.ParentTable)
		}
	}
	sort.Strings(childOfDeleted)
	require.Empty(t, childOfDeleted, "these columns reference a table the user purge deletes from, but are not in "+
		"store.UserPurgeIndirectCascades: the purge would orphan them")
	for k := range indirect {
		require.True(t, seen[k], "UserPurgeIndirectCascades entry %s.%s no longer references a deleted table", k.Table, k.Column)
	}
}
