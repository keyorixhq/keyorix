package backupfmt

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/guardrules"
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
	actor := discoverUserActorColumns(t)
	for _, set := range []map[tableColumn]bool{cascade, nullified, historical, userPurgedDirectly} {
		for k := range set {
			// A nullified actor column (sod_policies.created_by) is found by
			// discoverUserActorColumns, not by the reference discovery above.
			if !found[k] && !(actor[k] && nullified[k]) {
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

// userPurgedByExtraPredicate are actor-shaped columns PurgeDeletedUsersBefore
// deletes with its own statements: sessions a purged admin opened while
// impersonating someone, and shares the purged user RECEIVED (recipient_id is
// polymorphic, the statement adds is_group = false).
var userPurgedByExtraPredicate = map[tableColumn]bool{
	{"sessions", "impersonated_by"}:   true,
	{"share_records", "recipient_id"}: true,
}

// discoverUserActorColumns returns the columns that can hold a users.id but that
// discoverUserRefColumns cannot see, because classifyAll only looks at fields named
// *ID and records polymorphic ones as not-a-reference:
//
//  1. every unsigned or signed integer column whose name ends in "_by" or contains
//     "_by_user" (created_by, decided_by, impersonated_by, issued_by_user_id, ...).
//     The *_by_machine_identity_id / *_by_credential_id siblings name machine
//     principals, not users, and are not collected;
//  2. every *ID field classifyAll records as not-a-reference whose name says it
//     names a principal or a recipient (polymorphic user-or-group columns).
//
// What it does NOT see: an actor column named some other way (owner, approver
// without _by) that is also not a *ID field. Every such column found when this
// guard was written is a *ID field that the reference discovery classifies.
func discoverUserActorColumns(t *testing.T) map[tableColumn]bool {
	t.Helper()
	found := map[tableColumn]bool{}
	for _, m := range storage.AllModels() {
		s, err := parseSchema(m)
		require.NoError(t, err)
		for _, f := range s.Fields {
			if f.DBName == "" {
				continue
			}
			k := f.FieldType.Kind()
			if k == reflect.Pointer {
				k = f.FieldType.Elem().Kind()
			}
			if k < reflect.Int || k > reflect.Uint64 {
				continue
			}
			if strings.HasSuffix(f.DBName, "_by") || strings.Contains(f.DBName, "_by_user") {
				found[tableColumn{s.Table, f.DBName}] = true
			}
		}
	}
	classified, unresolved := ClassifiedFields()
	require.Empty(t, unresolved)
	byName := modelsByTypeName()
	for _, c := range classified {
		if !c.NotReference || !(strings.Contains(c.Field, "Principal") || strings.Contains(c.Field, "Recipient")) {
			continue
		}
		s, err := parseSchema(byName[c.Model])
		require.NoError(t, err)
		f := s.LookUpField(c.Field)
		require.NotNil(t, f, "%s.%s", c.Model, c.Field)
		found[tableColumn{s.Table, f.DBName}] = true
	}
	return found
}

// TestUserActorColumnsAreClassified extends TestUserReferencesAreClassified to the
// actor columns (created_by, decided_by, polymorphic principal ids): each one is
// purged with the user, cleared to 0 by the purge because some code reads it as
// authority (store.UserPurgeNullifies), kept as a historical reference, or kept
// as attribution with a reason (store.UserPurgeAttributions). A new actor column
// fails here until someone decides whether the user it names gains anything from
// it, so a creator-only permission cannot pass to whoever reuses a purged id.
func TestUserActorColumnsAreClassified(t *testing.T) {
	g := guardrules.Rollout(t)
	actor := discoverUserActorColumns(t)
	require.NotEmpty(t, actor)

	classified := map[tableColumn]int{}
	for k := range userPurgedByExtraPredicate {
		classified[k]++
	}
	for _, n := range store.UserPurgeNullifies() {
		ns, err := parseSchema(n.Model)
		require.NoError(t, err)
		classified[tableColumn{ns.Table, n.Column}]++
	}
	for _, h := range HistoricalReferences() {
		if h.Parent == "users" && actor[tableColumn{h.Table, h.Column}] {
			classified[tableColumn{h.Table, h.Column}]++
		}
	}
	attributed := map[tableColumn]bool{}
	for _, a := range store.UserPurgeAttributions() {
		k := tableColumn{a.Table, a.Column}
		if a.Why == "" {
			g.Errorf("%s.%s is kept as attribution with no stated reason", a.Table, a.Column)
		}
		if attributed[k] {
			g.Errorf("%s.%s is listed twice in UserPurgeAttributions", a.Table, a.Column)
		}
		attributed[k] = true
		classified[k]++
		if !actor[k] {
			g.Errorf("UserPurgeAttributions entry %s.%s is not an actor column any more (renamed or removed?)", a.Table, a.Column)
		}
	}
	for k := range userPurgedByExtraPredicate {
		if !actor[k] {
			g.Errorf("userPurgedByExtraPredicate entry %s.%s is not an actor column any more", k.Table, k.Column)
		}
	}

	var unclassified, ambiguous []string
	for k := range actor {
		switch classified[k] {
		case 0:
			unclassified = append(unclassified, k.Table+"."+k.Column)
		case 1:
		default:
			ambiguous = append(ambiguous, k.Table+"."+k.Column)
		}
	}
	sort.Strings(unclassified)
	sort.Strings(ambiguous)
	if len(unclassified) > 0 {
		g.Errorf("these actor columns may hold a user id but are not classified: add each to store.UserPurgeNullifies "+
			"(some code path lets the named user do more than others), store.UserPurgeAttributions (a record, with a "+
			"reason) or historical_refs.go: %v", unclassified)
	}
	if len(ambiguous) > 0 {
		g.Errorf("these actor columns are classified more than once: %v", ambiguous)
	}
}
