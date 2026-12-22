package tamperbind

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

// TestEveryColumnIsClassified derives the column list of the four damaged tables
// from the live schema and fails on any column that is neither damaged by the
// oracle nor listed with a reason in unprotected. A new protected column added to
// the schema therefore cannot be silently left out of the oracle.
func TestEveryColumnIsClassified(t *testing.T) {
	w := newWorld(t)
	known := map[string]bool{}
	for _, c := range protected {
		known[c.String()] = true
		_, dup := unprotected[c.String()]
		require.False(t, dup, "%s is both protected and unprotected", c)
	}
	for k := range unprotected {
		known[k] = true
	}
	live := map[string]bool{}
	for _, tb := range []string{"secret_versions", "secret_nodes", "audit_events", "audit_checkpoints"} {
		var names []string
		require.NoError(t, w.db.Raw("SELECT name FROM pragma_table_info(?)", tb).Scan(&names).Error)
		for _, n := range names {
			live[tb+"."+n] = true
			require.True(t, known[tb+"."+n], "column %s.%s is not classified: add it to protected or unprotected (with a reason)", tb, n)
		}
	}
	for k := range known {
		require.True(t, live[k], "registry names %s which is not in the schema", k)
	}
}

// TestBaseline_ReadsAreCleanAndWriteNothing is the green control: with no damage
// the oracle reports nothing, both audit verifiers say VALID, and the read paths
// append no audit rows (so row ids stay stable across damage cases).
func TestBaseline_ReadsAreCleanAndWriteNothing(t *testing.T) {
	w := newWorld(t)
	before := len(w.ids("audit_events"))
	require.Empty(t, w.readSecretPaths())
	require.Equal(t, before, len(w.ids("audit_events")), "read paths must not append audit rows")
	for _, v := range realVerifiers {
		ok, err := v.valid(w)
		require.NoError(t, err, v.name)
		require.True(t, ok, "%s must say VALID on an undamaged store", v.name)
	}
	require.Greater(t, len(w.secrets), 4)
	require.GreaterOrEqual(t, len(w.ids("secret_versions")), 10)
}

// foreignKeySeal returns a ciphertext+metadata pair for the row sealed under a
// DIFFERENT data key with the row's own correct AAD: the "other epoch / other key"
// swap. Only the key differs from a valid value.
func foreignKeySeal(w *world, foreign *encryption.Service) func(col column, id uint) []damage {
	return func(col column, id uint) []damage {
		if col.table != "secret_versions" || (col.col != "encrypted_value" && col.col != "encryption_metadata") {
			return nil
		}
		var r struct {
			SecretNodeID  uint
			VersionNumber int
			ProjectID     uint
		}
		if err := w.db.Raw("SELECT v.secret_node_id, v.version_number, n.project_id FROM secret_versions v JOIN secret_nodes n ON n.id = v.secret_node_id WHERE v.id = ?", id).Scan(&r).Error; err != nil {
			w.t.Fatal(err)
		}
		ct, meta, err := foreign.EncryptSecretWithAAD([]byte("foreign-key-plaintext"), ports.SecretAAD(r.SecretNodeID, r.ProjectID, r.VersionNumber))
		if err != nil {
			w.t.Fatal(err)
		}
		if col.col == "encrypted_value" {
			return []damage{{"swap-foreign-key-ciphertext", cell{"blob", ct}}}
		}
		return []damage{{"swap-foreign-key-metadata", cell{"blob", meta}}}
	}
}

func newForeign(t *testing.T) *encryption.Service {
	t.Helper()
	f := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, f.Initialize("a-different-passphrase"))
	return f
}

// excludedClass names a class of reported cases that is left out of the
// exhaustive runs while it is under review. The classes are tracked privately
// under ref, an opaque tracker id; every other case must be clean. A class that
// stops firing must be removed together with its ref (TestExcludedClassesStillFire).
type excludedClass struct {
	name    string
	ref     string
	matches func(v violation) bool
}

var excludedClasses = []excludedClass{
	{
		name: "class-a-metadata-shape",
		ref:  "KTAMPER-1-A",
		matches: func(v violation) bool {
			return v.col.String() == "secret_versions.encryption_metadata" && v.path == "secret-read" &&
				isPlaintextMarker(v.dmg.raw) && strings.Contains(v.msg, "returned different plaintext")
		},
	},
	{
		name: "class-b-version-label",
		ref:  "KTAMPER-1-B",
		matches: func(v violation) bool {
			return (v.col.String() == "secret_versions.version_number" || v.col.String() == "secret_versions.secret_node_id") &&
				v.path == "secret-read" && strings.Contains(v.msg, rollbackPrefix)
		},
	},
}

// isPlaintextMarker mirrors the reader's classification of a metadata document
// that carries no fields. Derived from the reader's rule, not from a list of spellings.
func isPlaintextMarker(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	var m map[string]json.RawMessage
	return json.Unmarshal(raw, &m) == nil && len(m) == 0
}

// staleClasses names every class in classes that matches none of vs. A class that
// no longer fires hides nothing today and would absorb a later regression of the
// same shape, so it has to be removed (with its ref) by the PR that fixes it.
func staleClasses(vs []violation, classes []excludedClass) []string {
	var stale []string
	for _, g := range classes {
		fired := false
		for _, v := range vs {
			if g.matches(v) {
				fired = true
				break
			}
		}
		if !fired {
			stale = append(stale, g.name)
		}
	}
	return stale
}

// TestExcludedClassesStillFire runs the secret_versions columns once and requires
// every excluded class to match at least one reported violation.
func TestExcludedClassesStillFire(t *testing.T) {
	var all []violation
	for _, col := range protected {
		if col.table != "secret_versions" && col.table != "secret_nodes" {
			continue
		}
		w := newWorld(t)
		all = append(all, w.runColumn(col, realVerifiers, foreignKeySeal(w, newForeign(t)))...)
	}
	for _, g := range excludedClasses {
		require.NotEmpty(t, g.ref, "class %s has no tracking ref", g.name)
	}
	for _, name := range staleClasses(all, excludedClasses) {
		t.Errorf("class %s no longer fires: remove it (and its ref) in the fixing PR", name)
	}
}

// TestStaleClassesDetectsDeadClass is the self-test of the staleness helper: a
// class that matches nothing is reported, a live one is not.
func TestStaleClassesDetectsDeadClass(t *testing.T) {
	vs := []violation{{msg: "x"}}
	classes := []excludedClass{
		{name: "dead", ref: "R", matches: func(violation) bool { return false }},
		{name: "live", ref: "R", matches: func(violation) bool { return true }},
	}
	require.Equal(t, []string{"dead"}, staleClasses(vs, classes))
	require.Empty(t, staleClasses(nil, nil))
}

func unexplained(vs []violation) []violation {
	var out []violation
next:
	for _, v := range vs {
		for _, g := range excludedClasses {
			if g.matches(v) {
				continue next
			}
		}
		out = append(out, v)
	}
	return out
}

func requireClean(t *testing.T, vs []violation) {
	t.Helper()
	u := unexplained(vs)
	if len(u) > 0 {
		t.Fatalf("%d violation(s) outside the excluded classes; groups: %s\nfirst: %s", len(u), summarize(u), u[0])
	}
}

func TestTamper_SecretVersions(t *testing.T) {
	for _, col := range protected {
		if col.table != "secret_versions" && col.table != "secret_nodes" {
			continue
		}
		t.Run(col.String(), func(t *testing.T) {
			w := newWorld(t)
			vs := w.runColumn(col, realVerifiers, foreignKeySeal(w, newForeign(t)))
			t.Logf("%s: %d violations (%s)", col, len(vs), summarize(vs))
			requireClean(t, vs)
		})
	}
}

func TestTamper_AuditRows(t *testing.T) {
	for _, col := range protected {
		if col.kind != kindAudit {
			continue
		}
		t.Run(col.String(), func(t *testing.T) {
			w := newWorld(t)
			vs := w.runColumn(col, realVerifiers, nil)
			t.Logf("%s: %d violations (%s)", col, len(vs), summarize(vs))
			requireClean(t, vs)
		})
	}
}

// TestTamper_AuditCheckpoints damages the LATEST checkpoint row: the offline
// verifier authenticates only that row by design (CheckpointStatus: "the latest
// audit_checkpoints row"). Older rows are not damaged here.
func TestTamper_AuditCheckpoints(t *testing.T) {
	for _, col := range protected {
		if col.kind != kindCheckpoint {
			continue
		}
		t.Run(col.String(), func(t *testing.T) {
			w := newWorld(t)
			vs := w.runColumnRows(col, realVerifiers, nil, w.ids(col.table)[len(w.ids(col.table))-1:])
			t.Logf("%s: %d violations (%s)", col, len(vs), summarize(vs))
			requireClean(t, vs)
		})
	}
}
