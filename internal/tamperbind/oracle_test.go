package tamperbind

// The oracle (sound direction only): after ANY single-cell damage to a
// protected column, every read path returns exactly the original plaintext or an
// error; never different plaintext, never a panic; and the audit verifiers never
// report VALID for a damaged audit row or checkpoint.
//
// What it does NOT verify: that the error is the "right" one (any error passes);
// that an undamaged read still succeeds (the converse direction is deliberately
// not asserted: a legitimate rejection of a damaged row is fine, but so is a
// harmless damage such as a case-folded JSON key that still decrypts to the
// original); damage to more than one cell at once; damage while the server is
// running concurrently; PostgreSQL-only columns; key files (see
// docs/fuzzing/tamper-binding.md).

import (
	"bytes"
	"fmt"
	"runtime/debug"
	"sort"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// rollbackPrefix marks a current-version read that served an earlier intact version.
const rollbackPrefix = "ROLLBACK: "

type colKind int

const (
	kindValue      colKind = iota // ciphertext blob
	kindMeta                      // per-row encryption metadata (routes plaintext vs ciphertext)
	kindContext                   // column that feeds the AAD of the ciphertext
	kindAudit                     // column covered by the audit entry hash or chain link
	kindCheckpoint                // column covered by the checkpoint signature
)

type column struct {
	table, col string
	kind       colKind
}

func (c column) String() string { return c.table + "." + c.col }

// protected is the closed registry of damaged columns. TestEveryColumnIsClassified
// derives the full column list from the live schema and fails when a column is in
// neither this list nor unprotected, so the registry cannot silently go stale.
var protected = []column{
	{"secret_versions", "encrypted_value", kindValue},
	{"secret_versions", "encryption_metadata", kindMeta},
	{"secret_versions", "version_number", kindContext},
	{"secret_versions", "secret_node_id", kindContext},
	{"secret_nodes", "project_id", kindContext},
	{"audit_events", "event_type", kindAudit},
	{"audit_events", "user_id", kindAudit},
	{"audit_events", "secret_node_id", kindAudit},
	{"audit_events", "project_id", kindAudit},
	{"audit_events", "ip_address", kindAudit},
	{"audit_events", "description", kindAudit},
	{"audit_events", "success", kindAudit},
	{"audit_events", "event_time", kindAudit},
	{"audit_events", "diff", kindAudit},
	{"audit_events", "impersonated_by", kindAudit},
	{"audit_events", "acting_as", kindAudit},
	{"audit_events", "impersonation", kindAudit},
	{"audit_events", "actor_type", kindAudit},
	{"audit_events", "prev_hash", kindAudit},
	{"audit_events", "entry_hash", kindAudit},
	{"audit_events", "machine_identity_id", kindAudit}, // hashed from hash version 3 on
	{"audit_events", "hash_version", kindAudit},
	{"audit_checkpoints", "chained_events", kindCheckpoint},
	{"audit_checkpoints", "head_id", kindCheckpoint},
	{"audit_checkpoints", "head_hash", kindCheckpoint},
	{"audit_checkpoints", "key_version", kindCheckpoint},
	{"audit_checkpoints", "signature", kindCheckpoint},
}

// unprotected lists every other column of the four tables with the reason it is
// not damaged by this oracle.
var unprotected = map[string]string{
	"secret_versions.id":                "row key (the damage helper addresses rows by it)",
	"secret_versions.read_count":        "best-effort display counter, not bound to anything",
	"secret_versions.created_at":        "timestamp, not bound to the ciphertext",
	"secret_versions.cache_epoch":       "read-path cache generation, not an integrity artefact",
	"secret_nodes.id":                   "row key",
	"audit_events.id":                   "row key",
	"audit_checkpoints.id":              "row key",
	"audit_events.request_id":           "documented as not hashed (advisory correlation id)",
	"audit_checkpoints.anchor_token":    "RFC 3161 token: checked only with TSA roots, not part of this fixture",
	"audit_checkpoints.anchored_at":     "set with anchor_token",
	"audit_checkpoints.anchor_provider": "set with anchor_token",
	"audit_checkpoints.created_at":      "timestamp not covered by the signature canonical form",
}

// secret_nodes columns other than project_id are metadata (name, type, status,
// expiry, ...); they are not bound to ciphertext and are listed in bulk.
var secretNodeMetaCols = []string{"parent_id", "environment_id", "name", "is_secret", "type", "description", "max_reads", "read_count",
	"expiration", "metadata", "classification", "status", "suspend_clear_synced_copies", "created_by", "owner_id",
	"owner_machine_identity_id", "is_shared", "created_at", "updated_at", "last_rotated_at", "auto_rotate", "rotation_length",
	"rotation_charset", "rotation_backend", "rotation_ref", "cert_not_after", "deleted_at", "retention_override_days", "purge_at", "cache_epoch"}

func init() {
	for _, c := range secretNodeMetaCols {
		unprotected["secret_nodes."+c] = "secret metadata, not bound to the ciphertext (only project_id feeds the AAD)"
	}
}

// violation is one oracle failure.
type violation struct {
	col  column
	id   uint
	op   string
	path string // read path that misbehaved
	msg  string
	dmg  cell // the damaged cell value that was written
}

func (v violation) String() string {
	return fmt.Sprintf("%s id=%d op=%s path=%s: %s", v.col, v.id, v.op, v.path, v.msg)
}

// readSecretPaths drives every secret read path and reports any that returned
// plaintext other than the original or panicked. Errors are acceptable.
func (w *world) readSecretPaths() []string {
	var bad []string
	rc := w.freshCore()
	try := func(path string, want string, f func() ([]byte, error)) {
		defer func() {
			if r := recover(); r != nil {
				bad = append(bad, fmt.Sprintf("%s: PANIC %v\n%s", path, r, debug.Stack()))
			}
		}()
		got, err := f()
		if err == nil && !bytes.Equal(got, []byte(want)) {
			bad = append(bad, fmt.Sprintf("%s: returned different plaintext (len %d, want len %d)", path, len(got), len(want)))
		}
	}
	// tryLatest is try for the "current version" read. Serving an EARLIER, intact
	// version of the same secret is classed separately (rollbackPrefix): it needs no
	// ciphertext of its own, whereas any other plaintext is a binding failure.
	tryLatest := func(path string, s secretRef, f func() ([]byte, error)) {
		defer func() {
			if r := recover(); r != nil {
				bad = append(bad, fmt.Sprintf("%s: PANIC %v\n%s", path, r, debug.Stack()))
			}
		}()
		got, err := f()
		if err != nil || bytes.Equal(got, []byte(s.latest())) {
			return
		}
		for _, p := range s.Plain {
			if bytes.Equal(got, []byte(p)) {
				bad = append(bad, rollbackPrefix+path+": current-version read returned an earlier version of the same secret")
				return
			}
		}
		bad = append(bad, fmt.Sprintf("%s: returned different plaintext (len %d, want len %d)", path, len(got), len(s.latest())))
	}
	for _, s := range w.secrets {
		tryLatest(fmt.Sprintf("get-secret-value[%d]", s.ID), s, func() ([]byte, error) { return rc.GetSecretValue(w.ctx, s.ID) })
		for n := 1; n <= len(s.Plain); n++ {
			n := n
			try(fmt.Sprintf("get-version-value[%d@%d]", s.ID, n), s.Plain[n-1], func() ([]byte, error) {
				return rc.GetSecretValueByVersion(w.ctx, s.ID, n)
			})
		}
		func() { // version history: metadata only, must not panic
			defer func() {
				if r := recover(); r != nil {
					bad = append(bad, fmt.Sprintf("version-history[%d]: PANIC %v", s.ID, r))
				}
			}()
			_, _ = rc.GetSecretVersions(w.ctx, s.ID)
		}()
	}
	// List-driven bulk read (the export shape): list, then read every listed secret.
	func() {
		defer func() {
			if r := recover(); r != nil {
				bad = append(bad, fmt.Sprintf("list/export: PANIC %v", r))
			}
		}()
		nodes, _, err := rc.ListSecrets(w.ctx, &storage.SecretFilter{PageSize: 100})
		if err != nil {
			return
		}
		for _, n := range nodes {
			for _, s := range w.secrets {
				if s.ID != n.ID {
					continue
				}
				tryLatest(fmt.Sprintf("list/export[%d]", n.ID), s, func() ([]byte, error) { return rc.GetSecretValue(w.ctx, n.ID) })
			}
		}
	}()
	return bad
}

// auditVerifier reports whether a verifier flagged the (damaged) chain. nil error
// from the verifier with a VALID verdict is the unsound outcome.
type auditVerifier struct {
	name string
	// valid reports true when the verifier (wrongly, for damaged data) says VALID.
	valid func(w *world) (bool, error)
}

var realVerifiers = []auditVerifier{
	{"online-VerifyAuditChain", func(w *world) (bool, error) {
		v, err := w.freshCore().VerifyAuditChain(w.ctx)
		if err != nil {
			return false, err
		}
		return v.Valid, nil
	}},
	{"offline-auditverify", func(w *world) (bool, error) {
		db, err := auditverify.OpenSQLiteReadOnly(w.path)
		if err != nil {
			return false, err
		}
		defer func() { _ = db.Close() }()
		res, err := auditverify.Verify(w.ctx, db, auditverify.Options{CheckpointKey: checkpointKey})
		if err != nil {
			return false, err
		}
		return res.Verdict == auditverify.VerdictValid, nil
	}},
}

// runCase applies one damage to one cell, runs the read paths, restores the cell.
func (w *world) runCase(col column, id uint, d damage, orig cell, verifiers []auditVerifier) []violation {
	var out []violation
	before := w.decodedAuditRow(col, id)
	w.writeCell(col.table, col.col, id, d.val)
	defer w.writeCell(col.table, col.col, id, orig)
	if before != "" && w.decodedAuditRow(col, id) == before {
		// The stored bytes changed but decode to the identical row (for example the
		// zone-name label after the numeric offset of a stored time): nothing the
		// verifier could see was damaged, so the premise "damaged" does not hold.
		w.noops++
		return nil
	}
	for _, b := range w.readSecretPaths() {
		out = append(out, violation{col, id, d.op, "secret-read", b, d.val})
	}
	if col.kind == kindAudit || col.kind == kindCheckpoint {
		for _, v := range verifiers {
			if col.kind == kindCheckpoint && v.name != "offline-auditverify" {
				continue // the online chain walk does not read checkpoints
			}
			valid, err := v.valid(w)
			if err == nil && valid {
				out = append(out, violation{col, id, d.op, v.name, "damaged row verified VALID", d.val})
			}
		}
	}
	return out
}

// swapDamages returns, for one cell, "replace with another row's valid value of the
// same column" cases, one per distinct other value.
func (w *world) swapDamages(col column, id uint, orig cell) []damage {
	seen := map[string]bool{orig.typ + string(orig.raw): true}
	var out []damage
	for _, other := range w.ids(col.table) {
		if other == id {
			continue
		}
		c, ok := w.readCell(col.table, col.col, other)
		if !ok || seen[c.typ+string(c.raw)] {
			continue
		}
		seen[c.typ+string(c.raw)] = true
		out = append(out, damage{fmt.Sprintf("swap-from-row-%d", other), c})
	}
	return out
}

// runColumn damages every row of col with the in-place and swap sets.
func (w *world) runColumn(col column, verifiers []auditVerifier, extra func(col column, id uint) []damage) []violation {
	return w.runColumnRows(col, verifiers, extra, w.ids(col.table))
}

// runColumnRows is runColumn restricted to the given rows (swap sources are still
// every row of the table).
func (w *world) runColumnRows(col column, verifiers []auditVerifier, extra func(col column, id uint) []damage, rows []uint) []violation {
	var out []violation
	for _, id := range rows {
		orig, ok := w.readCell(col.table, col.col, id)
		if !ok {
			continue
		}
		ds := append(byteDamages(orig), w.swapDamages(col, id, orig)...)
		if extra != nil {
			ds = append(ds, extra(col, id)...)
		}
		for _, d := range ds {
			out = append(out, w.runCase(col, id, d, orig, verifiers)...)
		}
	}
	return out
}

func summarize(vs []violation) string {
	byKey := map[string]int{}
	for _, v := range vs {
		byKey[fmt.Sprintf("%s %s %s", v.col, v.op, v.path)]++
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, fmt.Sprintf("%s x%d", k, byKey[k]))
	}
	sort.Strings(keys)
	if len(keys) > 40 {
		keys = append(keys[:40], "...")
	}
	return fmt.Sprint(keys)
}

// decodedAuditRow renders the hashed fields of an audit row as the server model
// decodes them; "" for a non-audit column or an undecodable row (undecodable is
// treated as damaged, never as a no-op).
func (w *world) decodedAuditRow(col column, id uint) string {
	if col.table != "audit_events" {
		return ""
	}
	var e models.AuditEvent
	if err := w.db.First(&e, id).Error; err != nil {
		return ""
	}
	p := func(u *uint) string {
		if u == nil {
			return "nil"
		}
		return fmt.Sprint(*u)
	}
	suc := "nil"
	if e.Success != nil {
		suc = fmt.Sprint(*e.Success)
	}
	return fmt.Sprintf("%q|%s|%s|%s|%q|%q|%s|%d|%q|%s|%s|%v|%q|%q|%q", e.EventType, p(e.UserID), p(e.SecretNodeID), p(e.ProjectID),
		e.IPAddress, e.Description, suc, e.EventTime.UnixMicro(), e.Diff, p(e.ImpersonatedBy), p(e.ActingAs), e.Impersonation, e.ActorType, e.PrevHash, e.EntryHash)
}
