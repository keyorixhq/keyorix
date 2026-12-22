// auditdiff_snapshot_test.go -- KAUDITDIFF-1 item 2: a keyed, row-level snapshot of
// every in-scope table and a differ over two snapshots. See
// docs/fuzzing/audit-state-diff.md for the rule and the exempt tables.
//
// Rows are rendered with canonicalRow (snapshot_test.go), so timestamps, hash-chain
// hashes and AEAD/salted material are masked. The differ reports changed, added and
// removed rows per model. It runs on whatever *gorm.DB the world uses: SQLite by
// default, PostgreSQL when KEYORIX_TEST_PG_DSN is set (openWorldDB).
//
// It does NOT see: a change confined to a masked column, a change in an exempt model,
// or anything outside the database.
package faultops

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"gorm.io/gorm"
)

// adExemptModels is the exempt set of the audit-state differential; one reason each,
// mirrored in docs/fuzzing/audit-state-diff.md.
var adExemptModels = map[string]string{
	"AuditEvent":                "the audit trail itself (the other side of the diff)",
	"AuditCheckpoint":           "audit machinery",
	"PendingAuditEvent":         "audit machinery",
	"Session":                   "written by authentication; last_used flushes are timer-driven",
	"LoginAttempt":              "counter written by every authentication attempt",
	"APICallLog":                "request log, not state",
	"SchedulerLockLease":        "internal bookkeeping (lease heartbeat)",
	"SystemMetadata":            "internal bookkeeping (checkpoint key material)",
	"StatsSnapshot":             "derived, recomputed by background work",
	"DeploymentStatsSnapshot":   "derived, recomputed by background work",
	"CompliancePostureSnapshot": "derived, recomputed by background work",
	"HygieneTrendSnapshot":      "derived, recomputed by background work",
	"MFAChallenge":              "short-lived authentication flow state",
	"MFAStepupToken":            "short-lived authentication flow state",
	"MFAStepUpGrant":            "short-lived authentication flow state",
	"WebAuthnSession":           "short-lived authentication flow state",
	"SSOLoginState":             "short-lived authentication flow state",
	"PasswordReset":             "short-lived authentication flow state",
	"Notification":              "derived delivery state of an event",
}

// keyedTable is one model's rows keyed by primary key. A model without a primary key
// is keyed by its canonical row, so it can only show added/removed.
type keyedTable map[string]string

// keyedSnapshot is model name -> keyedTable.
type keyedSnapshot map[string]keyedTable

// takeKeyedSnapshot dumps every model of worldModels() from db.
func takeKeyedSnapshot(db *gorm.DB) (keyedSnapshot, error) {
	snap := keyedSnapshot{}
	for _, m := range worldModels() {
		mt := reflect.TypeOf(m).Elem()
		stmt := &gorm.Statement{DB: db}
		if err := stmt.Parse(m); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", mt.Name(), err)
		}
		rowsPtr := reflect.New(reflect.SliceOf(reflect.PointerTo(mt)))
		if err := db.Find(rowsPtr.Interface()).Error; err != nil {
			return nil, fmt.Errorf("dumping %s: %w", mt.Name(), err)
		}
		rows := rowsPtr.Elem()
		tbl := keyedTable{}
		for i := 0; i < rows.Len(); i++ {
			rv := rows.Index(i)
			canon, err := canonicalRow(rv.Interface())
			if err != nil {
				return nil, fmt.Errorf("canonicalizing %s: %w", mt.Name(), err)
			}
			key := canon
			if pks := stmt.Schema.PrimaryFields; len(pks) > 0 {
				parts := make([]string, 0, len(pks))
				for _, pk := range pks {
					v, _ := pk.ValueOf(db.Statement.Context, rv.Elem())
					parts = append(parts, fmt.Sprint(v))
				}
				key = strings.Join(parts, "/")
			}
			tbl[key] = canon
		}
		snap[mt.Name()] = tbl
	}
	return snap, nil
}

// rowDiff lists, per model, the keys (not the row contents) that changed.
type rowDiff struct {
	Changed, Added, Removed []string
}

func (d rowDiff) empty() bool { return len(d.Changed)+len(d.Added)+len(d.Removed) == 0 }

// stateDiff is model name -> rowDiff, holding only non-empty entries.
type stateDiff map[string]rowDiff

// diffKeyedSnapshots compares two snapshots. A model present in only one is treated as
// empty in the other.
func diffKeyedSnapshots(before, after keyedSnapshot) stateDiff {
	out := stateDiff{}
	names := map[string]struct{}{}
	for n := range before {
		names[n] = struct{}{}
	}
	for n := range after {
		names[n] = struct{}{}
	}
	for n := range names {
		b, a := before[n], after[n]
		var d rowDiff
		for k, av := range a {
			bv, ok := b[k]
			switch {
			case !ok:
				d.Added = append(d.Added, k)
			case bv != av:
				d.Changed = append(d.Changed, k)
			}
		}
		for k := range b {
			if _, ok := a[k]; !ok {
				d.Removed = append(d.Removed, k)
			}
		}
		if !d.empty() {
			sort.Strings(d.Changed)
			sort.Strings(d.Added)
			sort.Strings(d.Removed)
			out[n] = d
		}
	}
	return out
}

// inScope returns the part of d outside adExemptModels.
func (d stateDiff) inScope() stateDiff {
	out := stateDiff{}
	for n, r := range d {
		if _, exempt := adExemptModels[n]; !exempt {
			out[n] = r
		}
	}
	return out
}

func (d stateDiff) String() string {
	names := make([]string, 0, len(d))
	for n := range d {
		names = append(names, n)
	}
	sort.Strings(names)
	var parts []string
	for _, n := range names {
		r := d[n]
		parts = append(parts, fmt.Sprintf("%s{+%d ~%d -%d}", n, len(r.Added), len(r.Changed), len(r.Removed)))
	}
	return strings.Join(parts, " ")
}
