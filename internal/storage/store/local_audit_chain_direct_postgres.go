// local_audit_chain_direct_postgres.go — PERF-AUDIT-LOCK-1: the Postgres
// direct append (logAuditEventDirect), which every audit row written inside a
// business transaction takes (a secret mutation's row, AUDIT-MUTATION-TX-1).
//
// The KEYAUDIT advisory lock it takes is held until the caller's transaction
// commits, so every statement between the lock and that COMMIT is time during
// which no other audited write in the cluster can commit: audited writes are
// capped at 1 / (lock hold). This path keeps that hold to ONE statement:
//
//	SAVEPOINT (GORM, nested) | BEGIN
//	[SET LOCAL synchronous_commit = off]   -- root store at standard only
//	INSERT secret_access_logs ...          -- not chained: before the lock
//	SELECT pg_advisory_xact_lock(KEYAUDIT)
//	WITH h AS (head) INSERT audit_events ... RETURNING id, prev_hash, entry_hash
//	                                       -- the head read and the link in one
//	... caller's COMMIT
//
// Before it the lock was followed by a head SELECT, the events INSERT and the
// access-log INSERT (three statements, three round trips).
//
// The link is computed in the INSERT: Go encodes every hashed field except the
// prev hash (auditEntryHashParts: the version's tag before it, the fields
// after it), and Postgres hashes the head's entry_hash (genesis when there is
// none, or when it is an unchained legacy row) between the two, exactly as
// computeAuditEntryHash does. The INSERT's snapshot is
// taken after the lock statement returned, so its head is the committed head,
// as the separate SELECT's was. Go then recomputes the hash over the returned
// prev_hash and refuses the row unless it equals the stored entry_hash, so the
// SQL encoding cannot drift from the Go one (the verifier's) without every
// such append failing closed: the error rolls the caller's transaction back.
package store

import (
	"context"
	"fmt"
	"regexp"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// Placeholders put on the event while GORM renders its INSERT, so the
// parameters carrying prev_hash and entry_hash can be found and replaced by the
// SQL that computes them. NUL bytes: Postgres text can never hold them, so no
// real value can be mistaken for one.
const (
	auditLinkPrevPlaceholder  = "\x00keyorix-audit-prev-hash\x00"
	auditLinkEntryPlaceholder = "\x00keyorix-audit-entry-hash\x00"
)

// auditLinkedHeadSQL is the CTE the linked INSERT reads its prev hash from: the
// id-DESC head's entry_hash, or the genesis hash ($%[2]d) when the table is
// empty or the head is an unchained legacy row (the Go path's `prev == ""`).
const auditLinkedHeadSQL = `WITH h AS (SELECT COALESCE(NULLIF((SELECT entry_hash FROM %[1]s ORDER BY id DESC LIMIT 1), ''), $%[2]d::text) AS prev) `

// auditLinkedEntrySQL is computeAuditEntryHash in SQL: SHA-256 over the
// encoded head $%[2]d (the version tag), the prev hash's 8-byte big-endian
// length, its bytes and the encoded fields $%[1]d.
const auditLinkedEntrySQL = `encode(sha256(COALESCE($%[2]d::bytea, ''::bytea) || int8send(octet_length(convert_to((SELECT prev FROM h), 'UTF8'))::bigint) || convert_to((SELECT prev FROM h), 'UTF8') || $%[1]d::bytea), 'hex')`

var auditPlaceholderRe = regexp.MustCompile(`\$\d+\b`)

// logAuditEventDirectPostgres appends event (and accessLog) in ls's
// transaction, as a SAVEPOINT when ls is transaction-scoped, under KEYAUDIT
// held to the end of that transaction. See the file comment.
func (ls *LocalStorage) logAuditEventDirectPostgres(ctx context.Context, event *models.AuditEvent, accessLog *models.SecretAccessLog) error {
	return ls.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := applyAuditCommitDurability(tx, ls.auditSkipDurableSync); err != nil {
			return err
		}
		event.ID = 0
		if accessLog != nil {
			accessLog.ID = 0
			if err := tx.Create(accessLog).Error; err != nil {
				return err
			}
		}
		// Rendered before the lock: nothing in it depends on the head.
		sql, vars, err := auditLinkedInsert(tx, event)
		if err != nil {
			return err
		}
		if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", int64(auditAdvisoryLockKey)).Error; err != nil {
			return err
		}
		// This append moves the head without the flusher (AUDIT-1FLIGHT-1).
		ls.invalidateAuditChainHead()
		// On the transaction's connection directly: GORM's Raw expands only
		// "?" placeholders.
		var id uint
		var prev, entry string
		if err := tx.Statement.ConnPool.QueryRowContext(ctx, sql, vars...).Scan(&id, &prev, &entry); err != nil {
			return fmt.Errorf("audit append: %w", err)
		}
		return acceptAuditLinkedRow(event, id, prev, entry)
	})
}

// acceptAuditLinkedRow puts the stored row's id and link on event, or fails
// unless the stored entry_hash is the one computeAuditEntryHash gives for
// event over the stored prev_hash.
func acceptAuditLinkedRow(event *models.AuditEvent, id uint, prev, entry string) error {
	if id == 0 {
		return fmt.Errorf("audit append: the linked INSERT returned no row")
	}
	if want := computeAuditEntryHash(event, prev); entry != want {
		return fmt.Errorf("audit append: row %d stored entry_hash %q over prev_hash %q, the chain encoding gives %q; refusing it", id, entry, prev, want)
	}
	event.ID, event.PrevHash, event.EntryHash = id, prev, entry
	return nil
}

// auditLinkedInsert renders the INSERT GORM would run for event, with
// prev_hash and entry_hash computed in the statement over the chain head
// (auditLinkedHeadSQL, auditLinkedEntrySQL) and RETURNING id, prev_hash,
// entry_hash. GORM renders the column list and every other value (its hooks
// run, as on tx.Create), so the row stored is the row tx.Create would store.
func auditLinkedInsert(tx *gorm.DB, event *models.AuditEvent) (string, []any, error) {
	event.PrevHash, event.EntryHash = auditLinkPrevPlaceholder, auditLinkEntryPlaceholder
	st := tx.Session(&gorm.Session{DryRun: true, SkipDefaultTransaction: true, NewDB: true}).
		Clauses(auditInsertCheckReturning).Create(event)
	event.PrevHash, event.EntryHash = "", ""
	if st.Error != nil {
		return "", nil, st.Error
	}
	stmt := st.Statement
	if s := stmt.Schema; s == nil || s.AfterCreate || s.AfterSave {
		return "", nil, fmt.Errorf("audit append: %T has after-create hooks", event)
	}
	prevAt, entryAt := -1, -1
	for i, v := range stmt.Vars {
		switch v {
		case auditLinkPrevPlaceholder:
			prevAt = i + 1
		case auditLinkEntryPlaceholder:
			entryAt = i + 1
		}
	}
	if prevAt < 0 || entryAt < 0 {
		return "", nil, fmt.Errorf("audit append: INSERT into %s carries no prev_hash/entry_hash parameter: %q", stmt.Table, stmt.SQL.String())
	}
	// Renumber the remaining parameters: pgx refuses an argument the
	// statement does not reference.
	renum := make(map[int]int, len(stmt.Vars))
	vars := make([]any, 0, len(stmt.Vars))
	for i, v := range stmt.Vars {
		if i+1 != prevAt && i+1 != entryAt {
			vars = append(vars, v)
			renum[i+1] = len(vars)
		}
	}
	head, tail, ok := auditEntryHashParts(event)
	if !ok {
		return "", nil, fmt.Errorf("audit append: hash_version %d has no encoding", *event.HashVersion)
	}
	vars = append(vars, auditGenesisHash, head, tail)
	genesisAt, headAt, tailAt := len(vars)-2, len(vars)-1, len(vars)
	prevExpr, entryExpr := "(SELECT prev FROM h)", fmt.Sprintf(auditLinkedEntrySQL, tailAt, headAt)
	replaced := 0
	body := auditPlaceholderRe.ReplaceAllStringFunc(stmt.SQL.String(), func(p string) string {
		n, _ := strconv.Atoi(p[1:])
		switch n {
		case prevAt:
			replaced++
			return prevExpr
		case entryAt:
			replaced++
			return entryExpr
		}
		return "$" + strconv.Itoa(renum[n])
	})
	if replaced != 2 || len(renum) != len(stmt.Vars)-2 {
		return "", nil, fmt.Errorf("audit append: expected one prev_hash and one entry_hash parameter in %q, replaced %d", stmt.SQL.String(), replaced)
	}
	return fmt.Sprintf(auditLinkedHeadSQL, pgx.Identifier{stmt.Table}.Sanitize(), genesisAt) + body, vars, nil
}
