package store

// audit_deployment_marker_plan_test.go — EDGE-BOOT-FIX-1: every start reads the
// newest audit deployment binding markers (internal/core
// auditDeploymentMarkerProblem: GetAuditLogs with Action =
// system.audit_deployment_bound). With no index on event_type the plan was
// SCAN audit_events USING INDEX idx_audit_events_event_time_id, a walk of the
// whole trail on every start (22 s to healthy at 99k rows on a slow disk).
//
// Unlike audit_list_query_plan_test.go, this EXPLAINs the statement as it is
// sent, with its bind values still bound (the logger capture inlines them),
// because whether a partial index is usable turns on exactly that: a planner
// cannot match WHERE event_type = ? to the index predicate. SQLite plans
// before binding; on Postgres the statement is PREPAREd and explained under
// plan_cache_mode = force_generic_plan, the plan a cached prepared statement
// (pgx's default exec mode) ends up with.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// markerEventType is spelled out (not AuditDeploymentBoundEvent) so the test
// also compiles against a tree without the fix, for the red proof.
const markerEventType = "system.audit_deployment_bound"

type boundStmt struct {
	sql  string
	vars []any
}

// captureBound records every query's SQL and bind values as sent.
func captureBound(t *testing.T, db *gorm.DB) func() []boundStmt {
	t.Helper()
	var mu sync.Mutex
	var got []boundStmt
	name := "capture_bound_" + strings.ReplaceAll(t.Name(), "/", "_")
	require.NoError(t, db.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		mu.Lock()
		got = append(got, boundStmt{tx.Statement.SQL.String(), append([]any(nil), tx.Statement.Vars...)})
		mu.Unlock()
	}))
	t.Cleanup(func() { _ = db.Callback().Query().Remove(name) })
	return func() []boundStmt {
		mu.Lock()
		defer mu.Unlock()
		return append([]boundStmt(nil), got...)
	}
}

func (w *auditPlanWorld) explainBound(t *testing.T, st boundStmt) string {
	t.Helper()
	if !w.pg {
		rows, err := w.db.Raw("EXPLAIN QUERY PLAN "+st.sql, st.vars...).Rows()
		require.NoError(t, err)
		defer func() { _ = rows.Close() }()
		var plan []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			require.NoError(t, rows.Scan(&id, &parent, &notused, &detail))
			plan = append(plan, detail)
		}
		require.NoError(t, rows.Err())
		return strings.Join(plan, " | ")
	}
	args := make([]string, len(st.vars))
	for i, v := range st.vars {
		switch v := v.(type) {
		case string:
			args[i] = "'" + strings.ReplaceAll(v, "'", "''") + "'"
		case int, int64, uint, uint64:
			args[i] = fmt.Sprint(v)
		default:
			t.Fatalf("bind value %d is %T; this helper handles strings and integers only", i, v)
		}
	}
	exec := "EXECUTE kx_marker_plan"
	if len(args) > 0 {
		exec += "(" + strings.Join(args, ", ") + ")"
	}
	var lines []string
	require.NoError(t, w.db.Transaction(func(tx *gorm.DB) error {
		for _, s := range []string{
			"SET LOCAL enable_seqscan = off",
			"SET LOCAL enable_bitmapscan = off",
			"SET LOCAL plan_cache_mode = force_generic_plan",
			"PREPARE kx_marker_plan AS " + st.sql,
		} {
			if err := tx.Exec(s).Error; err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		defer tx.Exec("DEALLOCATE kx_marker_plan")
		rows, err := tx.Raw("EXPLAIN " + exec).Rows()
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				return err
			}
			lines = append(lines, line)
		}
		return rows.Err()
	}))
	return strings.Join(lines, "\n")
}

func runAuditDeploymentMarkerPlan(t *testing.T, pg bool) {
	w := newAuditPlanWorld(t, pg)
	// Two markers among the 3000 rows, as after a restart-chain re-mint.
	for i, at := range []time.Time{time.Now().UTC().Add(-48 * time.Hour), time.Now().UTC().Add(-time.Hour)} {
		require.NoError(t, w.db.Create(&models.AuditEvent{EventType: markerEventType, EventTime: at,
			Description: fmt.Sprintf("Audit chain bound to this deployment (deployment %032x)", i)}).Error)
	}
	if pg {
		require.NoError(t, w.db.Exec("ANALYZE audit_events").Error)
	}
	stmts := captureBound(t, w.db)
	evt := markerEventType
	// The filter internal/core auditDeploymentMarkerProblem passes.
	got, _, err := w.ls.GetAuditLogs(context.Background(), &storage.AuditFilter{Action: &evt, PageSize: 100, Count: storage.AuditCountNone})
	require.NoError(t, err)
	require.Len(t, got, 2, "both markers, and nothing else")
	for _, e := range got {
		require.Equal(t, markerEventType, e.EventType)
	}

	var page *boundStmt
	for _, s := range stmts() {
		if strings.Contains(s.sql, "audit_events") && strings.Contains(s.sql, "ORDER BY event_time DESC, id DESC") {
			page = &s
		}
	}
	require.NotNil(t, page, "the marker read was not captured: %q", stmts())
	plan := w.explainBound(t, *page)
	t.Logf("SQL: %s %v\nplan:\n%s", page.sql, page.vars, plan)
	require.Contains(t, plan, "idx_audit_events_deployment_bound", "the marker read must use the partial marker index")
	require.NotContains(t, plan, "idx_audit_events_event_time_id", "the marker read must not walk the trail's time index")
	if pg {
		require.NotContains(t, plan, "Seq Scan", "no scan of audit_events")
		require.NotContains(t, plan, "Filter: ", "the index predicate answers the filter, nothing is read and dropped")
		return
	}
	require.NotContains(t, plan, "SCAN audit_events", "no scan of audit_events")
	require.NotContains(t, plan, "TEMP B-TREE", "no sort")
}

func TestAuditDeploymentMarkerRead_UsesItsIndex_SQLite(t *testing.T) {
	runAuditDeploymentMarkerPlan(t, false)
}

func TestAuditDeploymentMarkerRead_UsesItsIndex_Postgres(t *testing.T) {
	runAuditDeploymentMarkerPlan(t, true)
}
