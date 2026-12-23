// local_secret_schedule_and_version.go — GetSecretScheduleAndLatestVersion
// (PERF-FIX-4, collapse C5 of SESSION-PERF-FIX-3's plan).
//
// A latest-version value read (core getSecretValueForUser) used to issue two
// statements on the same secret after its guards: GetSecretAccessSchedule (the
// schedule row, or its generation probe on a warm entry) and
// GetLatestSecretVersion's versions-generation probe (liveVersionsGeneration).
// This reads both in ONE statement: the versions generation as a one-row derived
// table, LEFT JOIN the schedule row (secret_node_id is unique on that table).
// The version row itself is still read only when the version cache misses,
// after the generation, exactly as GetLatestSecretVersion does.
//
// Cache semantics kept from the two methods it replaces on this path:
//   - schedule: no cache read is needed (the whole row is read live), but the
//     cache is published and evicted with GetSecretAccessSchedule's rules, so
//     other callers of that method see the same cache state as before: a found
//     row is published under its own generation (read in the same statement)
//     unless an entry with that generation is already there, a missing row
//     evicts, and nothing is published from a transaction-scoped store.
//   - latest version: validated against the newest-row generation from the
//     combined statement, the same signal liveVersionsGeneration reads;
//     a miss reads the row and publishes under that generation
//     (readLatestSecretVersionRow, shared with GetLatestSecretVersion).
package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// scheduleAndVersionsSQL is the combined statement. The derived table always
// yields exactly one row (an aggregate without GROUP BY), so the LEFT JOIN
// yields exactly one row too: schedule columns NULL when there is no schedule.
// The generation statement is liveVersionsGeneration's, verbatim, for the
// connection's dialect.
func scheduleAndVersionsSQL(db *gorm.DB) string {
	if db.Dialector.Name() == "postgres" {
		return scheduleAndVersionsPostgresSQL
	}
	return scheduleAndVersionsSQLiteSQL
}

const scheduleAndVersionsSelect = `SELECT v.latest_id AS latest_id, v.max_ver AS max_ver, v.latest_rc AS latest_rc, v.latest_ce AS latest_ce,
 s.id AS sched_id, s.secret_node_id AS sched_secret_node_id, s.allowed_days AS sched_allowed_days,
 s.start_hour AS sched_start_hour, s.end_hour AS sched_end_hour, s.timezone AS sched_timezone,
 s.created_at AS sched_created_at, s.updated_at AS sched_updated_at
FROM (`

const scheduleAndVersionsJoin = `) v
LEFT JOIN secret_access_schedules s ON s.secret_node_id = ?`

const (
	scheduleAndVersionsPostgresSQL = scheduleAndVersionsSelect + versionsGenerationPostgresSQL + scheduleAndVersionsJoin
	scheduleAndVersionsSQLiteSQL   = scheduleAndVersionsSelect + versionsGenerationSQLiteSQL + scheduleAndVersionsJoin
)

// The four generation columns are NULL on SQLite for a secret with no version
// (versionsGenerationSQLiteSQL); NULL reads as zero, the zero generation.
type scheduleAndVersionsRow struct {
	LatestID          sql.NullInt64
	MaxVer            sql.NullInt64
	LatestRc          sql.NullInt64
	LatestCe          sql.NullInt64
	SchedID           *uint
	SchedSecretNodeID *uint
	SchedAllowedDays  *string
	SchedStartHour    *int
	SchedEndHour      *int
	SchedTimezone     *string
	SchedCreatedAt    *time.Time
	SchedUpdatedAt    *time.Time
}

// readScheduleAndVersionsGeneration runs scheduleAndVersionsSQL. schedule is
// nil when the secret has no schedule row.
func readScheduleAndVersionsGeneration(ctx context.Context, db *gorm.DB, secretNodeID uint) (*models.SecretAccessSchedule, versionsGeneration, error) {
	var row scheduleAndVersionsRow
	res := db.WithContext(ctx).Raw(scheduleAndVersionsSQL(db), secretNodeID, secretNodeID).Scan(&row)
	if res.Error != nil {
		return nil, versionsGeneration{}, res.Error
	}
	if res.RowsAffected != 1 {
		// Cannot happen for an aggregate derived table; fail closed rather
		// than read a zero generation and a "no schedule" out of nothing.
		return nil, versionsGeneration{}, fmt.Errorf("schedule/version snapshot returned %d rows", res.RowsAffected)
	}
	sched, gen := scheduleAndVersionsFromRow(row)
	return sched, gen, nil
}

// scheduleAndVersionsFromRow decodes one scheduleAndVersionsSQL-shaped row.
func scheduleAndVersionsFromRow(row scheduleAndVersionsRow) (*models.SecretAccessSchedule, versionsGeneration) {
	gen := versionsGeneration{latestID: row.LatestID.Int64, versionNumber: row.MaxVer.Int64, readCount: row.LatestRc.Int64, cacheEpoch: row.LatestCe.Int64}
	if row.SchedID == nil {
		return nil, gen
	}
	sched := &models.SecretAccessSchedule{ID: *row.SchedID}
	if row.SchedSecretNodeID != nil {
		sched.SecretNodeID = *row.SchedSecretNodeID
	}
	if row.SchedAllowedDays != nil {
		sched.AllowedDays = *row.SchedAllowedDays
	}
	if row.SchedStartHour != nil {
		sched.StartHour = *row.SchedStartHour
	}
	if row.SchedEndHour != nil {
		sched.EndHour = *row.SchedEndHour
	}
	if row.SchedTimezone != nil {
		sched.Timezone = *row.SchedTimezone
	}
	if row.SchedCreatedAt != nil {
		sched.CreatedAt = *row.SchedCreatedAt
	}
	if row.SchedUpdatedAt != nil {
		sched.UpdatedAt = *row.SchedUpdatedAt
	}
	return sched, gen
}

// prefetchedScheduleState is what the node read parks for
// GetSecretScheduleAndLatestVersion (see readpath_prefetch.go).
type prefetchedScheduleState struct {
	schedule *models.SecretAccessSchedule
	gen      versionsGeneration
	// tok is the eviction token taken before the node read that produced this
	// state, so a delete that evicted between that read and the publish below
	// keeps the parked (possibly pre-delete) rows out of the cache.
	tok cacheToken
}

// GetSecretScheduleAndLatestVersion — see the storage.Storage doc comment and
// this file's header.
func (ls *LocalStorage) GetSecretScheduleAndLatestVersion(ctx context.Context, secretNodeID uint) (*storage.SecretScheduleAndLatestVersion, error) {
	var (
		sched   *models.SecretAccessSchedule
		liveGen versionsGeneration
		parked  bool
		err     error
		tok     cacheToken
	)
	if pf := storage.ReadPathPrefetchFrom(ctx); pf != nil {
		if taken := pf.TakeScheduleVersion(secretNodeID); taken != nil {
			if st, ok := taken.State.(*prefetchedScheduleState); ok {
				sched, liveGen, tok, parked = st.schedule, st.gen, st.tok, true
			}
		}
	}
	if !parked {
		// Nothing parked for this secret: the statement this method always ran.
		tok = ls.secretMetaCache.token() // before the read: see GetSecret
		sched, liveGen, err = readScheduleAndVersionsGeneration(ctx, ls.db, secretNodeID)
	}
	if err != nil {
		// GetSecretAccessSchedule's error shape: the schedule is judged first,
		// so a failure of the shared statement is a schedule-read failure.
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	out := &storage.SecretScheduleAndLatestVersion{Schedule: sched}

	if sched == nil {
		ls.secretMetaCache.evictSchedule(secretNodeID)
	} else if ls.cacheEnabled {
		gen := scheduleGenerationOf(sched)
		if cached, ok := ls.secretMetaCache.getSchedule(secretNodeID); !ok || cached.generation != gen {
			cp := *sched
			ls.secretMetaCache.setScheduleAt(tok, secretNodeID, secretScheduleCacheEntry{
				generation: gen, schedule: &cp,
			})
		}
	}

	if version, hit := ls.cachedLatestVersionAt(secretNodeID, liveGen); hit {
		if version == nil {
			out.LatestVersionErr = fmt.Errorf("%s: %w", i18n.T("ErrorVersionNotFound", nil), storage.ErrSecretVersionNotFound)
			return out, nil
		}
		out.LatestVersion = cloneSecretVersion(version)
		return out, nil
	}
	out.LatestVersion, out.LatestVersionErr = ls.readLatestSecretVersionRow(ctx, secretNodeID, tok, liveGen, nil)
	return out, nil
}

// cachedLatestVersionAt is getCachedLatestVersion with the live generation
// already in hand (read by the combined statement instead of a probe of its own).
func (ls *LocalStorage) cachedLatestVersionAt(secretNodeID uint, liveGen versionsGeneration) (*models.SecretVersion, bool) {
	if !ls.cacheEnabled {
		return nil, false
	}
	cached, ok := ls.secretMetaCache.getVersion(secretNodeID)
	if !ok || liveGen != cached.generation {
		return nil, false
	}
	return cached.latestVersion, true
}
