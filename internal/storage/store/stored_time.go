// stored_time.go — the one decoder for a time column read on the credential
// lookup path (#5320, SQLITE-FIDELITY-1).
//
// The production SQLite driver writes a time.Time as its String() form and
// parses it back only when the zone abbreviation is a name or a short numeric
// one ("+0000 UTC", "+0100 CET", "+0400 +04"). A time in an unnamed fixed zone,
// which is what parsing an RFC3339 offset such as "+02:00" yields, is stored
// as "2026-03-04 05:06:07 +0200 +0200" and comes back from the driver as a
// string: scanning it into a time.Time fails with "unsupported Scan". Writers
// on the credential tables store UTC since SQLITE-UTC-NOWFUNC-1, but a row
// written zoned by an earlier release still holds that form, and every read of
// it failed, so the credential could not be used and a list holding it failed
// as a whole.
//
// storedTime decodes such a value to the same instant (in UTC) and refuses
// anything else that is not a time, so an unreadable expiry still fails the
// lookup (fail closed: the caller denies). It is wired in at two places only:
// the raw credential statements scan into it directly, and
// installStoredTimeScan makes GORM scan the credential models' time fields
// through it. Postgres hands in a time.Time, which passes through unchanged.
package store

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// storedTime is a nullable time scanned from a credential time column.
type storedTime struct {
	Time  time.Time
	Valid bool
}

var errStoredTimeUnparseable = errors.New("stored timestamp is not a recognised time encoding")

// Scan implements sql.Scanner. The error for an unparseable value carries its
// length only, never the value.
func (st *storedTime) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*st = storedTime{}
		return nil
	case time.Time:
		*st = storedTime{Time: v, Valid: true}
		return nil
	case string:
		return st.scanText(v)
	case []byte:
		return st.scanText(string(v))
	}
	return fmt.Errorf("%w: unsupported type %T", errStoredTimeUnparseable, src)
}

func (st *storedTime) scanText(s string) error {
	t, err := parseStoredTime(s)
	if err != nil {
		*st = storedTime{}
		return err
	}
	*st = storedTime{Time: t, Valid: true}
	return nil
}

// Value implements driver.Valuer; GORM's field setter reads the decoded time
// through it.
func (st storedTime) Value() (driver.Value, error) {
	if !st.Valid {
		return nil, nil
	}
	return st.Time, nil
}

// storedTimeTextLayout is time.Time.String() without the zone abbreviation,
// which parseStoredTime drops: the numeric offset is the authoritative part.
const storedTimeTextLayout = "2006-01-02 15:04:05.999999999 -0700"

// parseStoredTime decodes the text forms a time column can hold when the
// driver did not decode it itself: time.Time.String() with any zone
// abbreviation (an optional monotonic "m=" suffix is ignored), or RFC3339.
// The result is in UTC. Anything else is an error.
func parseStoredTime(s string) (time.Time, error) {
	if i := strings.Index(s, " m="); i >= 0 {
		s = s[:i]
	}
	if f := strings.Fields(s); len(f) == 4 {
		if t, err := time.Parse(storedTimeTextLayout, f[0]+" "+f[1]+" "+f[2]); err == nil {
			return t.UTC(), nil
		}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("%w (%d bytes)", errStoredTimeUnparseable, len(s))
}

// storedTimePool is the GORM value pool installStoredTimeScan puts on a time
// field: GORM scans the column into a *storedTime and sets the field from its
// Value.
type storedTimePool struct{ p sync.Pool }

func (sp *storedTimePool) Get() any  { return sp.p.Get() }
func (sp *storedTimePool) Put(v any) { sp.p.Put(v) }

var theStoredTimePool = &storedTimePool{p: sync.Pool{New: func() any { return new(storedTime) }}}

// storedTimeScanModels are the row types the credential lookups scan with
// GORM: the session, PAT and machine-credential models and the JOIN rows that
// embed them or carry their times. TestStoredTimeScan_CoversCredentialRows
// fails when one of their time fields is not decoded through storedTime.
func storedTimeScanModels() []any {
	return []any{
		&models.Session{}, &models.PersonalAccessToken{}, &models.MachineIdentityCredential{},
		&patWithOwnerState{}, &credentialWithIdentityState{}, &sessionAuthLivenessRow{},
	}
}

var (
	timeType    = reflect.TypeFor[time.Time]()
	timePtrType = reflect.TypeFor[*time.Time]()
)

// installStoredTimeScan makes GORM scan every time.Time / *time.Time field of
// storedTimeScanModels through storedTime. GORM caches a parsed schema per
// *gorm.DB configuration, so this holds for every session and transaction
// derived from db. It runs from NewLocalStorage, before the storage serves a
// query; a schema that fails to parse is left as it was (the scan then
// behaves as before this change).
func installStoredTimeScan(db *gorm.DB) {
	if db == nil || db.Config == nil {
		return
	}
	for _, m := range storedTimeScanModels() {
		stmt := &gorm.Statement{DB: db}
		if err := stmt.Parse(m); err != nil {
			continue
		}
		for _, f := range stmt.Schema.Fields {
			if f.DBName == "" || f.Serializer != nil || (f.FieldType != timeType && f.FieldType != timePtrType) {
				continue
			}
			if _, done := f.NewValuePool.(*storedTimePool); !done {
				f.NewValuePool = theStoredTimePool
			}
		}
	}
}

var _ schema.FieldNewValuePool = theStoredTimePool
