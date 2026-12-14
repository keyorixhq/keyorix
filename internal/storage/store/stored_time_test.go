package store

// Unit tests of storedTime (stored_time.go); the lookup-level proof is
// credential_stored_time_test.go.

import (
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestParseStoredTime(t *testing.T) {
	want := time.Date(2026, 3, 4, 3, 6, 7, 891011000, time.UTC)
	for _, s := range []string{
		"2026-03-04 05:06:07.891011 +0200 +0200",
		"2026-03-04 05:06:07.891011 +0200 x",
		"2026-03-04 05:06:07.891011 +0200 +0200 m=+0.000123",
		"2026-03-04T05:06:07.891011+02:00",
		"2026-03-04 03:06:07.891011 +0000 UTC",
	} {
		got, err := parseStoredTime(s)
		require.NoError(t, err, s)
		require.True(t, got.Equal(want), "%s: got %v", s, got)
		require.Equal(t, time.UTC, got.Location(), s)
	}
	for _, s := range []string{"", "not-a-time", "2026-03-04", "2026-03-04 05:06:07 +0200", "2026-13-04 05:06:07 +0200 +0200", "1 2 3 4"} {
		_, err := parseStoredTime(s)
		require.ErrorIs(t, err, errStoredTimeUnparseable, "%q", s)
	}
}

func TestStoredTime_ScanAndValue(t *testing.T) {
	var st storedTime
	require.NoError(t, st.Scan(nil))
	v, err := st.Value()
	require.NoError(t, err)
	require.Nil(t, v)
	now := time.Now()
	require.NoError(t, st.Scan(now))
	require.Equal(t, storedTime{Time: now, Valid: true}, st)
	require.NoError(t, st.Scan([]byte("2026-03-04T05:06:07Z")))
	require.True(t, st.Valid)
	require.ErrorIs(t, st.Scan(int64(5)), errStoredTimeUnparseable)
	require.ErrorIs(t, st.Scan("garbage"), errStoredTimeUnparseable)
	require.False(t, st.Valid, "a failed scan must not leave the previous value behind")
}

// Every time field of the row types the credential lookups scan with GORM
// decodes through storedTime once NewLocalStorage has run.
func TestStoredTimeScan_CoversCredentialRows(t *testing.T) {
	ls, _ := newPrincipalPermStorage(t, "sqlite")
	patch := ls.db.Callback().Query().Get(storedTimeScanCallback)
	require.NotNil(t, patch, "NewLocalStorage did not register %s", storedTimeScanCallback)
	for _, m := range storedTimeScanModels() {
		tx := ls.db.Session(&gorm.Session{NewDB: true})
		require.NoError(t, tx.Statement.Parse(m))
		patch(tx)
		n := 0
		for _, f := range tx.Statement.Schema.Fields {
			if f.DBName == "" || (f.FieldType != timeType && f.FieldType != timePtrType) {
				continue
			}
			n++
			_, ok := f.NewValuePool.(*storedTimePool)
			require.Truef(t, ok, "%T.%s is not scanned through storedTime", m, f.Name)
		}
		require.Positivef(t, n, "%T has no time field: drop it from storedTimeScanModels", m)
	}
	// Read with Raw().Scan, which runs no query callback: its times must be
	// storedTime fields themselves.
	for f := range reflect.TypeFor[sessionAuthLivenessRow]().Fields() {
		require.Falsef(t, f.Type == timeType || f.Type == timePtrType,
			"sessionAuthLivenessRow.%s is a time.Time: make it a storedTime", f.Name)
	}
}
