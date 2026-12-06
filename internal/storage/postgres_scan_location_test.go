package storage

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// The timestamptz scan location (#3455, half 1). pgx returns a timestamptz in
// time.Local unless the codec names a location, so a host whose TZ is not UTC
// read every instant back in that zone while SQLite (and a DSN-less Postgres
// on a UTC host) read it back in UTC. The instant was always right; the
// Location, and so every Format/Date/Hour taken from the value, was not.
//
// pg-gated: skipped without KEYORIX_TEST_PG_DSN. The default-ci checks of the
// same decision are TestPostgresAfterConnect_* below.

const scanLocationProbe = "SELECT '2024-03-10 23:30:15.123456+00'::timestamptz, '2024-03-10 23:30:15.123456'::timestamp"

// withHostZone makes time.Local a non-UTC zone for the test, as TZ=<zone> does
// for a process started with it.
func withHostZone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	require.NoError(t, err)
	prev := time.Local
	time.Local = loc
	t.Cleanup(func() { time.Local = prev })
	return loc
}

func scanLocationPGDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("KEYORIX_TEST_PG_DSN not set: the Postgres scan location is unverified in this run")
	}
	return dsn
}

// dsnWithZone appends a TimeZone setting to a URL- or key=value-form DSN.
func dsnWithZone(t *testing.T, dsn, zone string) string {
	t.Helper()
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		require.NoError(t, err)
		q := u.Query()
		q.Set("TimeZone", zone)
		u.RawQuery = q.Encode()
		return u.String()
	}
	return dsn + " TimeZone=" + zone
}

// probeRequestPool runs scanLocationProbe on a connection of the request pool
// (openPostgresSQLDB) whose session zone is `session`.
func probeRequestPool(t *testing.T, dsn, session string) (tstz, ts time.Time) {
	t.Helper()
	db, _, err := openPostgresSQLDB(&config.DatabaseConfig{DSN: dsn})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	if session != "" {
		_, err = conn.ExecContext(ctx, "SET TIME ZONE '"+session+"'")
		require.NoError(t, err)
	}
	require.NoError(t, conn.QueryRowContext(ctx, scanLocationProbe).Scan(&tstz, &ts))
	return tstz, ts
}

func probeNativePool(t *testing.T, dsn, session string) (tstz, ts time.Time) {
	t.Helper()
	pool, err := openPostgresNativeReadPool(&config.DatabaseConfig{DSN: dsn}, 1)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	ctx := context.Background()
	conn, err := pool.Acquire(ctx)
	require.NoError(t, err)
	defer conn.Release()
	if session != "" {
		_, err = conn.Exec(ctx, "SET TIME ZONE '"+session+"'")
		require.NoError(t, err)
	}
	require.NoError(t, conn.QueryRow(ctx, scanLocationProbe).Scan(&tstz, &ts))
	return tstz, ts
}

var scanLocationInstant = time.Date(2024, 3, 10, 23, 30, 15, 123456000, time.UTC)

// TestPostgresScanLocation_TimestamptzIsUTCWhenDSNNamesNoZone: with a non-UTC
// host zone and a non-UTC session zone, a DSN that names no zone reads a
// timestamptz back in UTC, on both pools.
func TestPostgresScanLocation_TimestamptzIsUTCWhenDSNNamesNoZone(t *testing.T) {
	dsn := scanLocationPGDSN(t)
	withHostZone(t, "America/Los_Angeles")

	for name, probe := range map[string]func(*testing.T, string, string) (time.Time, time.Time){
		"request pool": probeRequestPool,
		"native pool":  probeNativePool,
	} {
		t.Run(name, func(t *testing.T) {
			tstz, _ := probe(t, dsn, "Asia/Tokyo")
			require.True(t, scanLocationInstant.Equal(tstz), "the instant is unchanged: %s", tstz)
			require.Equal(t, "UTC", tstz.Location().String(), "timestamptz location")
			require.Equal(t, "2024-03-10T23:30:15.123456Z", tstz.Format("2006-01-02T15:04:05.999999Z07:00"))
		})
	}
}

// TestPostgresScanLocation_DSNWithZoneIsUnchanged pins what a DSN that names a
// zone did before the no-zone change: timestamp (no zone) is read in that
// zone, timestamptz is untouched (time.Local). It must stay exactly this.
func TestPostgresScanLocation_DSNWithZoneIsUnchanged(t *testing.T) {
	dsn := scanLocationPGDSN(t)
	host := withHostZone(t, "America/Los_Angeles")
	zoned := dsnWithZone(t, dsn, "Europe/Berlin")
	berlin, err := time.LoadLocation("Europe/Berlin")
	require.NoError(t, err)

	for name, probe := range map[string]func(*testing.T, string, string) (time.Time, time.Time){
		"request pool": probeRequestPool,
		"native pool":  probeNativePool,
	} {
		t.Run(name, func(t *testing.T) {
			tstz, ts := probe(t, zoned, "")
			require.True(t, scanLocationInstant.Equal(tstz))
			require.Equal(t, host.String(), tstz.Location().String(), "timestamptz stays in the host zone, as before")
			require.Equal(t, berlin.String(), ts.Location().String(), "timestamp is read in the DSN's zone")
			require.Equal(t, "2024-03-10 23:30:15.123456", ts.Format("2006-01-02 15:04:05.000000"))
		})
	}
}

// TestPostgresAfterConnect_NoZone: with no zone in the DSN there is now
// per-connection setup (the UTC timestamptz scan location) on every pool; it
// needs no server to be present.
func TestPostgresAfterConnect_NoZone(t *testing.T) {
	d := &config.DatabaseConfig{DSN: "host=db.invalid port=5439 user=kx dbname=keyorix sslmode=disable"}
	cc, err := config.ResolvePostgresConnConfig(d)
	require.NoError(t, err)
	require.Empty(t, postgresTimeZone(cc))
	require.NotNil(t, postgresAfterConnect(cc))

	pool, err := openPostgresNativeReadPool(d, 1)
	require.NoError(t, err)
	defer pool.Close()
	require.NotNil(t, pool.Config().AfterConnect)
}
