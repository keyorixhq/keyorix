package storage

import (
	"context"
	"net/url"
	"os"
	"os/exec"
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

// scanLocationChildEnv marks a subprocess of this test binary started with
// TZ=<zone>; its value is the zone. No test assigns time.Local (a process-wide
// global, FLAKE-TZ-1): a host zone is a real TZ=<zone> process, as in
// server/admin/backup_restore_tz_test.go.
const scanLocationChildEnv = "KEYORIX_TEST_SCAN_LOCATION_TZ_CHILD"

// inHostZone returns true when the test body should run now: in the subprocess
// started under TZ=zone, after checking that the runtime adopted it as
// time.Local. In the parent it re-executes the binary for test `name` with
// TZ=zone, requires that the test ran and passed there, and returns false.
func inHostZone(t *testing.T, name, zone string) bool {
	t.Helper()
	if got := os.Getenv(scanLocationChildEnv); got != "" {
		require.Equal(t, zone, got)
		want, err := time.LoadLocation(zone)
		require.NoError(t, err)
		ref := time.Date(2024, 1, 15, 12, 0, 0, 0, time.UTC)
		_, gotOff := ref.In(time.Local).Zone()
		_, wantOff := ref.In(want).Zone()
		require.Equal(t, wantOff, gotOff, "subprocess time.Local does not match TZ=%s", zone)
		return true
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "TZ=") && !strings.HasPrefix(kv, scanLocationChildEnv+"=") {
			env = append(env, kv)
		}
	}
	env = append(env, "TZ="+zone, scanLocationChildEnv+"="+zone)
	cmd := exec.Command(exe, "-test.run=^"+name+"$", "-test.v", "-test.count=1")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "subprocess TZ=%s failed:\n%s", zone, out)
	require.Contains(t, string(out), "--- PASS: "+name+" ", "subprocess TZ=%s did not run %s:\n%s", zone, name, out)
	require.NotContains(t, string(out), "--- SKIP", "subprocess TZ=%s skipped:\n%s", zone, out)
	return false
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
	if !inHostZone(t, "TestPostgresScanLocation_TimestamptzIsUTCWhenDSNNamesNoZone", "America/Los_Angeles") {
		return
	}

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
	if !inHostZone(t, "TestPostgresScanLocation_DSNWithZoneIsUnchanged", "America/Los_Angeles") {
		return
	}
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
			require.Equal(t, time.Local.String(), tstz.Location().String(), "timestamptz stays in the host zone, as before")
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
