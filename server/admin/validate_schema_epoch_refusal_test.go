// validate_schema_epoch_refusal_test.go -- UPGRADE-TOOLS-1 (F5): `admin validate`
// ran the config/permission/key/file checks and printed "All validations passed!"
// on a database the server refuses to start on (a recorded schema epoch above this
// binary's, or an ADR-101 compatibility floor above it). It now runs the server's
// own read-only schema epoch check when the database is reachable and fails with
// the server's text.
//
// This file only uses symbols that exist on main, so redproof.sh shows a
// behavioural red (validate returns nil) and not a compile error; the rest of the
// F5 tests are in validate_schema_epoch_test.go.
//
// The expected refusal text is what the real storage factory returns for the same
// database (the server's start path), never a copy of it.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	validateOKLine         = "Schema epoch and compatibility floor: OK"
	validateNotCheckedLine = "Schema epoch and compatibility floor: NOT CHECKED"
	validateFailedLine     = "Schema epoch and compatibility floor: FAILED"
)

// refusalClock normalises the "recorded at <time>, <n> ago" part of a refusal,
// which differs by the seconds between two calls.
var refusalClock = regexp.MustCompile(`\((?:floor )?recorded at [^)]*\)`)

func runValidateForTest(t *testing.T) (string, error) {
	t.Helper()
	return captureStdout(t, func() error { return runAdminValidate(validateCmd, nil) })
}

// stampSchema records epoch and, when floor is not "", the ADR-101 floor in
// system_metadata the way a migration does, without any other table.
func stampSchema(t *testing.T, cfg *config.Config, epoch, floor string) {
	t.Helper()
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(db)
	require.NoError(t, db.AutoMigrate(&models.SystemMetadata{}))
	at := time.Now().Add(-48 * time.Hour)
	rows := []models.SystemMetadata{{Key: "schema_epoch", Value: epoch, UpdatedAt: at}}
	if floor != "" {
		rows = append(rows, models.SystemMetadata{Key: "schema_min_compatible_epoch", Value: floor, UpdatedAt: at})
	}
	require.NoError(t, db.Create(&rows).Error)
}

// serverRefusal is what the server's start path says about cfg's database.
func serverRefusal(t *testing.T, cfg *config.Config) string {
	t.Helper()
	_, err := createStorageClosedAtCleanup(t, cfg)
	require.Error(t, err, "premise: the server refuses to start on this database")
	return err.Error()
}

type schemaCase struct {
	name         string
	epoch, floor string
}

func schemaRefusalCases() []schemaCase {
	above := strconv.Itoa(storage.CurrentSchemaEpoch() + 5)
	return []schemaCase{
		{"floor above this binary", above, above},
		{"newer epoch and no floor recorded", above, ""},
		{"floor that is not a number", strconv.Itoa(storage.CurrentSchemaEpoch()), "sixteen"},
		{"epoch that is not a number", "latest", ""},
	}
}

func TestValidate_RefusesWhereTheServerRefuses_SQLite(t *testing.T) {
	for _, c := range schemaRefusalCases() {
		t.Run(c.name, func(t *testing.T) {
			cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "")
			stampSchema(t, cfg, c.epoch, c.floor)
			want := serverRefusal(t, cfg)

			out, err := runValidateForTest(t)
			require.Error(t, err, "validate must fail where the server refuses; output:\n%s", out)
			require.Equal(t, refusalClock.ReplaceAllString(want, "(T)"), refusalClock.ReplaceAllString(err.Error(), "(T)"))
			require.Contains(t, out, validateFailedLine)
			require.NotContains(t, out, validateOKLine)
			require.NotContains(t, out, "All validations passed")
			require.Contains(t, out, "Some validations failed")
		})
	}
}
