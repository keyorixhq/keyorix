package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// INFOSEC-DSN-REFUSE-1 (FABLE-INFOSEC-LEAK-1 L-1, decision D-1 a). A redis or mongodb
// admin_dsn that its parser refuses was saved: the host check reads no host from it
// and stays silent, the transport check answers nil. Every issue then failed on the
// parse, and the parser's text quoted the password into the server log. Such a DSN
// is refused at save now, with a fixed reason; none is stored. The canary halves sit
// where the password goes, around the separator under test.
const unparsableHalfA, unparsableHalfB = "CANARYa1", "CANARYb2"

var unparsableNoSQLSaves = []struct{ name, backend, dsn string }{
	{"redis no at sign", "redis", "rediss://admin:" + unparsableHalfA + unparsableHalfB},
	{"redis raw slash", "redis", "rediss://admin:" + unparsableHalfA + "/" + unparsableHalfB + "@127.0.0.1:6379/0"},
	{"redis numeric prefix", "redis", "rediss://admin:123/" + unparsableHalfA + unparsableHalfB + "@127.0.0.1:6379/0"},
	{"redis bad query value", "redis", "rediss://admin:pw@127.0.0.1:6379/0?dial_timeout=" + unparsableHalfA + unparsableHalfB},
	{"mongo no at sign", "mongodb", "mongodb://admin:" + unparsableHalfA + unparsableHalfB + "/?tls=true"},
	{"mongo raw slash", "mongodb", "mongodb://admin:" + unparsableHalfA + "/" + unparsableHalfB + "@127.0.0.1:27017/?tls=true"},
	{"mongo bad option value", "mongodb", "mongodb://admin:pw@127.0.0.1:27017/?tls=true&connectTimeoutMS=" + unparsableHalfA + unparsableHalfB},
}

func hasUnparsableHalf(s string) bool {
	return strings.Contains(s, unparsableHalfA) || strings.Contains(s, unparsableHalfB)
}

// captureUnparsableLog sends the standard logger to a buffer for the test. Tests that use it
// do not run in parallel: the logger is process-wide.
func captureUnparsableLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func TestDynamicSecrets_CreateConfig_RefusesUnparsableNoSQLDSN(t *testing.T) {
	for _, allowInsecure := range []bool{false, true} {
		for _, tc := range unparsableNoSQLSaves {
			t.Run(fmt.Sprintf("%s/allow_insecure=%t", tc.name, allowInsecure), func(t *testing.T) {
				logs := captureUnparsableLog(t)
				c, db := newSQLTransportCore(t, allowInsecure)
				_, err := createSQLConfig(c, "unparsable", tc.backend, tc.dsn)
				require.Error(t, err, "an unparsable admin_dsn was saved")
				assert.ErrorIs(t, err, ErrValidation)
				pe, ok := errors.AsType[*dynamic.DSNParseError](err)
				require.True(t, ok, "want the engine's fixed-reason parse error, got %v", err)
				assert.Equal(t, tc.backend, pe.Backend)
				assert.False(t, hasUnparsableHalf(err.Error()), "the refusal repeats the password: %q", err)
				assert.False(t, hasUnparsableHalf(ports.SanitizeErrorMessage(err)))
				assert.False(t, hasUnparsableHalf(logs.String()), "the log repeats the password:\n%s", logs)
				var n int64
				require.NoError(t, db.Model(&models.DynamicSecretConfig{}).Count(&n).Error)
				assert.Zero(t, n, "nothing is stored")
				var events []models.AuditEvent
				require.NoError(t, db.Find(&events).Error)
				assert.Empty(t, events, "a refused save writes no audit row")
			})
		}
	}
}

func TestDynamicSecrets_UpdateAdminDSN_RefusesUnparsableNoSQLDSN(t *testing.T) {
	for _, tc := range unparsableNoSQLSaves {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureUnparsableLog(t)
			c, db := newSQLTransportCore(t, false)
			good := noSQLGood[tc.backend]
			cfg, err := createSQLConfig(c, "edit", tc.backend, good)
			require.NoError(t, err)
			_, err = c.UpdateDynamicSecretConfigAdminDSN(context.Background(), &UpdateDynamicSecretConfigAdminDSNRequest{
				ConfigID: cfg.ID, AdminDSN: tc.dsn, ActorID: testAdminActorID,
			})
			require.Error(t, err, "an unparsable admin_dsn replaced the stored one")
			assert.ErrorIs(t, err, ErrValidation)
			_, ok := errors.AsType[*dynamic.DSNParseError](err)
			assert.True(t, ok, "want the engine's fixed-reason parse error, got %v", err)
			assert.False(t, hasUnparsableHalf(err.Error()), "the refusal repeats the password: %q", err)
			assert.False(t, hasUnparsableHalf(logs.String()), "the log repeats the password:\n%s", logs)
			assert.Equal(t, good, storedTransportTestDSN(t, c, cfg), "the stored admin_dsn is unchanged")
			var events []models.AuditEvent
			require.NoError(t, db.Where("event_type = ?", "dynamic_secret.config_admin_dsn_updated").Find(&events).Error)
			assert.Empty(t, events, "a refused update writes no audit row")
		})
	}
}

// A config stored before this check (written here past the save path) keeps failing
// at issue, with the engine's fixed reason: the error, the text the HTTP handler logs
// (ports.SanitizeErrorMessage), core's own log, the audit rows and the lease rows
// carry no half of the canary, and no lease is left active.
func TestDynamicSecrets_IssueFromStoredUnparsableNoSQLDSN_FixedReason(t *testing.T) {
	for _, tc := range unparsableNoSQLSaves {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureUnparsableLog(t)
			c, db := newSQLTransportCore(t, false)
			c.SetDynamicSweepEnabled(true) // redis and mongodb issue only with the sweeper on
			cfg := storeTransportTestConfig(t, c, "stored", tc.backend, tc.dsn)
			_, err := c.IssueLease(context.Background(), cfg.ID, 0, testAdminActorID)
			require.Error(t, err)
			_, ok := errors.AsType[*dynamic.DSNParseError](err)
			assert.True(t, ok, "want the engine's fixed-reason parse error, got %v", err)
			assert.False(t, hasUnparsableHalf(err.Error()), "issue error: %q", err)
			assert.False(t, hasUnparsableHalf(ports.SanitizeErrorMessage(err)), "handler log line: %q", ports.SanitizeErrorMessage(err))
			assert.False(t, hasUnparsableHalf(logs.String()), "core log:\n%s", logs)
			var events []models.AuditEvent
			require.NoError(t, db.Find(&events).Error)
			for _, e := range events {
				assert.False(t, hasUnparsableHalf(e.Description), "audit row %q", e.Description)
			}
			var leases []models.DynamicSecretLease
			require.NoError(t, db.Find(&leases).Error)
			for _, l := range leases {
				assert.False(t, hasUnparsableHalf(l.RevokeError), "lease RevokeError %q", l.RevokeError)
				assert.NotEqual(t, "active", l.Status, "no lease is active after a failed issue")
			}
		})
	}
}
