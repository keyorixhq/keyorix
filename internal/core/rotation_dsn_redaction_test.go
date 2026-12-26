package core

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/rotation"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// A rotation backend whose admin DSN is malformed and whose password contains "/", "@" and
// ":" must not reach the server log, the returned error, any audit row or the persisted
// rotation state, on either rotation caller (on-demand and auto-rotation). The callers log
// the backend error verbatim with %v, so the redaction has to hold in the error the
// executor returns; this drives the real RedisExecutor end to end to prove it.

const dsnLeakPassword = "S3cr/et@Li:ve-Value"

func realRedisDSNLeakCore(t *testing.T) (*KeyorixCore, *gorm.DB, time.Time, *bytes.Buffer) {
	t.Helper()
	c, db, fixed := rotationExecCore(t)
	pid := uint(1)
	require.NoError(t, db.Create(&models.RotationPolicy{
		ID: 1, Name: "30-day", Scope: "project", ProjectID: &pid, IntervalDays: 30, IsActive: true, CreatedBy: "admin",
	}).Error)
	e := rotation.NewRedisExecutor("redis", "redis://admin:"+dsnLeakPassword+"@127.0.0.1:notaport/0", []string{"svc-"})
	c.SetRotationManager(rotation.NewManager([]rotation.Executor{e}))
	seedBackendSecret(t, db, 1, "redis", "svc-app", fixed.Add(-60*24*time.Hour))

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return c, db, fixed, &buf
}

// persistedRotationText renders every audit row, policy row and secret row the rotation
// caller may have written, so a leaked password in any column fails the assertion.
func persistedRotationText(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var events []models.AuditEvent
	require.NoError(t, db.Find(&events).Error)
	var policies []models.RotationPolicy
	require.NoError(t, db.Find(&policies).Error)
	var secrets []models.SecretNode
	require.NoError(t, db.Find(&secrets).Error)
	return fmt.Sprintf("%+v\n%+v\n%+v", events, policies, secrets)
}

func assertNoDSNLeak(t *testing.T, what, text string) {
	t.Helper()
	assert.NotContains(t, text, dsnLeakPassword, what)
	// net/url reads "S3cr" (the part before the "/") as the port and quotes it outside
	// the URI, so every segment between "/", "@" and ":" is checked, not only the tail.
	for _, seg := range strings.FieldsFunc(dsnLeakPassword, func(r rune) bool { return strings.ContainsRune("/@: ", r) }) {
		if len(seg) >= 3 {
			assert.NotContains(t, text, seg, what+": no segment of the password may remain")
		}
	}
}

func TestRotateSecretOnDemand_BackendDSNPasswordNeverLogged(t *testing.T) {
	c, db, _, logs := realRedisDSNLeakCore(t)

	_, err := c.RotateSecretOnDemand(context.Background(), 1, []byte("operator-supplied"), 0, "alice")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NOT rotated")
	assert.Contains(t, logs.String(), "on-demand rotation failed", "the failure is logged")
	assert.Contains(t, logs.String(), "svc-app", "the ref stays in the log line")

	assertNoDSNLeak(t, "returned error", err.Error())
	assertNoDSNLeak(t, "server log", logs.String())
	assertNoDSNLeak(t, "audit rows and persisted state", persistedRotationText(t, db))

	var failed []models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", EventSecretRotateFailed).Find(&failed).Error)
	require.Len(t, failed, 1, "the failure is audited")
}

func TestRunAutoRotation_BackendDSNPasswordNeverLogged(t *testing.T) {
	c, db, _, logs := realRedisDSNLeakCore(t)

	n, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, n, "a failed upstream apply rotates nothing")
	assert.Contains(t, logs.String(), "auto-rotation: backend rotate secret 1", "the failure is logged")
	assert.Contains(t, logs.String(), "svc-app", "the ref stays in the log line")

	assertNoDSNLeak(t, "server log", logs.String())
	assertNoDSNLeak(t, "audit rows and persisted state", persistedRotationText(t, db))
}
