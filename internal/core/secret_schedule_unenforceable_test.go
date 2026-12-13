package core

import (
	"bytes"
	"context"
	"log"
	"os"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ErrScheduleUnenforceable used to reach the caller with no server-side trace, so an
// operator saw a 403 on a secret and nothing in the log or the metrics. Each refusal is
// counted; the log line names the secret node id and the cause, never a stored value,
// and is written at most once a minute.
func TestUnenforceableScheduleIsCountedAndLogged(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	scheduleUnenforceableLog.reset()

	now := time.Date(2026, 7, 15, 14, 0, 0, 0, time.UTC)
	bad := &models.SecretAccessSchedule{AllowedDays: "*", StartHour: -1, EndHour: 24, Timezone: "UTC"}
	load := func(context.Context, uint) (*models.SecretAccessSchedule, error) { return bad, nil }

	before := testutil.ToFloat64(scheduleUnenforceableTotal)
	require.ErrorIs(t, checkSecretAccessScheduleWith(context.Background(), 42, load, now), ErrScheduleUnenforceable)
	require.ErrorIs(t, checkSecretAccessScheduleWith(context.Background(), 43, load, now.Add(time.Second)), ErrScheduleUnenforceable)
	assert.Equal(t, before+2, testutil.ToFloat64(scheduleUnenforceableTotal), "every refusal is counted")

	out := buf.String()
	assert.Contains(t, out, "secret node 42")
	assert.Contains(t, out, "start_hour")
	assert.Contains(t, out, "keyorix_secret_schedule_unenforceable_total")
	assert.NotContains(t, out, "secret node 43", "a second refusal inside the minute is counted, not logged")

	buf.Reset()
	require.ErrorIs(t, checkSecretAccessScheduleWith(context.Background(), 44, load, now.Add(2*time.Minute)), ErrScheduleUnenforceable)
	assert.Contains(t, buf.String(), "secret node 44", "the line is written again after the interval")

	// a refusal that is only a closed window is not an unenforceable schedule
	buf.Reset()
	before = testutil.ToFloat64(scheduleUnenforceableTotal)
	closed := &models.SecretAccessSchedule{AllowedDays: "*", StartHour: 0, EndHour: 1, Timezone: "UTC"}
	loadClosed := func(context.Context, uint) (*models.SecretAccessSchedule, error) { return closed, nil }
	require.ErrorIs(t, checkSecretAccessScheduleWith(context.Background(), 45, loadClosed, now.Add(10*time.Minute)), ErrAccessOutsideSchedule)
	assert.Equal(t, before, testutil.ToFloat64(scheduleUnenforceableTotal))
	assert.Empty(t, buf.String())
}
