package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// CONFIG-CLOCK-TAILS-2 (hardening): hours are validated when a schedule is set, but a
// row written around that (a tampered table, a restore, an older release) was read
// with `hour < start || hour >= end`, which let start_hour -1 grant the whole day.
// The read refuses what the write would have refused (validateScheduleParams: start in
// [0, 23], end in [1, 24], end after start).
func TestEnforceSchedule_HourOutOfRangeIsRefused(t *testing.T) {
	t.Parallel()
	wed14 := time.Date(2026, 7, 15, 14, 0, 0, 0, time.UTC)
	for name, sched := range map[string]*models.SecretAccessSchedule{
		"start -1":              {AllowedDays: "*", StartHour: -1, EndHour: 24, Timezone: "UTC"},
		"start 24":              {AllowedDays: "*", StartHour: 24, EndHour: 24, Timezone: "UTC"},
		"end 0":                 {AllowedDays: "*", StartHour: 0, EndHour: 0, Timezone: "UTC"},
		"end 25":                {AllowedDays: "*", StartHour: 0, EndHour: 25, Timezone: "UTC"},
		"end not after start":   {AllowedDays: "*", StartHour: 15, EndHour: 15, Timezone: "UTC"},
		"end before start":      {AllowedDays: "*", StartHour: 20, EndHour: 10, Timezone: "UTC"},
		"start -1 end in range": {AllowedDays: "*", StartHour: -1, EndHour: 15, Timezone: "UTC"},
	} {
		t.Run(name, func(t *testing.T) {
			err := enforceSchedule(sched, wed14)
			assert.ErrorIs(t, err, ErrScheduleUnenforceable)
			assert.ErrorIs(t, err, ErrAccessOutsideSchedule)
		})
	}
	// the boundaries the writer accepts still decide by the window
	assert.NoError(t, enforceSchedule(&models.SecretAccessSchedule{AllowedDays: "*", StartHour: 0, EndHour: 24, Timezone: "UTC"}, wed14))
	assert.NoError(t, enforceSchedule(&models.SecretAccessSchedule{AllowedDays: "*", StartHour: 14, EndHour: 15, Timezone: "UTC"}, wed14))
	assert.ErrorIs(t, enforceSchedule(&models.SecretAccessSchedule{AllowedDays: "*", StartHour: 23, EndHour: 24, Timezone: "UTC"}, wed14), ErrAccessOutsideSchedule)
}

// A start_hour that is not an integer cannot be decoded into the model. That row is
// already refused today, because the loader's scan fails and the check returns the
// load error (a retrieval failure, not the 403 family); this pins that it is never read
// as "no schedule" or as an open window, so a later change of the loader cannot
// loosen it.
func TestCheckSecretAccessSchedule_NonIntegerHourIsRefused(t *testing.T) {
	c, db := newScheduleCore(t)
	for name, val := range map[string]string{"text": "'nine'", "fraction": "1.5"} {
		s := &models.SecretNode{ProjectID: 10, EnvironmentID: 10, Name: "nonint-" + name, IsSecret: true, Status: "active"}
		require.NoError(t, db.Create(s).Error)
		require.NoError(t, db.Create(&models.SecretAccessSchedule{SecretNodeID: s.ID, AllowedDays: "*", StartHour: 0, EndHour: 24, Timezone: "UTC"}).Error)
		require.NoError(t, db.Exec("UPDATE secret_access_schedules SET start_hour = "+val+" WHERE secret_node_id = ?", s.ID).Error)
		assert.Error(t, c.checkSecretAccessSchedule(context.Background(), s.ID), name)
	}
}
