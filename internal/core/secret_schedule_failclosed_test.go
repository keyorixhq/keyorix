package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// A schedule row that was tampered with (or written by a bypass of
// validateScheduleParams) must deny the read: a row the check cannot interpret is
// never "no restriction". Every case below is inside the window it would grant if
// the bad field were ignored, so a fail-open check allows it.
func TestEnforceSchedule_TamperedRowIsRefused(t *testing.T) {
	t.Parallel()
	wed14 := time.Date(2026, 7, 15, 14, 0, 0, 0, time.UTC) // Wednesday, ISO 3
	for name, sched := range map[string]*models.SecretAccessSchedule{
		"unknown zone":            {AllowedDays: "*", StartHour: 0, EndHour: 24, Timezone: "Galaxy/Andromeda"},
		"non-numeric day":         {AllowedDays: "3,x", StartHour: 0, EndHour: 24, Timezone: "UTC"},
		"only non-numeric day":    {AllowedDays: "wed", StartHour: 0, EndHour: 24, Timezone: "UTC"},
		"empty days":              {AllowedDays: "", StartHour: 0, EndHour: 24, Timezone: "UTC"},
		"trailing comma":          {AllowedDays: "3,", StartHour: 0, EndHour: 24, Timezone: "UTC"},
		"day out of range":        {AllowedDays: "3,9", StartHour: 0, EndHour: 24, Timezone: "UTC"},
		"day zero":                {AllowedDays: "0,3", StartHour: 0, EndHour: 24, Timezone: "UTC"},
		"valid day beside a typo": {AllowedDays: "3;4", StartHour: 0, EndHour: 24, Timezone: "UTC"},
	} {
		t.Run(name, func(t *testing.T) {
			err := enforceSchedule(sched, wed14)
			assert.ErrorIs(t, err, ErrScheduleUnenforceable) // not just a window denial
			assert.ErrorIs(t, err, ErrAccessOutsideSchedule) // and still the 403 family
		})
	}
}

// The same refusal through the storage-backed read check, with the tampered row
// written straight to the table.
func TestCheckSecretAccessSchedule_TamperedRowIsRefused(t *testing.T) {
	t.Parallel()
	c, db := newScheduleCore(t)
	for name, row := range map[string]models.SecretAccessSchedule{
		"bad zone": {AllowedDays: "*", StartHour: 0, EndHour: 24, Timezone: "Not/AZone"},
		"bad days": {AllowedDays: "1,two,3", StartHour: 0, EndHour: 24, Timezone: "UTC"},
	} {
		s := &models.SecretNode{ProjectID: 10, EnvironmentID: 10, Name: "tampered-" + name, IsSecret: true, Status: "active"}
		require.NoError(t, db.Create(s).Error)
		row.SecretNodeID = s.ID
		require.NoError(t, db.Create(&row).Error)
		assert.ErrorIs(t, c.checkSecretAccessSchedule(context.Background(), s.ID), ErrScheduleUnenforceable, name)
	}
}

// A well-formed row still decides by the window (the control for the cases above).
func TestEnforceSchedule_WellFormedRowStillDecidesByWindow(t *testing.T) {
	t.Parallel()
	wed14 := time.Date(2026, 7, 15, 14, 0, 0, 0, time.UTC)
	assert.NoError(t, enforceSchedule(&models.SecretAccessSchedule{AllowedDays: " 1 , 3 ", StartHour: 0, EndHour: 24, Timezone: "UTC"}, wed14))
	assert.ErrorIs(t, enforceSchedule(&models.SecretAccessSchedule{AllowedDays: "1,2", StartHour: 0, EndHour: 24, Timezone: "UTC"}, wed14), ErrAccessOutsideSchedule)
}
