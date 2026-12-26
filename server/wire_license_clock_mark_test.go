package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// clockMarkStore is a system_metadata double with only the two methods the keeper uses.
type clockMarkStore struct {
	val     string
	found   bool
	readErr error
}

func (s *clockMarkStore) GetSystemMetadata(context.Context, string) (string, bool, error) {
	return s.val, s.found, s.readErr
}

func (s *clockMarkStore) CompareAndSetSystemMetadata(_ context.Context, _, old string, oldFound bool, value string) (bool, error) {
	if s.found != oldFound || s.val != old {
		return false, nil
	}
	s.val, s.found = value, true
	return true, nil
}

// grantingLicence is a licence valid now, signed by a key in the returned registry.
func grantingLicence(t *testing.T) (string, *trust.KeyRegistry) {
	t.Helper()
	pub, priv, err := trust.GenerateKey()
	require.NoError(t, err)
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeLicense, "lic-1", pub))
	tok, err := licenseverify.Issue(licenseverify.License{
		Licensee: "Acme", Plan: "enterprise", Features: []string{licenseverify.FeatureBilling},
		IssuedAt: time.Now().Add(-30 * 24 * time.Hour), NotAfter: time.Now().Add(180 * 24 * time.Hour),
		DeploymentID: "dep-1", KeyID: "lic-1",
	}, priv)
	require.NoError(t, err)
	return tok, reg
}

// TestStartLicenseClockMark_RecordedMarkAheadJudgesAtMark is the server wiring of #5820 as
// LICENSE-CLOCK-FIX-1 (N1 (b)) left it: the database records a time three days ahead of this
// host's clock (the clock was set back since), so the gate built at start judges the licence
// at the mark less a day. An in-date licence keeps granting; the start log and the status
// reason carry a WARNING that names the clock. The server itself starts.
func TestStartLicenseClockMark_RecordedMarkAheadJudgesAtMark(t *testing.T) {
	ahead := time.Now().UTC().Add(72 * time.Hour)
	store := &clockMarkStore{val: ahead.Format(time.RFC3339Nano), found: true}
	tok, reg := grantingLicence(t)
	gate := license.NewGate(tok, reg, "dep-1", 14*24*time.Hour)
	require.True(t, gate.HasFeature(licenseverify.FeatureBilling), "premise: without the mark the licence grants")

	var mark *license.ClockMark
	startLog := captureLicenseLog(t, func() { mark = startLicenseClockMark(store) })
	gate.SetClockMark(mark.Mark)

	assert.True(t, gate.HasFeature(licenseverify.FeatureBilling), "an in-date licence keeps granting with the clock behind the mark")
	st := gate.Status()
	assert.Equal(t, licenseverify.StateActive, st.State)
	assert.Contains(t, st.Reason, "WARNING")
	assert.Contains(t, st.Reason, "set back")
	assert.Contains(t, startLog, "WARNING: License clock mark")
	assert.Contains(t, startLog, "behind the latest time this deployment has recorded")
	out := captureLicenseLog(t, func() { logLicenseStatus(st) })
	assert.Contains(t, out, "state active")
	assert.Equal(t, ahead.Format(time.RFC3339Nano), store.val, "a clock behind the mark must not lower it")
}

// TestStartLicenseClockMark_FreshDatabaseHoldsFirstRecordAndGrants: the first start records
// nothing at once (F2: a wrong first clock must not become the mark), logs that the first
// record is pending, and the licence keeps granting.
func TestStartLicenseClockMark_FreshDatabaseHoldsFirstRecordAndGrants(t *testing.T) {
	store := &clockMarkStore{}
	tok, reg := grantingLicence(t)
	gate := license.NewGate(tok, reg, "dep-1", 14*24*time.Hour)
	var mark *license.ClockMark
	out := captureLicenseLog(t, func() { mark = startLicenseClockMark(store) })
	gate.SetClockMark(mark.Mark)

	assert.False(t, store.found, "the first record waits ClockMarkStartConfirm")
	assert.True(t, mark.Mark().IsZero())
	assert.Contains(t, out, "no time is recorded yet")
	assert.True(t, gate.HasFeature(licenseverify.FeatureBilling))
}

// TestStartLicenseClockMark_ReadFaultNeitherBlocksNorDegrades: a database fault at start is
// logged, the boot goes on, and a valid licence keeps granting (no mark = today's verdict).
func TestStartLicenseClockMark_ReadFaultNeitherBlocksNorDegrades(t *testing.T) {
	store := &clockMarkStore{readErr: errors.New("database is down")}
	tok, reg := grantingLicence(t)
	gate := license.NewGate(tok, reg, "dep-1", 14*24*time.Hour)
	var mark *license.ClockMark
	out := captureLicenseLog(t, func() { mark = startLicenseClockMark(store) })
	gate.SetClockMark(mark.Mark)

	assert.Contains(t, out, "cannot read the recorded mark")
	assert.True(t, mark.Mark().IsZero())
	assert.True(t, gate.HasFeature(licenseverify.FeatureBilling))
}

// TestStartLicenseClockScheduler_NoKeeperReturns: without storage there is no keeper and the
// job does not start (it returns at once instead of blocking on its ticker).
func TestStartLicenseClockScheduler_NoKeeperReturns(t *testing.T) {
	prev := licenseClockMark.Swap(nil)
	t.Cleanup(func() { licenseClockMark.Store(prev) })
	done := make(chan struct{})
	go func() { startLicenseClockScheduler(context.Background(), nil, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("startLicenseClockScheduler with no keeper must return")
	}
}
