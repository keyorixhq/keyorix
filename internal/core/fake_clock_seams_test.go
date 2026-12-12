package core

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The two secret-read clock checks, the expiry check (unexpiredSecret) and the
// access schedule (checkSecretAccessScheduleWith), decide by the core's injected
// clock (c.now()), never by the wall clock. They replace the TestSeamGap_* tests,
// which asserted the opposite (the injected clock was ignored).
//
// Every case puts the injected instant on the opposite side of the boundary from
// the real clock, so a check that reads time.Now() gives the other verdict.

// TestInjectedClockDecidesSecretExpiry: GetSecret and GetSecretByName judge expiry
// at the injected instant. The fixed dates keep it independent of the real date
// until the year 9000.
func TestInjectedClockDecidesSecretExpiry(t *testing.T) {
	w := buildFkcWorld(t, time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC))
	ctx := context.Background()
	for i, c := range []struct {
		expiration, injected time.Time
		wantExpired          bool
	}{
		{time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC), false}, // real clock past expiry, injected before it
		{time.Date(9000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(9001, 1, 1, 0, 0, 0, 0, time.UTC), true},  // real clock before expiry, injected past it
	} {
		expiration := c.expiration
		s, err := w.core.storage.CreateSecret(ctx, &models.SecretNode{
			Name: fmt.Sprintf("fc-expiry-%d", i), ProjectID: w.boot.Project.ID, EnvironmentID: w.boot.Environments[0].ID,
			Type: "password", OwnerID: w.userID, IsSecret: true, Expiration: &expiration,
		})
		if err != nil {
			t.Fatal(err)
		}
		w.clock.t = c.injected
		lookups := map[string]func() error{
			"GetSecret": func() error { _, err := w.core.GetSecret(ctx, s.ID); return err },
			"GetSecretByName": func() error {
				_, err := w.core.GetSecretByName(ctx, s.Name, s.ProjectID, s.EnvironmentID)
				return err
			},
			"GetSecretWithPermissionCheck": func() error {
				_, err := w.core.GetSecretWithPermissionCheck(ctx, s.ID, w.userID)
				return err
			},
			"GetSecretForRead": func() error {
				_, err := w.core.GetSecretForRead(ctx, s.ID, w.userID, false)
				return err
			},
		}
		for name, call := range lookups {
			err := call()
			expired := errors.Is(err, ErrSecretExpired)
			if expired != c.wantExpired {
				t.Errorf("%s: expiration %v, injected clock %v: expired=%v (err %v), want %v", name, c.expiration, c.injected, expired, err, c.wantExpired)
			} else if !expired && err != nil {
				t.Errorf("%s: expiration %v, injected clock %v: failed for a reason other than expiry, so this case proves nothing: %v", name, c.expiration, c.injected, err)
			}
		}
	}
}

// TestInjectedClockDecidesSecretSchedule: the schedule check judges the window at
// the injected instant. The injected instant is 12 hours of the day away from the
// real one, so "the window around the injected hour" is outside the real clock's
// hour and "the window around the real hour" is outside the injected one: a check
// on the wall clock allows the second and refuses the first.
func TestInjectedClockDecidesSecretSchedule(t *testing.T) {
	w := buildFkcWorld(t, time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC))
	ctx := context.Background()
	realHour := time.Now().UTC().Hour()
	injectedHour := (realHour + 12) % 24
	injected := time.Date(2026, 6, 12, injectedHour, 30, 0, 0, time.UTC)
	for _, c := range []struct {
		name    string
		hour    int
		allowed bool
	}{
		{"window around the injected hour", injectedHour, true},
		{"window around the real hour", realHour, false},
	} {
		s, err := w.core.storage.CreateSecret(ctx, &models.SecretNode{
			Name: "fc-schedule-" + c.name, ProjectID: w.boot.Project.ID, EnvironmentID: w.boot.Environments[0].ID,
			Type: "password", OwnerID: w.userID, IsSecret: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		sched := &models.SecretAccessSchedule{SecretNodeID: s.ID, AllowedDays: "*", StartHour: c.hour, EndHour: c.hour + 1, Timezone: "UTC"}
		if err := w.core.storage.SetSecretAccessSchedule(ctx, sched); err != nil {
			t.Fatal(err)
		}
		w.clock.t = injected
		reads := map[string]func() error{
			"checkSecretAccessSchedule": func() error { return w.core.checkSecretAccessSchedule(ctx, s.ID) },
			"GetSecretWithPermissionCheck": func() error {
				_, err := w.core.GetSecretWithPermissionCheck(ctx, s.ID, w.userID)
				return err
			},
			"GetSecretForRead metadata": func() error {
				_, err := w.core.GetSecretForRead(ctx, s.ID, w.userID, false)
				return err
			},
			// The value read judges the window in enforceSecretReadGuardsWith; a secret
			// with no version fails later for another reason, which is not a refusal here.
			"GetSecretValueWithPermissionCheck": func() error {
				_, err := w.core.GetSecretValueWithPermissionCheck(ctx, s.ID, w.userID)
				return err
			},
		}
		for name, call := range reads {
			refused := errors.Is(call(), ErrAccessOutsideSchedule)
			if refused == c.allowed {
				t.Errorf("%s, %s (injected %v, real hour %d): refused=%v, want %v", name, c.name, injected, realHour, refused, !c.allowed)
			}
		}
	}
}
