// A rolled-back INSERT burns a Postgres sequence value, so the keyed retry of a
// login_attempts reservation (core.budgetWriteKeyed) stores the same row under
// the next ID. FuzzIOFaultOperations on Postgres reported that as oracle (a)
// "Differing tables: [LoginAttempt]" for REST POST /auth/password-reset with a
// lost COMMIT at statement 1, though the row, its IP and its count were the
// reference run's. LoginAttempt.ID is therefore presence-only in the snapshot
// (typeScopedPresenceOnlyFields); these pin that the exemption is that narrow.
package faultops

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func lak(s string) *string { return &s }

func loginAttemptTableHash(t *testing.T, rows ...models.LoginAttempt) string {
	t.Helper()
	db := newSnapshotTestDB(t)
	for i := range rows {
		if err := db.Create(&rows[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	snap, err := snapshotDB(db)
	if err != nil {
		t.Fatal(err)
	}
	return snap.Tables["LoginAttempt"].Hash
}

func TestSnapshotLoginAttemptID_BurnedSerialIsNotADifference(t *testing.T) {
	ref := loginAttemptTableHash(t, models.LoginAttempt{ID: 1, IP: "pwreset:127.0.0.1", ReservationKey: lak("k-ref")})
	burned := loginAttemptTableHash(t, models.LoginAttempt{ID: 2, IP: "pwreset:127.0.0.1", ReservationKey: lak("k-retry")})
	if ref != burned {
		t.Fatalf("the same reservation stored under ID 2 instead of 1 (a rolled-back insert burned ID 1) hashed differently: " +
			"oracle (a) would flag a Postgres sequence gap as a partial commit")
	}
}

func TestSnapshotLoginAttemptID_StillSeesWhatTheIDWasNeverHiding(t *testing.T) {
	ref := loginAttemptTableHash(t, models.LoginAttempt{ID: 1, IP: "pwreset:127.0.0.1", ReservationKey: lak("k")})
	for name, got := range map[string]string{
		"no row (the reservation was lost)": loginAttemptTableHash(t),
		"two rows (the attempt counted twice)": loginAttemptTableHash(t,
			models.LoginAttempt{ID: 1, IP: "pwreset:127.0.0.1", ReservationKey: lak("k1")},
			models.LoginAttempt{ID: 2, IP: "pwreset:127.0.0.1", ReservationKey: lak("k2")}),
		"another budget's row (wrong IP key)":   loginAttemptTableHash(t, models.LoginAttempt{ID: 1, IP: "login:127.0.0.1", ReservationKey: lak("k")}),
		"a plain row without a reservation key": loginAttemptTableHash(t, models.LoginAttempt{ID: 1, IP: "pwreset:127.0.0.1"}),
	} {
		if got == ref {
			t.Errorf("%s hashed the same as the one stored reservation: the ID exemption is wider than the serial", name)
		}
	}
}
