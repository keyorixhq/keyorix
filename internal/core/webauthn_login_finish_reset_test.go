package core

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestEWAWorldReset: a new world starts from empty tables, so the cost per input
// stays flat over a long fuzz run instead of growing with every earlier input.
func TestEWAWorldReset(t *testing.T) {
	const all = ewaFSig | ewaFKey | ewaFUV | ewaFUP | ewaFBind
	login := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 3, 0, 0, 0, all}
	for i := range 3 {
		w := ewaNewWorld([3]uint32{0, 0, 0})
		for _, c := range []struct {
			m    any
			want int64
		}{{&models.User{}, 2}, {&models.WebAuthnCredential{}, 3}, {&models.Session{}, 0},
			{&models.MFAChallenge{}, 0}, {&models.WebAuthnSession{}, 0}, {&models.AuditEvent{}, 0}} {
			var n int64
			if err := w.db.Unscoped().Model(c.m).Count(&n).Error; err != nil {
				t.Fatal(err)
			}
			if n != c.want {
				t.Fatalf("world %d: %T has %d rows at start, want %d", i, c.m, n, c.want)
			}
		}
		if msg := w.run(login); msg != "" {
			t.Fatal(msg)
		}
	}
}
