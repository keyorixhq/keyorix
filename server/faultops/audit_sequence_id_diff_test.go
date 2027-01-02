package faultops

import (
	"slices"
	"testing"
)

// TestDiffTablesIgnoringAuditSequenceID_OnlyTheIDColumnIsIgnored pins the helper
// behind TestMFAVerifyRefusedLoginRow_EffectThenError_IsThePostVerdictDenial on
// every backend. That test failed in the merge queue on Postgres only (a sequence
// value burned by an effect-then-error insert shifts every later AuditEvent.ID),
// so SQLite runs never exercised the comparison that fixes it.
func TestDiffTablesIgnoringAuditSequenceID_OnlyTheIDColumnIsIgnored(t *testing.T) {
	snap := func(auditRows ...string) dbSnapshot {
		return dbSnapshot{Tables: map[string]tableSnapshot{
			"AuditEvent": {Table: "AuditEvent", Hash: "h:" + auditRows[0] + auditRows[len(auditRows)-1], Rows: auditRows},
			"Session":    {Table: "Session", Hash: "same"},
		}}
	}
	base := snap(`{"Action":"auth.login_error","ID":7,"Outcome":"denied"}`, `{"Action":"auth.login","ID":8,"Outcome":"ok"}`)

	t.Run("shifted ids, same rows: equal", func(t *testing.T) {
		shifted := snap(`{"Action":"auth.login_error","ID":8,"Outcome":"denied"}`, `{"Action":"auth.login","ID":9,"Outcome":"ok"}`)
		if len(diffTables(base, shifted)) == 0 {
			t.Fatal("premise: the plain comparison must see the shifted ids, or this test proves nothing")
		}
		if d := diffTablesIgnoringAuditSequenceID(base, shifted); len(d) != 0 {
			t.Fatalf("a shifted sequence id alone must not differ, got %v", d)
		}
	})
	t.Run("a different column still differs", func(t *testing.T) {
		other := snap(`{"Action":"auth.login_error","ID":8,"Outcome":"ok"}`, `{"Action":"auth.login","ID":9,"Outcome":"ok"}`)
		if d := diffTablesIgnoringAuditSequenceID(base, other); !slices.Equal(d, []string{"AuditEvent"}) {
			t.Fatalf("a changed Outcome must differ, got %v", d)
		}
	})
	t.Run("a missing row still differs", func(t *testing.T) {
		fewer := snap(`{"Action":"auth.login_error","ID":7,"Outcome":"denied"}`)
		if d := diffTablesIgnoringAuditSequenceID(base, fewer); !slices.Equal(d, []string{"AuditEvent"}) {
			t.Fatalf("a missing audit row must differ, got %v", d)
		}
	})
	t.Run("other tables stay hash-compared", func(t *testing.T) {
		other := snap(base.Tables["AuditEvent"].Rows...)
		other.Tables["Session"] = tableSnapshot{Table: "Session", Hash: "different"}
		if d := diffTablesIgnoringAuditSequenceID(base, other); !slices.Equal(d, []string{"Session"}) {
			t.Fatalf("a changed Session table must differ, got %v", d)
		}
	})
}
