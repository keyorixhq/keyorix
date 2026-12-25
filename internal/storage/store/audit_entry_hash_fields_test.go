package store

import (
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditEntryHashExempt lists the models.AuditEvent fields that are
// deliberately not hash input. Every other field must change the entry hash
// of a row written at the current hash version. Adding a field to
// AuditEvent therefore needs either a line in auditEntryHashTail (or the
// versioned parts, auditEntryHashParts) or a commented entry here; a new
// entry here is a decision that the column is outside the tamper evidence.
var auditEntryHashExempt = map[string]string{
	// The row's position is bound by the prev_hash link and the chain is
	// walked by id; the id itself is never hashed (ADR-029).
	"ID": "position bound by prev_hash",
	// Advisory correlation field outside the chain
	// (docs/specs/audit-request-id.md §5; TestAuditEntryHash_IgnoresRequestID).
	"RequestID": "advisory, unhashed by design",
	// The link: hashed as the prevHash argument, not read from the struct.
	"PrevHash": "hashed as the prevHash argument",
	// The output of the hash.
	"EntryHash": "the hash itself",
}

// TestAuditEntryHash_EveryFieldHashedOrExempt is the guard INFOSEC-AUDIT-VERIFY-1
// found missing: it derives, by reflection over models.AuditEvent, that each
// field changes computeAuditEntryHash on a row stamped with the current hash
// version, or is on auditEntryHashExempt (and then does not change it, so the
// list holds no stale entry). HashVersion counts as hashed: it selects the
// encoding. A field of a type the test cannot mutate fails, so a new field is
// never silently skipped. Not covered: the Postgres-side copy of the encoding
// (auditLinkedInsertSQL), pinned by the store's write/verify round trips.
func TestAuditEntryHash_EveryFieldHashedOrExempt(t *testing.T) {
	u := func(v uint) *uint { return &v }
	tr, req := true, "req-1"
	base := models.AuditEvent{
		ID: 7, EventType: "secret.read", UserID: u(1), SecretNodeID: u(2), ProjectID: u(3),
		IPAddress: "127.0.0.1", Description: "d", Success: &tr,
		EventTime: time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC), Diff: `{"a":1}`,
		ImpersonatedBy: u(4), ActingAs: u(5), Impersonation: true, ActorType: "user",
		MachineIdentityID: u(6), RequestID: &req, PrevHash: "p", EntryHash: "e",
	}
	stampAuditHashVersion(&base)
	const prev = "prev-hash"
	want := computeAuditEntryHash(&base, prev)
	require.NotEmpty(t, want, "test premise: the current hash version has an encoding")

	typ := reflect.TypeFor[models.AuditEvent]()
	for name := range auditEntryHashExempt {
		_, ok := typ.FieldByName(name)
		require.True(t, ok, "auditEntryHashExempt names %s, which models.AuditEvent no longer has", name)
	}
	for i := range typ.NumField() {
		f := typ.Field(i)
		t.Run(f.Name, func(t *testing.T) {
			e := base
			v := reflect.ValueOf(&e).Elem().Field(i)
			mutateAuditField(t, f, v)
			changed := computeAuditEntryHash(&e, prev) != want
			if reason, exempt := auditEntryHashExempt[f.Name]; exempt {
				require.False(t, changed, "%s is exempt (%s) but changes the entry hash: drop the exemption", f.Name, reason)
				return
			}
			require.True(t, changed, "models.AuditEvent.%s is not hash input: add it to auditEntryHashTail (with a hash "+
				"version bump, ADR-029) or to auditEntryHashExempt with the reason it may change undetected", f.Name)
		})
	}
}

// mutateAuditField sets v (field f of an AuditEvent copy) to another value (a
// nil pointer to a set one, so a new field the base row leaves unset is still
// checked); a kind it does not know fails the test.
func mutateAuditField(t *testing.T, f reflect.StructField, v reflect.Value) {
	t.Helper()
	if f.Type == reflect.TypeFor[time.Time]() {
		v.Set(reflect.ValueOf(v.Interface().(time.Time).Add(time.Hour)))
		return
	}
	target := v
	if v.Kind() == reflect.Pointer {
		target = reflect.New(v.Type().Elem()).Elem()
		if !v.IsNil() {
			target.Set(v.Elem())
		}
	}
	switch target.Kind() {
	case reflect.String:
		target.SetString(target.String() + "x")
	case reflect.Bool:
		target.SetBool(!target.Bool())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		target.SetUint(target.Uint() + 1)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		target.SetInt(target.Int() + 1)
	default:
		require.Failf(t, "unknown field type", "models.AuditEvent.%s has type %s: teach mutateAuditField to change it", f.Name, f.Type)
	}
	if v.Kind() == reflect.Pointer {
		v.Set(target.Addr())
	}
}
