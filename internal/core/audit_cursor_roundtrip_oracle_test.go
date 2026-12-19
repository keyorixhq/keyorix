package core

import (
	"math"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/roundtrip"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditCursorCodec pairs EncodeAuditCursor with DecodeAuditCursor. The value
// is the keyset position (event time to the nanosecond, row id).
var auditCursorCodec = roundtrip.Codec[storage.AuditCursor]{
	Name: "audit cursor",
	Parse: func(s string) (storage.AuditCursor, bool) {
		c, err := DecodeAuditCursor(s)
		if err != nil {
			return storage.AuditCursor{}, false
		}
		return *c, true
	},
	Serialise: func(c storage.AuditCursor) string {
		return EncodeAuditCursor(&models.AuditEvent{ID: c.ID, EventTime: c.EventTime})
	},
	Equal: func(a, b storage.AuditCursor) bool { return a.EventTime.Equal(b.EventTime) && a.ID == b.ID },
}

// cursorTimeInDomain: event times the cursor carries as UnixNano, which is
// defined for years 1678 through 2262.
func cursorTimeInDomain(ns int64) bool { return ns > math.MinInt64 && ns < math.MaxInt64 }

func cursorSeeds() []storage.AuditCursor {
	return []storage.AuditCursor{
		{EventTime: time.Unix(0, 1).UTC(), ID: 1},
		{EventTime: time.Unix(1_700_000_000, 123_456_789).UTC(), ID: 42},
		{EventTime: time.Unix(0, -1).UTC(), ID: math.MaxUint32},
		{EventTime: time.Unix(0, math.MaxInt64-1).UTC(), ID: 1 << 20},
		{EventTime: time.Unix(0, math.MinInt64+1).UTC(), ID: 7},
	}
}

func TestAuditCursorCodecOracle(t *testing.T) {
	for _, c := range cursorSeeds() {
		if err := auditCursorCodec.CheckValue(c); err != nil {
			t.Error(err)
		}
		if err := auditCursorCodec.CheckText(auditCursorCodec.Serialise(c)); err != nil {
			t.Error(err)
		}
	}
	// Hand-written cursor text: wrong version, leading zeros, signs, overlong.
	for _, s := range []string{"", "djEuMS4x", "djEuMDAxLjAwMg", "djEuKzEuMg", "djEuMS4wMDAx", "!!"} {
		if err := auditCursorCodec.CheckText(s); err != nil {
			t.Errorf("text %q: %v", s, err)
		}
	}
}

func FuzzAuditCursorCodecOracle(f *testing.F) {
	for _, c := range cursorSeeds() {
		f.Add(auditCursorCodec.Serialise(c), c.EventTime.UnixNano(), uint32(c.ID))
	}
	f.Fuzz(func(t *testing.T, text string, ns int64, id uint32) {
		if err := auditCursorCodec.CheckText(text); err != nil {
			t.Fatal(err)
		}
		if id != 0 && cursorTimeInDomain(ns) {
			c := storage.AuditCursor{EventTime: time.Unix(0, ns).UTC(), ID: uint(id)}
			if err := auditCursorCodec.CheckValue(c); err != nil {
				t.Fatal(err)
			}
		}
	})
}
