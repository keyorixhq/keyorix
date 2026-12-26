// audit_chain_canon_test.go — AUDIT-RESTART-FORMAT-1: hash version 4, the
// genesis prev_hash and canonical row bytes v1 on the store side. The golden
// vectors are repeated in internal/auditverify/restart_golden_test.go, so the
// two implementations are pinned to the same bytes.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm/schema"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	goldenRecordDigest = "abababababababababababababababababababababababababababababababab"
	goldenGenesisPrev  = "7680112e5e7bdc43b156e634acf1eb6036db683626611d9ff63a524af534023f"
	goldenGenesisEntry = "899ead60cfb6e9046e9cab843321e94571d57e40b82167ae11a83c7261647085"
	goldenCanonFull    = "b68b8169dd32e60fbdb088ef15572dd2b001986c6faf2f360a9b0a47ee864f61"
	goldenCanonNulls   = "1696c46911f98d1a6d392efec77e4c5f1d9a24d8a950ab493d0341d0dccc1a17"
	goldenRowsDigest   = "7df5b79203fabb6cfc088e4ccfbebde11cb294970acba84f6169cdf805ef7069"
)

func canonSHA(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func canonFullEvent() *models.AuditEvent {
	v3 := auditHashVersionV3
	seven, five, nine := uint(7), uint(5), uint(9)
	req := "req-1"
	e := goldenV3Event(&v3, &seven)
	e.ID, e.SecretNodeID, e.ImpersonatedBy, e.ActingAs, e.Impersonation = 42, &five, &nine, &seven, true
	e.Diff, e.RequestID, e.PrevHash, e.EntryHash = `{"a":1}`, &req, "abc", "def"
	return e
}

// canonNullNulls marks event_type (1) and entry_hash (17) as stored NULL.
const canonNullNulls auditCanonNulls = 1<<1 | 1<<17

func TestAuditHashV4_GoldenVectors(t *testing.T) {
	prev := auditGenesisPrevHash("dep-1", 2, goldenRecordDigest)
	assert.Equal(t, goldenGenesisPrev, prev)
	v4, seven := auditHashVersionGenesis, uint(7)
	e := goldenV3Event(&v4, &seven)
	assert.Equal(t, goldenGenesisEntry, computeAuditGenesisEntryHash(e, prev, 2, goldenRecordDigest))
	// The append path's encoder has no version 4: a genesis is never appended.
	assert.Empty(t, computeAuditEntryHash(e, prev))
}

func TestAuditCanonRowV1_GoldenVectors(t *testing.T) {
	assert.Equal(t, goldenCanonFull, canonSHA(auditCanonRowV1(canonFullEvent(), 0)))
	null := &models.AuditEvent{ID: 43, EventTime: time.Unix(0, 0).UTC()}
	assert.Equal(t, goldenCanonNulls, canonSHA(auditCanonRowV1(null, canonNullNulls)))
	d := newAuditRowsDigest()
	d.add(canonFullEvent(), 0)
	d.add(null, canonNullNulls)
	assert.Equal(t, goldenRowsDigest, d.sum())
	assert.Equal(t, 1, auditCanonVersion)
}

// The store's canon columns are exactly the model's columns (ADR-134 §5.1).
func TestAuditCanonRowV1_CoversEveryColumn(t *testing.T) {
	sch, err := schema.Parse(&models.AuditEvent{}, &sync.Map{}, schema.NamingStrategy{})
	require.NoError(t, err)
	var model []string
	for _, f := range sch.Fields {
		if f.DBName != "" {
			model = append(model, f.DBName)
		}
	}
	canon := append([]string(nil), auditCanonColumns[:]...)
	sort.Strings(model)
	sort.Strings(canon)
	require.Equal(t, model, canon, "a new audit_events column needs canon v2 (ADR-134 §5.1)")
}
