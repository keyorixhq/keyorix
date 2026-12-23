// restart_golden_test.go — AUDIT-RESTART-FORMAT-1: the encodings of ADR-134
// §5.1 and §5.2 (hash version 4, the genesis prev_hash, canonical row bytes
// v1). The vectors are repeated in internal/storage/store/audit_chain_canon_test.go,
// so the two implementations are pinned to the same bytes.
package auditverify_test

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm/schema"

	"github.com/keyorixhq/keyorix/internal/auditverify"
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

// lp is u64be(len(s)) || s.
func lp(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint64(b, uint64(len(s))), s...)
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func canonFullRow() *auditverify.AuditEventRow {
	v3 := int64(auditverify.HashVersionV3)
	seven, five, nine := uint64(7), uint64(5), uint64(9)
	req := "req-1"
	e := goldenRow(&v3, &seven)
	e.ID, e.SecretNodeID, e.ImpersonatedBy, e.ActingAs, e.Impersonation = 42, &five, &nine, &seven, true
	e.Diff, e.RequestID, e.PrevHash, e.EntryHash = `{"a":1}`, &req, "abc", "def"
	return e
}

func canonNullRow() *auditverify.AuditEventRow {
	e := &auditverify.AuditEventRow{ID: 43, EventTime: time.Unix(0, 0).UTC()}
	auditverify.SetNullColumns(e, "event_type", "entry_hash")
	return e
}

// The v4 encoder and the genesis derivation match the ADR's byte layout and
// the store's encoder (the same constants in TestAuditHashV4_GoldenVectors).
func TestHashV4_GoldenBytes_StoreEqualsAuditverify(t *testing.T) {
	prev := sha(lp(lp(lp(lp(nil, "keyorix-audit-segment"), "dep-1"), "2"), goldenRecordDigest))
	assert.Equal(t, prev, auditverify.GenesisPrevHash("dep-1", 2, goldenRecordDigest), "genesis prev_hash differs from the ADR layout")
	assert.Equal(t, goldenGenesisPrev, prev)

	v4 := int64(auditverify.HashVersionGenesis)
	seven := uint64(7)
	e := goldenRow(&v4, &seven)
	var in []byte
	in = lp(in, "keyorix-audit-v4")
	in = lp(in, prev)
	for _, f := range []string{"secret.read", "7", "", "3", "10.0.0.1", "golden", "true", "1700000000123456", "", "", "", "false", "machine"} {
		in = lp(in, f)
	}
	in = binary.BigEndian.AppendUint64(in, 9)
	in = append(in, 1)
	in = binary.BigEndian.AppendUint64(in, 7)
	in = lp(lp(in, "2"), goldenRecordDigest)
	assert.Equal(t, sha(in), auditverify.ComputeGenesisEntryHash(e, prev, 2, goldenRecordDigest), "v4 differs from the ADR layout")
	assert.Equal(t, goldenGenesisEntry, sha(in))
	// The row alone has no version 4 encoding: segment and digest are not columns.
	assert.Empty(t, auditverify.ComputeEntryHash(e, prev))
	// Every input moves the hash.
	assert.NotEqual(t, goldenGenesisEntry, auditverify.ComputeGenesisEntryHash(e, prev, 3, goldenRecordDigest))
	assert.NotEqual(t, goldenGenesisEntry, auditverify.ComputeGenesisEntryHash(e, prev, 2, strings.Repeat("cd", 32)))
	assert.NotEqual(t, goldenGenesisPrev, auditverify.GenesisPrevHash("dep-2", 2, goldenRecordDigest))
}

func canonField(b []byte, v *string) []byte {
	if v == nil {
		return append(binary.BigEndian.AppendUint64(b, 1), 0)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(1+len(*v)))
	return append(append(b, 1), *v...)
}

func s(v string) *string { return &v }

func TestCanonRowV1_GoldenBytes(t *testing.T) {
	var row []byte
	for _, f := range []*string{s("42"), s("secret.read"), s("7"), s("5"), s("3"), s("10.0.0.1"), s("golden"), s("true"),
		s("1700000000123456"), s(`{"a":1}`), s("9"), s("7"), s("true"), s("machine"), s("7"), s("req-1"), s("abc"), s("def"), s("3")} {
		row = canonField(row, f)
	}
	want := append(binary.BigEndian.AppendUint64(nil, uint64(len(row))), row...)
	assert.Equal(t, want, auditverify.CanonRowV1(canonFullRow()), "canon v1 differs from the ADR layout")
	assert.Equal(t, goldenCanonFull, sha(want))

	row = nil
	for _, f := range []*string{s("43"), nil, nil, nil, nil, s(""), s(""), nil, s("0"), s(""), nil, nil, s("false"), s(""), nil, nil, s(""), nil, nil} {
		row = canonField(row, f)
	}
	want = append(binary.BigEndian.AppendUint64(nil, uint64(len(row))), row...)
	assert.Equal(t, want, auditverify.CanonRowV1(canonNullRow()))
	assert.Equal(t, goldenCanonNulls, sha(want))

	digest := lp(nil, "keyorix-audit-rows-v1")
	digest = append(digest, auditverify.CanonRowV1(canonFullRow())...)
	digest = append(digest, auditverify.CanonRowV1(canonNullRow())...)
	assert.Equal(t, sha(digest), auditverify.RowsDigest([]*auditverify.AuditEventRow{canonFullRow(), canonNullRow()}))
	assert.Equal(t, goldenRowsDigest, sha(digest))
	// NULL and the empty string are different inputs: presence is committed.
	e := canonNullRow()
	auditverify.SetNullColumns(e, "ip_address")
	assert.NotEqual(t, auditverify.CanonRowV1(canonNullRow()), auditverify.CanonRowV1(e))
}

// A column added to audit_events fails here until canon is bumped (ADR-134 §5.1).
func TestCanonRowV1_CoversEveryColumn(t *testing.T) {
	sch, err := schema.Parse(&models.AuditEvent{}, &sync.Map{}, schema.NamingStrategy{})
	require.NoError(t, err)
	var model []string
	for _, f := range sch.Fields {
		if f.DBName != "" {
			model = append(model, f.DBName)
		}
	}
	canon := append([]string(nil), auditverify.CanonColumns...)
	sort.Strings(model)
	sort.Strings(canon)
	require.Equal(t, model, canon, "models.AuditEvent columns and canon v1 columns differ: a new column needs canon v2 (ADR-134 §5.1)")
	assert.Equal(t, 1, auditverify.CanonVersion)

	// Every column moves the bytes: change one field of the full row at a time.
	base := auditverify.CanonRowV1(canonFullRow())
	rv := reflect.TypeFor[auditverify.AuditEventRow]()
	for i := range rv.NumField() {
		f := rv.Field(i)
		if !f.IsExported() {
			continue
		}
		e := canonFullRow()
		v := reflect.ValueOf(e).Elem().Field(i)
		switch v.Kind() {
		case reflect.String:
			v.SetString(v.String() + "x")
		case reflect.Uint64:
			v.SetUint(v.Uint() + 1)
		case reflect.Bool:
			v.SetBool(!v.Bool())
		case reflect.Pointer:
			v.Set(reflect.Zero(v.Type()))
		case reflect.Struct:
			e.EventTime = e.EventTime.Add(time.Microsecond)
		default:
			t.Fatalf("field %s of kind %s is not covered by this test", f.Name, v.Kind())
		}
		assert.NotEqual(t, base, auditverify.CanonRowV1(e), "changing %s does not change the canonical bytes", f.Name)
	}
}
