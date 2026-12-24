package handlers

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const noticeKid = "v1"

// sealRestartRecord signs a v3 restart record under the test checkpoint key the
// way the seal row does (this release cannot write one: the restart only plans).
func sealRestartRecord(t *testing.T, key []byte, rec map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(rec)
	require.NoError(t, err)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("auditseal-v1\x00" + noticeKid + "\x00"))
	m.Write(payload)
	return strings.Join([]string{"aseal-v1", base64.RawURLEncoding.EncodeToString(payload), noticeKid, hex.EncodeToString(m.Sum(nil))}, "\x1f")
}

// restartedChainFixture is an export fixture whose seal row holds one authenticated
// restart record closing segment 1 (events #1–#1041, first break #18).
func restartedChainFixture(t *testing.T) *exportFixture {
	t.Helper()
	f := newExportFixture(t)
	key := bytes.Repeat([]byte{0x7}, 32)
	f.core.SetAuditCheckpointKey(key, noticeKid)
	line := sealRestartRecord(t, key, map[string]any{
		"v": 3, "seq": 1, "kind": "restart", "segment": 2, "at": "2026-12-20T10:00:00Z",
		"closed": map[string]any{
			"from": map[string]any{"id": 1}, "tail": map[string]any{"id": 1041},
			"breaks": []map[string]any{{"id": 18, "kind": "hash_mismatch"}}, "break_count": 1,
		},
	})
	require.NoError(t, f.db.Exec("INSERT INTO system_metadata (key, value) VALUES (?, ?)", "audit_seals", line).Error)
	return f
}

const closedSegmentSentence = "Events #1–#1041 belong to closed segment 1, BROKEN at #18"

func noticeOf(t *testing.T, body []byte) string {
	t.Helper()
	var resp struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &resp), string(body))
	raw, ok := resp.Data["integrity_notice"]
	if !ok {
		return ""
	}
	var n struct {
		Message  string            `json:"message"`
		Segments []json.RawMessage `json:"segments"`
	}
	require.NoError(t, json.Unmarshal(raw, &n))
	assert.NotEmpty(t, n.Segments)
	return n.Message
}

func TestAuditList_ClosedSegmentNotice(t *testing.T) {
	f := restartedChainFixture(t)
	h := NewAuditHandler(f.core)

	w := httptest.NewRecorder()
	h.GetAuditLogs(w, withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs", nil)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, noticeOf(t, w.Body.Bytes()), closedSegmentSentence)

	w = httptest.NewRecorder()
	h.SearchAuditLogs(w, withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/search", nil)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, noticeOf(t, w.Body.Bytes()), closedSegmentSentence, "the search response carries the same notice")
}

func TestAuditList_NoNoticeOnAChainNeverRestarted(t *testing.T) {
	f := newExportFixture(t)
	h := NewAuditHandler(f.core)

	w := httptest.NewRecorder()
	h.GetAuditLogs(w, withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs", nil)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Empty(t, noticeOf(t, w.Body.Bytes()))
	assert.NotContains(t, w.Body.String(), "integrity_notice")
}

func TestAuditExport_ClosedSegmentNotice(t *testing.T) {
	f := restartedChainFixture(t)
	h := NewAuditHandler(f.core)

	w := httptest.NewRecorder()
	h.ExportAuditLogs(w, withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/export", nil)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, noticeOf(t, w.Body.Bytes()), closedSegmentSentence)

	w = httptest.NewRecorder()
	h.ExportAuditLogsCSV(w, withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/export.csv", nil)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	first, _, _ := strings.Cut(w.Body.String(), "\n")
	assert.True(t, strings.HasPrefix(first, "# "), "the CSV opens with the notice as a comment line, got %q", first)
	assert.Contains(t, first, closedSegmentSentence)
}

func TestAuditExport_CSVHasNoNoticeLineOnAChainNeverRestarted(t *testing.T) {
	f := newExportFixture(t)
	h := NewAuditHandler(f.core)
	w := httptest.NewRecorder()
	h.ExportAuditLogsCSV(w, withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/export.csv", nil)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, strings.HasPrefix(w.Body.String(), "#"), w.Body.String())
}

// A seal row that cannot be read is an error on every surface that returns audit
// events, never a response without the notice.
func TestAuditList_UnreadableSealRowIsAnErrorNotASilentOmission(t *testing.T) {
	f := newExportFixture(t)
	require.NoError(t, f.db.Exec("DROP TABLE system_metadata").Error)
	h := NewAuditHandler(f.core)

	for name, serve := range map[string]http.HandlerFunc{
		"logs": h.GetAuditLogs, "search": h.SearchAuditLogs, "export": h.ExportAuditLogs, "export.csv": h.ExportAuditLogsCSV,
	} {
		w := httptest.NewRecorder()
		serve(w, withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/"+name, nil)))
		assert.Equal(t, http.StatusInternalServerError, w.Code, "%s: %s", name, w.Body.String())
	}
}
