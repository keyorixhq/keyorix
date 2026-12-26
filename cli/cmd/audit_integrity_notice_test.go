package cmd

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ADR-134 D7: a response that returns audit events after a segment restart carries
// one integrity_notice. `keyorix audit logs` prints it on stderr, so a pipe of the
// table or of --json stays parseable.

const cliClosedSegmentNotice = "The audit chain was restarted after a break. Events #1–#1041 belong to closed segment 1, BROKEN at #18 (segment restart #1, 2026-12-20). Do not treat the events of a closed segment as verified."

func noticeServer(t *testing.T, withNotice bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/audit/logs" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		notice := ""
		if withNotice {
			notice = fmt.Sprintf(`,"integrity_notice":{"message":%q,"segments":[{"segment":1}]}`, cliClosedSegmentNotice)
		}
		_, _ = fmt.Fprintf(w, `{"data":{"logs":[{"id":1,"event_type":"secret.read","actor":"alice","actor_type":"user","description":"read db-pass","timestamp":"2026-01-01T00:00:00Z"}],"total":1%s}}`, notice)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runLogsWithStderr(t *testing.T, srv *httptest.Server) (stdout, stderr string) {
	t.Helper()
	setAuditCreds(t, srv)
	return runLogsWithStderrNoCreds(t)
}

func runLogsWithStderrNoCreds(t *testing.T) (stdout, stderr string) {
	t.Helper()
	auditLogLimit = 50
	auditLogEventType, auditLogUserID, auditLogProjectID, auditLogActorType, auditLogSince, auditLogUntil = "", 0, 0, "", "", ""
	var errBuf bytes.Buffer
	auditLogsCmd.SetErr(&errBuf)
	t.Cleanup(func() { auditLogsCmd.SetErr(nil) })
	stdout = captureStdout(t, func() {
		if err := runAuditLogs(auditLogsCmd, nil); err != nil {
			t.Fatalf("runAuditLogs: %v", err)
		}
	})
	return stdout, errBuf.String()
}

func TestAuditLogs_ClosedSegmentNoticeOnStderr(t *testing.T) {
	stdout, stderr := runLogsWithStderr(t, noticeServer(t, true))

	if !strings.Contains(stderr, "audit integrity notice: ") || !strings.Contains(stderr, "Events #1–#1041 belong to closed segment 1, BROKEN at #18") {
		t.Fatalf("stderr = %q, want the integrity notice", stderr)
	}
	if strings.Count(stderr, "audit integrity notice:") != 1 {
		t.Fatalf("the notice must print once, got %q", stderr)
	}
	if strings.Contains(stdout, "integrity notice") || !strings.Contains(stdout, "secret.read") {
		t.Fatalf("stdout must hold the table only: %q", stdout)
	}
}

func TestAuditLogs_NoNoticeWhenTheChainNeverRestarted(t *testing.T) {
	_, stderr := runLogsWithStderr(t, noticeServer(t, false))
	if stderr != "" {
		t.Fatalf("stderr = %q, want nothing", stderr)
	}
}

// An export of several pages prints the notice once, on stderr, and the exported
// rows on stdout stay the events alone.
func TestAuditExport_ClosedSegmentNoticeOnceOnStderr(t *testing.T) {
	page := func(cursor string, ev string) aeReply {
		return aeReply{200, fmt.Sprintf(`{"success":true,"data":{"events":[%s],"count":1,"next_cursor":%s,"integrity_notice":{"message":%q,"segments":[{"segment":1}]}}}`, ev, cursor, cliClosedSegmentNotice)}
	}
	stdout, stderr, _, err := aeExport(t, false, true, nil, page("1", aeEv(1, nil)), page("null", aeEv(1001, nil)))
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if n := strings.Count(stderr, "audit integrity notice:"); n != 1 || !strings.Contains(stderr, "closed segment 1, BROKEN at #18") {
		t.Fatalf("want the notice once on stderr, got %d in %q", n, stderr)
	}
	if strings.Contains(stdout, "integrity notice") {
		t.Fatalf("the notice must not enter the export on stdout: %q", stdout)
	}
}

// The notice is server text: a gateway echoing the Authorization header into it
// must not put the configured token on the terminal.
func TestAuditLogs_NoticeNeverPrintsTheConfiguredToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"logs":[],"total":0,"integrity_notice":{"message":"restarted; Authorization: Bearer tok-0123456789abcdefghij"}}}`)
	}))
	defer srv.Close()
	setAuditCreds(t, srv)
	t.Setenv("KEYORIX_TOKEN", "tok-0123456789abcdefghij")
	_, stderr := runLogsWithStderrNoCreds(t)
	if strings.Contains(stderr, "tok-0123456789abcdefghij") || !strings.Contains(stderr, "[redacted]") {
		t.Fatalf("stderr = %q, want the configured token redacted", stderr)
	}
}

// `keyorix audit search` returns audit events too: it prints the same notice once
// on stderr, and its table on stdout is the same with or without a notice.
func TestAuditSearch_ClosedSegmentNoticeOnStderr(t *testing.T) {
	run := func(withNotice bool) (stdout, stderr string) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/audit/search" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			notice := ""
			if withNotice {
				notice = fmt.Sprintf(`,"integrity_notice":{"message":%q,"segments":[{"segment":1}]}`, cliClosedSegmentNotice)
			}
			_, _ = fmt.Fprintf(w, `{"data":{"events":[{"id":1,"event_type":"secret.read","actor":"alice","actor_type":"user","description":"read db-pass","timestamp":"2026-01-01T00:00:00Z"}],"total":1%s}}`, notice)
		}))
		defer srv.Close()
		setAuditCreds(t, srv)
		auditSearchLimit = 100
		var errBuf bytes.Buffer
		auditSearchCmd.SetErr(&errBuf)
		defer auditSearchCmd.SetErr(nil)
		stdout = captureStdout(t, func() {
			if err := runAuditSearch(auditSearchCmd, nil); err != nil {
				t.Fatalf("runAuditSearch: %v", err)
			}
		})
		return stdout, errBuf.String()
	}

	plainOut, plainErr := run(false)
	if plainErr != "" {
		t.Fatalf("stderr = %q, want nothing when the chain never restarted", plainErr)
	}
	stdout, stderr := run(true)
	if !strings.Contains(stderr, "audit integrity notice: ") || !strings.Contains(stderr, "Events #1–#1041 belong to closed segment 1, BROKEN at #18") {
		t.Fatalf("stderr = %q, want the integrity notice", stderr)
	}
	if strings.Count(stderr, "audit integrity notice:") != 1 {
		t.Fatalf("the notice must print once, got %q", stderr)
	}
	if strings.Contains(stdout, "integrity notice") || !strings.Contains(stdout, "secret.read") {
		t.Fatalf("stdout must hold the table only: %q", stdout)
	}
	if stdout != plainOut {
		t.Fatalf("stdout changed with a notice:\nwith:    %q\nwithout: %q", stdout, plainOut)
	}
}
