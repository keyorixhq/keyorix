package cmd

// audit_export_complete_or_fail_test.go: regression tests for `keyorix audit export`
// completeness (issues #5666, #5667, #5668, #5669). An export is either complete or the
// command fails and says it is incomplete and where to resume. Each test names the Known
// entry of FuzzAuditExportHostileServer it replaces.
//
// NOT verified here: the request parameters other than after_id, the exit code of a
// transport failure, real disk-full behaviour (a writer that fails after K bytes stands in).

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
)

const aeCanary = "CANARY-5e7a-do-not-echo"

func aeEv(id int, mod func(string) string) string {
	ev := fmt.Sprintf(`{"id":%d,"event_type":"secret.read","timestamp":"2026-06-01T10:00:00Z","actor":"alice","actor_type":"user","user_id":7,"project_id":3,"secret_id":null,"ip_address":"192.0.2.9","success":true,"description":"read %s","request_id":"req-%d"}`, id, aeCanary, id)
	if mod != nil {
		ev = mod(ev)
	}
	return ev
}

func aePageJSON(cursor string, events ...string) string {
	return `{"success":true,"data":{"events":[` + strings.Join(events, ",") + `],"count":` + fmt.Sprint(len(events)) + `,"next_cursor":` + cursor + `}}`
}

type aeReply struct {
	status int
	body   string
}

// aeExport runs runAuditExport against a server answering the export route with the
// scripted replies in order (then an empty page with a null cursor, so a looping client is bounded). It returns stdout, stderr, the error
// and the after_id query value of every export request.
func aeExport(t *testing.T, csvOn, all bool, w io.Writer, replies ...aeReply) (stdout, stderr string, afterIDs []string, err error) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, rq *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		if rq.URL.Path != "/api/v1/audit/export" {
			rw.WriteHeader(404)
			_, _ = rw.Write([]byte(`{}`))
			return
		}
		mu.Lock()
		afterIDs = append(afterIDs, rq.URL.Query().Get("after_id"))
		rep := aeReply{200, aePageJSON("null")} // feed ends: bounds a looping client
		if n < len(replies) {
			rep = replies[n]
		}
		n++
		mu.Unlock()
		rw.WriteHeader(rep.status)
		_, _ = rw.Write([]byte(rep.body))
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("KEYORIX_TOKEN_FILE", "")
	t.Setenv("KEYORIX_CA_FILE", "")
	t.Setenv("KEYORIX_SERVER", srv.URL)
	t.Setenv("KEYORIX_TOKEN", "kx-test-token-export")
	oAll, oCSV, oLim, oAfter, oSince := auditExportAll, auditExportCSV, auditExportLimit, auditExportAfterID, auditExportSince
	auditExportAll, auditExportCSV, auditExportLimit, auditExportAfterID, auditExportSince = all, csvOn, 100, 0, ""
	defer func() {
		auditExportAll, auditExportCSV, auditExportLimit, auditExportAfterID, auditExportSince = oAll, oCSV, oLim, oAfter, oSince
	}()
	var out bytes.Buffer
	var errb bytes.Buffer
	cmd := &cobra.Command{}
	if w == nil {
		w = &out
	}
	cmd.SetOut(w)
	cmd.SetErr(&errb)
	err = runAuditExport(cmd, nil)
	return out.String(), errb.String(), afterIDs, err
}

func aeWantIncomplete(t *testing.T, err error, resume string) {
	t.Helper()
	if err == nil {
		t.Fatal("export succeeded, want an error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "incomplete") || !strings.Contains(msg, "--after-id "+resume) {
		t.Fatalf("error does not say incomplete / resume with --after-id %s: %q", resume, msg)
	}
	if strings.Contains(msg, aeCanary) {
		t.Fatalf("error repeats an event field value: %q", msg)
	}
}

// Known EAUD1-csv-row-dropped (#5666).
func TestAuditExportCSVUndecodableEventFails(t *testing.T) {
	bad := aeEv(1002, func(s string) string { return strings.Replace(s, `"id":1002`, `"id":"1002"`, 1) })
	out, _, _, err := aeExport(t, true, true, nil,
		aeReply{200, aePageJSON("1", aeEv(1, nil))},
		aeReply{200, aePageJSON("null", aeEv(1001, nil), bad, aeEv(1003, nil))})
	if err == nil {
		t.Fatalf("CSV export skipped an undecodable event silently; output:\n%s", out)
	}
	msg := err.Error()
	if !strings.Contains(msg, "incomplete") || !strings.Contains(msg, "event 3") || strings.Contains(msg, aeCanary) || strings.Contains(msg, "1002") {
		t.Fatalf("error must name the event index (3), say incomplete, repeat no field value: %q", msg)
	}
}

// Known EAUD1-cursor-not-advancing (+ -retries) (#5667).
func TestAuditExportAllCursorMustAdvance(t *testing.T) {
	for _, tc := range []struct{ name, cursor string }{{"same", "777"}, {"backwards", "5"}, {"zero", "0"}} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ids, err := aeExport(t, false, true, nil,
				aeReply{200, aePageJSON("777", aeEv(1, nil))},
				aeReply{200, aePageJSON(tc.cursor, aeEv(2, nil))},
				aeReply{200, aePageJSON(tc.cursor, aeEv(3, nil))},
				aeReply{200, aePageJSON(tc.cursor, aeEv(4, nil))})
			aeWantIncomplete(t, err, "777")
			if !strings.Contains(err.Error(), "did not advance") {
				t.Fatalf("error does not say the cursor did not advance: %q", err)
			}
			if len(ids) != 2 {
				t.Fatalf("a non-advancing cursor must stop the loop: %d requests (%v)", len(ids), ids)
			}
		})
	}
}

// Known EAUD1-cursor-overflow-negative-after-id (#5667).
func TestAuditExportAllCursorAboveIntRangeIsError(t *testing.T) {
	_, _, ids, err := aeExport(t, false, true, nil,
		aeReply{200, aePageJSON("18446744073709551615", aeEv(1, nil))},
		aeReply{200, aePageJSON("null", aeEv(2, nil))})
	aeWantIncomplete(t, err, "0")
	if len(ids) != 1 {
		t.Fatalf("request after an out-of-range cursor: after_id values %v", ids)
	}
	for _, id := range ids {
		if strings.HasPrefix(id, "-") {
			t.Fatalf("negative after_id sent: %v", ids)
		}
	}
}

// Known EAUD1-page-without-data-accepted (#5668).
func TestAuditExportRequiresEventsArray(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"no-data", `{"success":true}`},
		{"data-null", `{"success":true,"data":null}`},
		{"no-events", `{"success":true,"data":{"count":0,"next_cursor":null}}`},
		{"events-null", `{"success":true,"data":{"events":null,"count":0,"next_cursor":null}}`},
	} {
		for _, csvOn := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/csv=%v", tc.name, csvOn), func(t *testing.T) {
				_, errOut, _, err := aeExport(t, csvOn, false, nil, aeReply{200, tc.body})
				if err == nil {
					t.Fatalf("a 200 without data.events was accepted as an empty export; stderr %q", errOut)
				}
			})
		}
	}
	// control: an empty but present array is a valid, empty export.
	_, errOut, _, err := aeExport(t, false, false, nil, aeReply{200, aePageJSON("null")})
	if err != nil || !strings.Contains(errOut, "exported 0 event(s); caught up") {
		t.Fatalf("empty events array must be an empty export: err=%v stderr=%q", err, errOut)
	}
}

// aeBudgetWriter fails every write after budget bytes.
type aeBudgetWriter struct {
	buf    bytes.Buffer
	budget int
}

func (w *aeBudgetWriter) Write(p []byte) (int, error) {
	if w.budget >= len(p) {
		w.budget -= len(p)
		return w.buf.Write(p)
	}
	n := w.budget
	w.budget = 0
	w.buf.Write(p[:n])
	return n, fmt.Errorf("no space left on device")
}

// Known EAUD1-write-error-ignored (#5668).
func TestAuditExportWriteErrorFails(t *testing.T) {
	for _, csvOn := range []bool{false, true} {
		t.Run(fmt.Sprintf("csv=%v", csvOn), func(t *testing.T) {
			w := &aeBudgetWriter{budget: 40}
			_, _, _, err := aeExport(t, csvOn, true, w,
				aeReply{200, aePageJSON("1001", aeEv(1, nil), aeEv(2, nil))},
				aeReply{200, aePageJSON("null", aeEv(1001, nil))})
			if err == nil {
				t.Fatal("a failed write to stdout was reported as success")
			}
			if !strings.Contains(err.Error(), "incomplete") || !strings.Contains(err.Error(), "no space left") {
				t.Fatalf("write error must carry the cause and the incomplete note: %q", err)
			}
		})
	}
}

// Known EAUD1-failure-not-marked-incomplete (#5669).
func TestAuditExportMidwayFailureSaysIncomplete(t *testing.T) {
	for _, csvOn := range []bool{false, true} {
		t.Run(fmt.Sprintf("csv=%v", csvOn), func(t *testing.T) {
			_, _, _, err := aeExport(t, csvOn, true, nil,
				aeReply{200, aePageJSON("1002", aeEv(1001, nil), aeEv(1002, nil))},
				aeReply{500, `{"error":"internal","message":"boom"}`})
			aeWantIncomplete(t, err, "1002")
			if !strings.Contains(err.Error(), "after 2 event(s)") || !strings.Contains(err.Error(), "boom") {
				t.Fatalf("want the count and the original cause in %q", err)
			}
			if got := exitCodeOf(err); got != exitFailure {
				t.Fatalf("exit code of a 500 must survive the incomplete note: %d", got)
			}
		})
	}
	// nothing written yet: no incomplete note, the plain error.
	_, _, _, err := aeExport(t, true, true, nil, aeReply{500, `{"error":"internal","message":"boom"}`})
	if err == nil || strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("a failure before any output needs no incomplete note: %v", err)
	}
}

// Known EAUD1-csv-partial-row-on-failure (#5669): rows written before the failure are
// whole and in the output (not stranded in the CSV buffer).
func TestAuditExportCSVFailureFlushesWholeRows(t *testing.T) {
	var evs []string
	for i := 1; i <= 60; i++ {
		evs = append(evs, aeEv(i, nil))
	}
	out, _, _, err := aeExport(t, true, true, nil,
		aeReply{200, aePageJSON("60", evs...)},
		aeReply{500, `{"error":"internal","message":"boom"}`})
	aeWantIncomplete(t, err, "60")
	rows, rerr := csv.NewReader(strings.NewReader(out)).ReadAll()
	if rerr != nil || len(rows) != 61 {
		t.Fatalf("want header + 60 whole rows flushed before the error, got %d rows, err %v", len(rows), rerr)
	}
}

// aeWantResume returns C from "--after-id C" in err.
func aeWantResume(t *testing.T, err error) uint64 {
	t.Helper()
	m := regexp.MustCompile(`--after-id (\d+)`).FindStringSubmatch(fmt.Sprint(err))
	if m == nil {
		t.Fatalf("error names no resume point: %v", err)
	}
	c, _ := strconv.ParseUint(m[1], 10, 64)
	return c
}

// The CSV resume point covers only rows that reached the writer: a failure while rows are
// still in the csv.Writer buffer must not move --after-id (or the count) past them.
func TestAuditExportCSVResumePointCoversWrittenRows(t *testing.T) {
	t.Run("first byte fails", func(t *testing.T) {
		w := &aeBudgetWriter{budget: 0}
		_, _, _, err := aeExport(t, true, true, w,
			aeReply{200, aePageJSON("1", aeEv(1, nil))},
			aeReply{200, aePageJSON("2", aeEv(2, nil))})
		aeWantIncomplete(t, err, "0")
		if !strings.Contains(err.Error(), "after 0 event(s)") {
			t.Fatalf("no event reached stdout, the count must say so: %q", err)
		}
	})
	t.Run("buffer flush fails mid page", func(t *testing.T) {
		var p1, p2 []string
		for i := 1; i <= 10; i++ {
			p1 = append(p1, aeEv(i, nil))
		}
		for i := 11; i <= 60; i++ {
			p2 = append(p2, aeEv(i, nil))
		}
		w := &aeBudgetWriter{budget: 4096 + 100}
		_, _, _, err := aeExport(t, true, true, w,
			aeReply{200, aePageJSON("10", p1...)},
			aeReply{200, aePageJSON("60", p2...)})
		c := aeWantResume(t, err)
		out := w.buf.String()
		for id := 1; uint64(id) <= c; id++ {
			if !strings.Contains(out, fmt.Sprintf("\n%d,2026", id)) || !strings.Contains(out, fmt.Sprintf(",req-%d\n", id)) {
				t.Fatalf("resume with --after-id %d skips row %d, which is not whole in stdout: %q", c, id, err)
			}
		}
		aeWantIncomplete(t, err, "10")
		if !strings.Contains(err.Error(), "after 10 event(s)") {
			t.Fatalf("the count must be the rows that reached stdout (10): %q", err)
		}
	})
}

// Known EAUD1-non-object-event-in-ndjson, EAUD1-ndjson-line-split (#5669).
func TestAuditExportNDJSONOneCompactObjectPerLine(t *testing.T) {
	pretty := aeEv(2, func(s string) string { return strings.ReplaceAll(s, `,"`, ",\n  \"") })
	out, _, _, err := aeExport(t, false, false, nil, aeReply{200, aePageJSON("null", aeEv(1, nil), pretty)})
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n"); len(lines) != 2 || lines[1] != aeEv(2, nil) {
		t.Fatalf("a pretty-printed event must be one compact line: %q", out)
	}
	for _, scalar := range []string{`7`, `null`, `"x"`, `[1]`} {
		out, _, _, err := aeExport(t, false, false, nil, aeReply{200, aePageJSON("null", aeEv(1, nil), scalar)})
		if err == nil || !strings.Contains(err.Error(), "event 2") || !strings.Contains(err.Error(), "incomplete") {
			t.Fatalf("non-object event %s must fail naming event 2: %v", scalar, err)
		}
		if out != aeEv(1, nil)+"\n" {
			t.Fatalf("event 1 must still be written before the failure: %q", out)
		}
	}
}

// A CSV event that is not a JSON object with an id (null, {} or a scalar) is refused like
// in NDJSON, never written as a made-up row of empty columns.
func TestAuditExportCSVRejectsNonEvent(t *testing.T) {
	header := "id,event_time,event_type,actor,actor_type,user_id,project_id,secret_id,ip_address,success,description,request_id\n"
	row1 := fmt.Sprintf("1,2026-06-01T10:00:00Z,secret.read,alice,user,7,3,,192.0.2.9,true,read %s,req-1\n", aeCanary)
	for _, bad := range []string{`null`, `{}`, `7`, `"x"`, `[1]`} {
		out, _, _, err := aeExport(t, true, false, nil, aeReply{200, aePageJSON("null", aeEv(1, nil), bad)})
		if err == nil || !strings.Contains(err.Error(), "event 2") || !strings.Contains(err.Error(), "incomplete") {
			t.Fatalf("non-event %s must fail naming event 2: %v (output %q)", bad, err, out)
		}
		if out != header+row1 {
			t.Fatalf("only event 1 may be written before the failure of %s: %q", bad, out)
		}
	}
}

// A CSV event that lacks event_type, timestamp or success (absent or null) is refused after
// the usual flush-and-incomplete handling: an empty column or a made-up "false" success would
// pass for audit evidence. The real server always sends all three, so a present-but-empty
// event_type is still exported. NDJSON stays a pass-through of the server's object.
func TestAuditExportCSVRejectsEventMissingRequiredField(t *testing.T) {
	header := "id,event_time,event_type,actor,actor_type,user_id,project_id,secret_id,ip_address,success,description,request_id\n"
	row1 := fmt.Sprintf("1,2026-06-01T10:00:00Z,secret.read,alice,user,7,3,,192.0.2.9,true,read %s,req-1\n", aeCanary)
	drop := func(field string) func(string) string {
		return func(s string) string {
			return regexp.MustCompile(`"`+field+`":("[^"]*"|true|false),`).ReplaceAllString(s, "")
		}
	}
	nullify := func(field string) func(string) string {
		return func(s string) string {
			return regexp.MustCompile(`"`+field+`":("[^"]*"|true|false),`).ReplaceAllString(s, `"`+field+`":null,`)
		}
	}
	for _, field := range []string{"event_type", "timestamp", "success"} {
		for name, mod := range map[string]func(string) string{"absent": drop(field), "null": nullify(field)} {
			bad := aeEv(2, mod)
			if (name == "absent" && strings.Contains(bad, `"`+field+`"`)) || (name == "null" && !strings.Contains(bad, `"`+field+`":null`)) {
				t.Fatalf("test setup: %s %s not produced in %s", field, name, bad)
			}
			out, _, _, err := aeExport(t, true, false, nil, aeReply{200, aePageJSON("null", aeEv(1, nil), bad)})
			if err == nil || !strings.Contains(err.Error(), "event 2") || !strings.Contains(err.Error(), "incomplete") || strings.Contains(err.Error(), aeCanary) {
				t.Fatalf("%s %s must fail naming event 2 without field values: %v (output %q)", field, name, err, out)
			}
			if out != header+row1 {
				t.Fatalf("only event 1 may be written before the failure of %s %s: %q", field, name, out)
			}
			// NDJSON is a deliberate pass-through: the same event is relayed unchanged.
			nd, _, _, err := aeExport(t, false, false, nil, aeReply{200, aePageJSON("null", bad)})
			if err != nil || nd != bad+"\n" {
				t.Fatalf("NDJSON must relay %s %s unchanged: err=%v out=%q", field, name, err, nd)
			}
		}
	}
	empty := aeEv(1, func(s string) string { return strings.Replace(s, `"event_type":"secret.read"`, `"event_type":""`, 1) })
	out, _, _, err := aeExport(t, true, false, nil, aeReply{200, aePageJSON("null", empty)})
	if err != nil || !strings.Contains(out, "1,2026-06-01T10:00:00Z,,alice,") {
		t.Fatalf("present-but-empty event_type must still export: err=%v out=%q", err, out)
	}
}

// Success path byte for byte (pre-fix output): a correct export is unchanged.
func TestAuditExportGoldenOutput(t *testing.T) {
	replies := []aeReply{
		{200, aePageJSON("2", aeEv(1, nil), aeEv(2, nil))},
		{200, aePageJSON("null", aeEv(3, nil))},
	}
	wantND := aeEv(1, nil) + "\n" + aeEv(2, nil) + "\n" + aeEv(3, nil) + "\n"
	out, errOut, _, err := aeExport(t, false, true, nil, replies...)
	if err != nil || out != wantND || errOut != "exported 3 event(s); caught up\n" {
		t.Fatalf("ndjson golden: err=%v out=%q stderr=%q", err, out, errOut)
	}
	row := func(id int) string {
		return fmt.Sprintf("%d,2026-06-01T10:00:00Z,secret.read,alice,user,7,3,,192.0.2.9,true,read %s,req-%d\n", id, aeCanary, id)
	}
	wantCSV := "id,event_time,event_type,actor,actor_type,user_id,project_id,secret_id,ip_address,success,description,request_id\n" + row(1) + row(2) + row(3)
	out, errOut, _, err = aeExport(t, true, true, nil, replies...)
	if err != nil || out != wantCSV || errOut != "exported 3 event(s); caught up\n" {
		t.Fatalf("csv golden: err=%v out=%q stderr=%q", err, out, errOut)
	}
	// non --all: one page, resume line.
	_, errOut, _, err = aeExport(t, false, false, nil, aeReply{200, aePageJSON("2", aeEv(1, nil), aeEv(2, nil))})
	if err != nil || errOut != "exported 2 event(s); resume with --after-id 2\n" {
		t.Fatalf("single-page golden: err=%v stderr=%q", err, errOut)
	}
	// empty CSV export still writes the header.
	out, _, _, err = aeExport(t, true, false, nil, aeReply{200, aePageJSON("null")})
	if err != nil || !strings.HasPrefix(out, "id,event_time,") || strings.Count(out, "\n") != 1 {
		t.Fatalf("empty csv golden: err=%v out=%q", err, out)
	}
}
