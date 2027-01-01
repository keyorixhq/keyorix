package cmd

// audit_export_hostile_fuzz_test.go: FuzzAuditExportHostileServer (EAUD1) is the
// hostile-backend target (rules: internal/fuzzutil/hostile/RULES.md) for the paging
// loop of `keyorix audit export` (runAuditExport, cli/cmd/audit.go) and the decode of
// each page. The server is an in-process httptest backend whose page SEQUENCE is part
// of the fuzz input (a scenario: pages of events, a cursor behaviour per page) on top of
// the harness mutation program (status, truncation, framing, faults, JSON field ops).
//
// The decision under test is the LOCAL EFFECT: what lands on stdout (the evidence file an
// operator redirects it to) and what the command says about it. Oracles, applied only
// from what the server really delivered (hostile.Served), never from the CLI's view:
//
//	O5/event-dropped        success => one NDJSON line / one CSV row per delivered event, in order
//	O5/invalid-body-accepted success => every delivered page passes the strict wire decoder
//	O5/summary-mismatch     the "exported N event(s)" line and its caught-up/resume claim match what arrived
//	O5/output-write-error-ignored  a failed write to stdout must fail the command
//	O5/incomplete-undeclared  a failure after events were written must say the export is incomplete
//	O5/partial-row-on-failure the CSV left behind by a failure ends on a whole row
//	O5/ndjson-partial-line-on-failure the NDJSON left behind by a failure ends on a whole line, one per delivered event
//	O8/cursor-not-advancing the CLI never asks for an after_id that is not above the previous one
//	O8 (ceiling)            requests per command are bounded by the scripted page count + 1
//	O7                      no error text repeats an event field value (canary in descriptions)
//	O6                      a pristine, well-formed scenario succeeds with exact output
//
// READINGS taken (the task text and the code leave them open):
//   - A page's strict form is envelope {data:{events:[...], count, next_cursor}} with
//     events a non-null array, next_cursor null/absent/a non-negative integer
//     (server/http/handlers/openapi.yaml, /api/v1/audit/export). `count` is NOT compared
//     with len(events): the CLI ignores it and a hostile server can disagree with itself;
//     that is an open question in issue #5669, not a violation.
//   - NDJSON is a pass-through: an event must be a JSON object and must print on ONE line;
//     the schema inside it is not judged. CSV must read every event into the documented
//     columns (id uint, strings, success bool, optional uints).
//   - `--all` with a non-advancing cursor is judged by what the CLI REQUESTS (after_id
//     must strictly increase), not by whether it eventually stops: the scenario server
//     ends the feed after L+2 requests so a loop is bounded and reported, not hung.
//   - A non-`--all` run is one request; its "resume with --after-id N" line is the CLI's
//     own incomplete marker, accepted when N equals the delivered cursor.
//
// What this target does NOT verify: the request the CLI sends beyond after_id; the exit
// code number; TLS; the `count` field; Content-Type (the CLI never reads it); hang faults
// (the CLI's HTTP client has its own timeout and takes no caller context, so faults
// hang/slow-drip/partial-headers-hang are folded out); the order of ids inside a page; terminal escapes inside an event (JSON escapes
// them); real disk-full behaviour (a writer that fails after K bytes stands in for it).

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	aeToken  = "kx-hostile-ae-bearer-5d21"
	aeMaxEv  = 100 // per page, scenario-capped
	aeBigRow = 80  // events per "big" page (enough CSV bytes to cross the 4096 byte writer buffer)
)

// aePage is one scripted page of the scenario server.
type aePage struct {
	n      int // events on the page
	cursor int // cursor behaviour, see aeCursor
	evKind int // 0 normal, 1 one string-id event, 2 one pretty-printed (newlines) event, 3 one non-object
}

// aeScenario is the decoded server behaviour plus the command shape.
type aeScenario struct {
	csv, all   bool
	failWrites bool
	failAfter  int
	pages      []aePage
}

func (s aeScenario) String() string {
	return fmt.Sprintf("csv=%v all=%v failWrites=%v/%d pages=%v", s.csv, s.all, s.failWrites, s.failAfter, s.pages)
}

// wellFormed: the pristine server a correct client must export completely.
func (s aeScenario) wellFormed() bool {
	if s.failWrites {
		return false
	}
	for i, p := range s.pages {
		last := i == len(s.pages)-1
		if p.evKind != 0 || p.n == 0 || (!last && p.cursor != 0) || (last && p.cursor != 1) {
			return false
		}
	}
	return len(s.pages) > 0
}

func aeDecode(in []byte) (aeScenario, []byte) {
	at := func(i int) byte {
		if i < len(in) {
			return in[i]
		}
		return 0
	}
	f := at(0)
	s := aeScenario{csv: f&1 != 0, all: f&2 != 0}
	if f&0x1c == 0x1c {
		s.failWrites, s.failAfter = true, int(at(1))*8
	}
	np := 1 + int(f>>5)%6
	for i := range np {
		b0, b1 := at(2+2*i), at(3+2*i)
		n := int(b0) % 4
		if b0 >= 240 {
			n = aeBigRow
		}
		s.pages = append(s.pages, aePage{n: n, cursor: int(b1&0x0f) % 6, evKind: int(b1>>4) % 4})
	}
	rest := []byte(nil)
	if len(in) > 14 {
		rest = in[14:]
	}
	return s, rest
}

func aeEncode(s aeScenario) []byte {
	out := make([]byte, 14)
	if s.csv {
		out[0] |= 1
	}
	if s.all {
		out[0] |= 2
	}
	if s.failWrites {
		out[0] |= 0x1c
		out[1] = byte(s.failAfter / 8)
	}
	out[0] |= byte(len(s.pages)-1) << 5
	for i, p := range s.pages {
		b0 := byte(p.n)
		if p.n == aeBigRow {
			b0 = 240
		}
		out[2+2*i], out[3+2*i] = b0, byte(p.cursor)|byte(p.evKind)<<4
	}
	return out
}

// aeCursor: 0 advance (id of the last event, null on an empty page), 1 null,
// 2 the same constant on every page, 3 a value below the previous page's cursor
// (the previous page's ids are (idx-1)*1000+1.., so (idx-1)*1000 is below it; page 0 has no
// previous page, 1 advances there),
// 4 zero, 5 a value above the int range (max uint64).
func aeCursor(p aePage, idx int, lastID int) string {
	switch p.cursor {
	case 0:
		if p.n == 0 {
			return "null"
		}
		return strconv.Itoa(lastID)
	case 2:
		return "777"
	case 3:
		return strconv.Itoa(max(1, (idx-1)*1000))
	case 4:
		return "0"
	case 5:
		return "18446744073709551615"
	}
	return "null"
}

func aeEvent(id int, kind string) string {
	ev := fmt.Sprintf(`{"id":%d,"event_type":"secret.read","timestamp":"2026-06-01T10:00:00Z","actor":"alice","actor_type":"user","user_id":7,"project_id":3,"secret_id":null,"ip_address":"192.0.2.9","success":true,"description":"read %s","request_id":"req-%d"}`, id, hostile.Canary, id)
	switch kind {
	case "string-id":
		return strings.Replace(ev, fmt.Sprintf(`"id":%d`, id), fmt.Sprintf(`"id":"%d"`, id), 1)
	case "pretty":
		return strings.ReplaceAll(ev, `,"`, ",\n  \"")
	case "scalar":
		return "7"
	}
	return ev
}

// aeBody builds the scripted page for the n-th request.
func aeBody(s aeScenario, n int) []byte {
	l := len(s.pages)
	if n > l+2 { // cutoff: the scenario server ends the feed so a looping client is bounded
		return []byte(`{"success":true,"data":{"events":[],"count":0,"next_cursor":null}}`)
	}
	idx := min(n-1, l-1)
	p := s.pages[idx]
	var evs []string
	last := 0
	for i := range p.n {
		id := idx*1000 + i + 1
		last = id
		kind := ""
		if i == 0 {
			kind = [...]string{"", "string-id", "pretty", "scalar"}[p.evKind]
		}
		evs = append(evs, aeEvent(id, kind))
	}
	return []byte(`{"success":true,"data":{"events":[` + strings.Join(evs, ",") + `],"count":` + strconv.Itoa(p.n) + `,"next_cursor":` + aeCursor(p, idx, last) + `}}`)
}

// ── strict decoder, written from openapi.yaml ────────────────────────────────

type aeStrictPage struct {
	Data *struct {
		Events     *[]json.RawMessage `json:"events"`
		NextCursor *uint64            `json:"next_cursor"`
	} `json:"data"`
}

// aeStrictEvent is the documented event; the pointer fields tell "absent" from zero.
type aeStrictEvent struct {
	ID        *uint64 `json:"id"`
	EventType *string `json:"event_type"`
	Timestamp *string `json:"timestamp"`
	Actor     *string `json:"actor"`
	ActorType *string `json:"actor_type"`
	UserID    *uint64 `json:"user_id"`
	ProjectID *uint64 `json:"project_id"`
	SecretID  *uint64 `json:"secret_id"`
	IPAddress *string `json:"ip_address"`
	Success   *bool   `json:"success"`
	Desc      *string `json:"description"`
	RequestID *string `json:"request_id"`
}

type aePageView struct {
	events []json.RawMessage
	cursor *uint64
}

func aeStrictPageOf(b []byte) (aePageView, bool) {
	var v aeStrictPage
	if json.Unmarshal(b, &v) != nil || v.Data == nil || v.Data.Events == nil {
		return aePageView{}, false
	}
	return aePageView{events: *v.Data.Events, cursor: v.Data.NextCursor}, true
}

func aeIsObject(raw json.RawMessage) bool {
	var m map[string]json.RawMessage
	return json.Unmarshal(raw, &m) == nil && m != nil
}

func aeStrictEventOf(raw json.RawMessage) (aeStrictEvent, bool) {
	var e aeStrictEvent
	if json.Unmarshal(raw, &e) != nil || e.ID == nil || e.EventType == nil || e.Timestamp == nil || e.Success == nil {
		return e, false
	}
	return e, true
}

// ── failing writer ───────────────────────────────────────────────────────────

type aeFailWriter struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	budget int // bytes accepted before every Write fails; <0 never fails
	failed bool
}

func (w *aeFailWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.budget < 0 {
		return w.buf.Write(p)
	}
	if w.budget >= len(p) {
		w.budget -= len(p)
		return w.buf.Write(p)
	}
	n := w.budget
	w.budget = 0
	w.failed = true
	w.buf.Write(p[:n])
	return n, fmt.Errorf("no space left on device")
}

func (w *aeFailWriter) String() string { w.mu.Lock(); defer w.mu.Unlock(); return w.buf.String() }

// ── run ──────────────────────────────────────────────────────────────────────

type aeRun struct {
	h       *hostile.Harness
	sc      aeScenario
	prog    hostile.Program
	out     *aeFailWriter
	errOut  bytes.Buffer
	cmdErr  error
	mu      sync.Mutex
	afterID []string // the after_id query value of each export request, "" when absent
}

var aeSummary = regexp.MustCompile(`exported (\d+) event\(s\); (caught up|resume with --after-id (\d+))`)

func aeFold(p hostile.Program) hostile.Program {
	return hostileNoHang(p)
}

func runAuditExportHostile(t testing.TB, sc aeScenario, p hostile.Program, known []hostile.Known) *aeRun {
	r := &aeRun{sc: sc, prog: p, out: &aeFailWriter{budget: -1}}
	if sc.failWrites {
		r.out.budget = sc.failAfter
	}
	ceiling := 2 // the version-skew preamble counts as one request
	if sc.all {
		// one request per scripted page, plus one: when the last scripted page carries a
		// cursor the server repeats it, and a correct client needs that extra request to
		// learn that the cursor did not advance (the fix of #5667 stops right there).
		ceiling = len(sc.pages) + 2
	}
	ceiling, callTimeout, _ := hostileRetry429(p, ceiling, 0) // 0: the harness default
	r.h = hostile.New(hostile.Config{
		CallTimeout: callTimeout,
		Routes: []hostile.Route{{
			Name: "export", Method: "GET", Prefix: "/api/v1/",
			Pass: func(rq *http.Request) (hostile.Resp, bool) {
				if rq.URL.Path == "/api/v1/version" { // skew preamble: pristine, never mutated
					return hostile.Resp{Status: 404, CT: "application/json", Body: []byte(`{}`)}, true
				}
				return hostile.Resp{}, false
			},
			Valid: func(n int, rq *http.Request) hostile.Resp {
				if rq.URL.Path != "/api/v1/audit/export" {
					return hostile.Resp{Status: 404, CT: "application/json", Body: []byte(`{}`)}
				}
				r.mu.Lock()
				r.afterID = append(r.afterID, rq.URL.Query().Get("after_id"))
				r.mu.Unlock()
				return hostile.Resp{Status: 200, CT: "application/json", Body: aeBody(sc, n)}
			},
		}},
		Program: p, RequestCeiling: ceiling, Known: known,
		Credentials: []string{aeToken},
	})
	dir := t.TempDir()
	if tt, ok := t.(*testing.T); ok {
		tt.Setenv("HOME", dir)
		tt.Setenv("XDG_CONFIG_HOME", dir)
		tt.Setenv("APPDATA", dir)
		tt.Setenv("KEYORIX_TOKEN_FILE", "")
		tt.Setenv("KEYORIX_CA_FILE", "")
		// A 429 is repeated by the CLI transport (cli/internal/apiclient/retry.go, own tests):
		// off here, or one 429 page costs more requests than the O8 ceiling above.
		tt.Setenv(apiclient.NoRetryEnv, "1")
		tt.Setenv("KEYORIX_SERVER", r.h.URL())
		tt.Setenv("KEYORIX_TOKEN", aeToken)
	}
	oAll, oCSV, oLim, oAfter, oSince := auditExportAll, auditExportCSV, auditExportLimit, auditExportAfterID, auditExportSince
	auditExportAll, auditExportCSV, auditExportLimit, auditExportAfterID, auditExportSince = sc.all, sc.csv, 100, 0, ""
	defer func() {
		auditExportAll, auditExportCSV, auditExportLimit, auditExportAfterID, auditExportSince = oAll, oCSV, oLim, oAfter, oSince
	}()
	cmd := &cobra.Command{}
	cmd.SetOut(r.out)
	cmd.SetErr(&r.errOut)
	_ = r.h.Run("audit export", func(context.Context) error {
		r.cmdErr = runAuditExport(cmd, nil)
		return r.cmdErr
	})
	r.judge()
	return r
}

// delivered returns the pages the server really delivered, in order, and whether every
// exchange was complete and 200 (a consumed page that is not is a hole the CLI cannot see).
func (r *aeRun) delivered() (pages []aePageView, strict, whole, ambiguous bool) {
	strict, whole = true, true
	for i, s := range r.h.Served("export") {
		if s.NoResponse || r.resent429(i) {
			continue
		}
		if !s.Complete || s.Status != 200 || s.Redirect != 0 {
			whole = false
			continue
		}
		pv, ok := aeStrictPageOf(s.Seen)
		if hostile.HasDuplicateKeys(s.Seen) {
			ambiguous = true // RULES.md amendment 2: no single reading of the content
		} else if !ok {
			strict = false
		}
		pages = append(pages, pv)
	}
	return
}

// resent429 says whether export exchange i was a 429 that the CLI's transport retry
// (CLI-RETRY-429-1, cli/internal/apiclient/retry.go) answered by sending the same request again
// unchanged. A 429 is a "not now" refusal made before any work, so that exchange consumed no
// page: it is not a hole and the resend is not a stuck cursor. The shape is exact: the next
// request must ask for the same after_id, so a client that skipped on past the 429 with a
// different cursor (a page the server never delivered) is still judged. A 503 is not listed:
// the transport resends it only with a Retry-After header, which the harness never sends.
// False when the exchanges do not line up with the recorded requests.
func (r *aeRun) resent429(i int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	served := r.h.Served("export")
	if len(served) != len(r.afterID) || i < 0 || i+1 >= len(served) {
		return false
	}
	return served[i].Status == http.StatusTooManyRequests && r.afterID[i+1] == r.afterID[i]
}

func (r *aeRun) judge() {
	h := r.h
	out := r.out.String()
	pages, strict, whole, ambiguous := r.delivered()

	// O8/cursor-not-advancing: after_id must strictly increase from one ANSWERED request to
	// the next. A request the server never answered (connection closed before a response), or
	// refused with a 429 and then sent again unchanged, may be sent again with the same cursor:
	// that is a transport retry, not a stuck cursor. The exemption applies only when the
	// exchanges line up with the recorded requests.
	r.mu.Lock()
	served := r.h.Served("export")
	aligned := len(served) == len(r.afterID)
	prev, lastV, lastUnanswered := 0, 0, false
	for i, a := range r.afterID {
		v := 0
		if a != "" {
			if x, err := strconv.Atoi(a); err == nil {
				v = x
			} else {
				v = -1 << 62
			}
		}
		retry := aligned && lastUnanswered && v == lastV
		if i > 0 && v <= prev && !retry {
			h.Violate("O8/cursor-not-advancing: request %d asked after_id=%q, not above the previous %d", i+1, a, prev)
			break
		}
		// a 429 resent with the same cursor is the transport retry too (see resent429)
		resent := aligned && served[i].Status == http.StatusTooManyRequests && i+1 < len(r.afterID) && r.afterID[i+1] == a
		answered := !aligned || !(served[i].NoResponse || resent)
		if answered {
			prev = v
		}
		lastV, lastUnanswered = v, !answered
	}
	r.mu.Unlock()

	if r.out.failed && r.cmdErr == nil {
		h.Violate("O5/output-write-error-ignored: a write to stdout failed but the command reported success")
	}

	if r.cmdErr != nil {
		r.judgeFailure(out, pages, strict && !ambiguous)
		// EADDRNOTAVAIL is the host running out of ephemeral ports (macOS reaches it at a few
		// hundred execs/s after about a minute), not the CLI failing a pristine export.
		if r.prog.Pristine() && r.sc.wellFormed() && !strings.Contains(r.cmdErr.Error(), "assign requested address") {
			h.Violate("O6 LIVENESS: pristine well-formed server: the command failed: %v", r.cmdErr)
		}
		return
	}

	// ── success: everything the server delivered must be what was written ──
	if !whole {
		h.Violate("O5/incomplete: the command succeeded although a consumed page was not delivered whole with status 200")
	}
	if !strict {
		h.Violate("O5/invalid-body-accepted: the command succeeded on a page the strict decoder rejects")
	}
	var events []json.RawMessage
	for _, p := range pages {
		events = append(events, p.events...)
	}
	if ambiguous || !strict || !whole {
		return // the delivered content has no reliable reading; delivery violations are reported above
	}
	if r.out.failed {
		return // the output is knowingly short; the write-error violation above is the finding
	}
	r.judgeOutput(out, events, true)

	// stderr summary
	m := aeSummary.FindStringSubmatch(r.errOut.String())
	if m == nil {
		h.Violate("O5/summary-mismatch: no `exported N event(s)` line on stderr")
	} else {
		if n, _ := strconv.Atoi(m[1]); n != len(events) {
			h.Violate("O5/summary-mismatch: stderr says %d events, the server delivered %d", n, len(events))
		}
		var lastCur *uint64
		if len(pages) > 0 {
			lastCur = pages[len(pages)-1].cursor
		}
		switch {
		case m[2] == "caught up" && lastCur != nil:
			h.Violate("O5/summary-mismatch: stderr says caught up but the last page carried next_cursor=%d", *lastCur)
		case m[3] != "" && (lastCur == nil || strconv.FormatUint(*lastCur, 10) != m[3]):
			h.Violate("O5/summary-mismatch: stderr resume cursor %s differs from the delivered next_cursor", m[3])
		}
	}
	if r.prog.Pristine() && r.sc.wellFormed() {
		want := 0
		for _, p := range r.sc.pages {
			want += p.n
		}
		if !r.sc.all {
			want = r.sc.pages[0].n
		}
		if len(events) != want {
			h.Violate("O6 LIVENESS: pristine well-formed server: %d events delivered, want %d", len(events), want)
		}
	}
}

// judgeOutput compares stdout with the delivered events: one line / row per event.
func (r *aeRun) judgeOutput(out string, events []json.RawMessage, complete bool) {
	h := r.h
	if !r.sc.csv {
		if out == "" && len(events) == 0 {
			return
		}
		if out != "" && !strings.HasSuffix(out, "\n") {
			h.Violate("O5/event-dropped: NDJSON output does not end in a newline")
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if out == "" {
			lines = nil
		}
		for _, ev := range events {
			if !aeIsObject(ev) {
				h.Violate("O5/invalid-event-accepted: a non-object event was written into the NDJSON file")
				break
			}
		}
		if len(lines) != len(events) {
			tag := "event-dropped"
			for _, ev := range events {
				if bytes.Contains(ev, []byte("\n")) {
					tag = "ndjson-line-split"
				}
			}
			h.Violate("O5/%s: %d NDJSON line(s) for %d delivered event(s)", tag, len(lines), len(events))
			return
		}
		for i, ev := range events {
			var c bytes.Buffer
			if json.Compact(&c, ev) != nil || lines[i] != c.String() {
				h.Violate("O5/event-dropped: NDJSON line %d is not the delivered event", i+1)
				return
			}
		}
		return
	}
	cr := csv.NewReader(strings.NewReader(out))
	cr.FieldsPerRecord = -1
	rows, err := cr.ReadAll()
	if err != nil {
		if complete {
			h.Violate("O5/event-dropped: the CSV does not parse: %v", err)
		} else {
			h.Violate("O5/partial-row-on-failure: the CSV does not parse: %v", err)
		}
		return
	}
	if len(rows) == 0 {
		if complete {
			h.Violate("O5/event-dropped: CSV output has no header")
		}
		return
	}
	rows = rows[1:]
	var want []*aeStrictEvent
	bad := 0
	for _, ev := range events {
		e, ok := aeStrictEventOf(ev)
		if !ok {
			bad++
			want = append(want, nil)
			continue
		}
		want = append(want, &e)
	}
	if complete && len(rows) != len(want) {
		tag := "event-dropped"
		if bad > 0 {
			tag = "csv-row-dropped"
		}
		h.Violate("O5/%s: %d CSV row(s) for %d delivered event(s) (%d of them fail the strict decoder)", tag, len(rows), len(want), bad)
		return
	}
	for i, row := range rows {
		if i >= len(want) || len(row) != 12 || (want[i] != nil && row[0] != strconv.FormatUint(*want[i].ID, 10)) {
			if complete {
				h.Violate("O5/event-dropped: CSV row %d is not delivered event %d", i+1, i+1)
			} else {
				h.Violate("O5/partial-row-on-failure: CSV row %d (of the output left behind by a failed export) is not a whole delivered row", i+1)
			}
			return
		}
	}
	if complete && bad > 0 {
		h.Violate("O5/invalid-event-accepted: %d event(s) the strict decoder rejects were exported as CSV rows", bad)
	}
}

// judgeFailure: a failed export may have left output behind; it must be a clean prefix
// and the error must say the export is incomplete.
func (r *aeRun) judgeFailure(out string, pages []aePageView, reliable bool) {
	h := r.h
	var events []json.RawMessage
	for _, p := range pages {
		events = append(events, p.events...)
	}
	if reliable && r.out.failed {
		// The writer itself cut the output at a byte, so the last line may be short by
		// construction; everything before it must still be a clean prefix.
		out = out[:strings.LastIndex(out, "\n")+1]
	}
	if reliable {
		r.judgeResumePoint(out, events)
	}
	if !reliable {
		// the delivered events have no single reading: skip the prefix checks
	} else if r.sc.csv {
		if out != "" {
			r.judgeOutput(out, events, false)
		}
	} else if out != "" {
		// The CLI prints each NDJSON line with one Write, so only the stand-in writer
		// failing mid-Write can cut a line; that is the write-error finding, not this one.
		if !strings.HasSuffix(out, "\n") && !r.out.failed {
			h.Violate("O5/ndjson-partial-line-on-failure: the NDJSON file ends mid-line")
		}
		if n := strings.Count(out, "\n"); n > len(events) {
			tag := "ndjson-partial-line-on-failure"
			for _, ev := range events {
				if bytes.Contains(ev, []byte("\n")) {
					tag = "ndjson-line-split"
				}
			}
			h.Violate("O5/%s: %d line(s) written for %d delivered event(s)", tag, n, len(events))
		}
	}
	if len(strings.TrimSpace(r.out.String())) > 0 && !r.out.failed {
		msg := strings.ToLower(r.cmdErr.Error())
		if !strings.Contains(msg, "incomplete") && !strings.Contains(msg, "after-id") && !strings.Contains(msg, "partial") {
			h.Violate("O5/incomplete-undeclared: the export failed after writing output and the error does not say it is incomplete")
		}
	}
}

var aeResume = regexp.MustCompile(`--after-id (\d+)`)

// judgeResumePoint: resuming a failed export with --after-id C skips every event with an id
// up to C, so each delivered event with id <= C must already be whole in the output (out
// holds only whole lines). Otherwise following the instruction loses events for good.
func (r *aeRun) judgeResumePoint(out string, events []json.RawMessage) {
	m := aeResume.FindStringSubmatch(r.cmdErr.Error())
	if m == nil {
		return
	}
	c, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil || c == 0 {
		return
	}
	written := map[uint64]bool{}
	if r.sc.csv {
		cr := csv.NewReader(strings.NewReader(out))
		cr.FieldsPerRecord = -1
		rows, _ := cr.ReadAll() // a malformed file is judged by judgeOutput
		for _, row := range rows {
			if id, err := strconv.ParseUint(row[0], 10, 64); err == nil && len(row) == 12 {
				written[id] = true
			}
		}
	} else {
		for line := range strings.Lines(out) {
			if e, ok := aeStrictEventOf(json.RawMessage(line)); ok {
				written[*e.ID] = true
			}
		}
	}
	for _, ev := range events {
		if e, ok := aeStrictEventOf(ev); ok && *e.ID <= c && !written[*e.ID] {
			h := r.h
			h.Violate("O5/resume-point-past-output: the error says resume with --after-id %d, but delivered event %d is not whole in the output", c, *e.ID)
			return
		}
	}
}

func aeSeeds(f *testing.F) {
	w := func(s aeScenario, p hostile.Program) { f.Add(append(aeEncode(s), hostile.Encode(p)...)) }
	good := []aePage{{n: 2, cursor: 0}, {n: 3, cursor: 0}, {n: 1, cursor: 1}}
	for _, csvOn := range []bool{false, true} {
		for _, all := range []bool{false, true} {
			w(aeScenario{csv: csvOn, all: all, pages: good}, hostile.Program{})
		}
	}
	scen := func(csvOn bool, pg ...aePage) aeScenario { return aeScenario{csv: csvOn, all: true, pages: pg} }
	for _, csvOn := range []bool{false, true} {
		w(scen(csvOn, aePage{n: 2, cursor: 2}, aePage{n: 2, cursor: 2}), hostile.Program{}) // same cursor with events
		w(scen(csvOn, aePage{n: 2, cursor: 0}, aePage{n: 2, cursor: 3}), hostile.Program{}) // cursor goes backwards
		w(scen(csvOn, aePage{n: 0, cursor: 2}, aePage{n: 2, cursor: 1}), hostile.Program{}) // empty page with a cursor
		w(scen(csvOn, aePage{n: 2, cursor: 4}, aePage{n: 1, cursor: 1}), hostile.Program{}) // cursor 0
		w(scen(csvOn, aePage{n: 2, cursor: 5}, aePage{n: 1, cursor: 1}), hostile.Program{}) // cursor beyond int
		w(scen(csvOn, aePage{n: 3, cursor: 0, evKind: 1}, aePage{n: 1, cursor: 1}), hostile.Program{})
		w(scen(csvOn, aePage{n: 2, cursor: 0, evKind: 2}, aePage{n: 1, cursor: 1}), hostile.Program{})
		w(scen(csvOn, aePage{n: 2, cursor: 0, evKind: 3}, aePage{n: 1, cursor: 1}), hostile.Program{})
		w(scen(csvOn, aePage{n: aeBigRow, cursor: 0}, aePage{n: aeBigRow, cursor: 0}, aePage{n: 1, cursor: 1}), hostile.Program{Route: 0, Occ: 2, Status: 16}) // 500 mid-way
		w(scen(csvOn, aePage{n: aeBigRow, cursor: 0}, aePage{n: 1, cursor: 1}), hostile.Program{Occ: 2, Trunc: 14})                                            // truncated second body
		w(scen(csvOn, aePage{n: 2, cursor: 0}, aePage{n: 1, cursor: 1}), hostile.Program{Occ: 2, CT: 2})                                                       // wrong content type
		w(aeScenario{csv: csvOn, all: true, failWrites: true, failAfter: 40, pages: good}, hostile.Program{})                                                  // stdout write fails
		w(scen(csvOn, aePage{n: 2, cursor: 1}), hostile.Program{Ops: []hostile.Op{{Code: 1, A: 2}}})
		w(scen(csvOn, aePage{n: 2, cursor: 1}), hostile.Program{Ops: []hostile.Op{{Code: 1, A: 1}}})
		w(scen(csvOn, aePage{n: 2, cursor: 1}), hostile.Program{Status: 1, Ops: []hostile.Op{{Code: 6, A: 2, B: 14}}})
		w(aeScenario{csv: csvOn, all: true, failWrites: true, pages: aeOneEach}, hostile.Program{}) // the first byte fails: resume point must not pass buffered rows
	}
}

// aeOneEach: three pages of one event; with a writer that fails at once, every CSV row is
// still in the csv.Writer buffer when the cursor would advance.
var aeOneEach = []aePage{{n: 1, cursor: 0}, {n: 1, cursor: 0}, {n: 1, cursor: 1}}

func FuzzAuditExportHostileServer(f *testing.F) {
	aeSeeds(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		sc, rest := aeDecode(in)
		r := runAuditExportHostile(t, sc, aeFold(hostile.Decode(rest)), aeKnown(sc))
		defer r.h.Close()
		r.h.Finish(t.Fatalf)
	})
}

// TestAuditExportHostilePristine is the liveness control (O6) as an ordinary test, so a
// broken harness or fixture fails in `go test` without fuzzing.
func TestAuditExportHostilePristine(t *testing.T) {
	good := []aePage{{n: 2, cursor: 0}, {n: 3, cursor: 0}, {n: 1, cursor: 1}}
	for _, csvOn := range []bool{false, true} {
		for _, all := range []bool{false, true} {
			t.Run(fmt.Sprintf("csv=%v/all=%v", csvOn, all), func(t *testing.T) {
				sc := aeScenario{csv: csvOn, all: all, pages: good}
				r := runAuditExportHostile(t, sc, hostile.Program{}, nil)
				defer r.h.Close()
				if r.cmdErr != nil {
					t.Fatalf("pristine export failed: %v", r.cmdErr)
				}
				if vs := r.h.Evaluate(); len(vs) != 0 {
					t.Fatalf("pristine export reported violations: %v", vs)
				}
			})
		}
	}
}

// TestAuditExportHostile429ThenOK pins the shape of the fuzz finding behind the 429 oracle
// fix: the server refuses the first export request with a 429 and answers the retry the CLI's
// transport sends (CLI-RETRY-429-1) with a good page. That is the documented behaviour, not a
// stuck cursor (O8) and not a page the command consumed without getting it whole (O5). The
// programs are built by hand (Status 15 is 429 in the hostile status table), not decoded from
// a crash input. Each case waits about a second for the retry.
func TestAuditExportHostile429ThenOK(t *testing.T) {
	good := []aePage{{n: 2, cursor: 0}, {n: 3, cursor: 0}, {n: 1, cursor: 1}}
	for _, csvOn := range []bool{false, true} {
		for _, all := range []bool{false, true} {
			t.Run(fmt.Sprintf("csv=%v/all=%v", csvOn, all), func(t *testing.T) {
				sc := aeScenario{csv: csvOn, all: all, pages: good}
				r := runAuditExportHostile(t, sc, hostile.Program{Occ: 0, Status: hostileStatus429}, aeKnown(sc))
				defer r.h.Close()
				if r.cmdErr != nil {
					t.Fatalf("the export did not survive one 429: %v", r.cmdErr)
				}
				if srv := r.h.Served("export"); len(srv) < 2 || srv[0].Status != http.StatusTooManyRequests {
					t.Fatalf("the program did not produce a 429 first (served %+v): the test pins nothing", srv)
				}
				if vs := r.h.Evaluate(); len(vs) != 0 {
					t.Fatalf("a 429 followed by the transport retry was judged a violation: %v", vs)
				}
			})
		}
	}
}

// TestAuditExportHostile429Always: a server that refuses every request with a 429 makes the
// command give up after the transport's 3 retries (about 7s of waiting). That is a failed
// export, reported as one, and neither a hang nor an unbounded retry storm.
func TestAuditExportHostile429Always(t *testing.T) {
	sc := aeScenario{all: true, pages: []aePage{{n: 2, cursor: 0}, {n: 1, cursor: 1}}}
	r := runAuditExportHostile(t, sc, hostile.Program{Occ: 1, Status: hostileStatus429}, aeKnown(sc))
	defer r.h.Close()
	if r.cmdErr == nil {
		t.Fatal("the export succeeded although every answer was a 429")
	}
	if n := len(r.h.Served("export")); n != 4 {
		t.Fatalf("want 1 send and 3 retries, the server saw %d requests", n)
	}
	if vs := r.h.Evaluate(); len(vs) != 0 {
		t.Fatalf("a bounded 429 retry was judged a violation: %v", vs)
	}
}

// aeKnown lists the triaged, still-open findings. It is empty: the ten findings of the
// first run (#5666, #5667, #5668, #5669) were fixed and their reproducers live on as
// TestAuditExportHostileFixedFindingsStayFixed. A new class of finding is added here with a
// reproducer and an issue number, never silently.
func aeKnown(aeScenario) []hostile.Known { return nil }

// TestAuditExportHostileFixedFindingsStayFixed replays the scenario of every finding the
// first run reported, with no Known list, and requires zero violations: the former
// TestAuditExportHostileKnownFindingsReproduce, turned around once the findings were fixed.
func TestAuditExportHostileFixedFindingsStayFixed(t *testing.T) {
	two := []aePage{{n: 2, cursor: 0}, {n: 1, cursor: 1}}
	cases := []struct {
		id string
		sc aeScenario
		p  hostile.Program
	}{
		{"EAUD1-csv-row-dropped #5666", aeScenario{csv: true, all: true, pages: []aePage{{n: 3, cursor: 0, evKind: 1}, {n: 1, cursor: 1}}}, hostile.Program{}},
		{"EAUD1-cursor-not-advancing #5667", aeScenario{all: true, pages: []aePage{{n: 2, cursor: 2}, {n: 2, cursor: 2}}}, hostile.Program{}},
		{"EAUD1-cursor-overflow-negative-after-id #5667", aeScenario{all: true, pages: []aePage{{n: 2, cursor: 5}, {n: 1, cursor: 1}}}, hostile.Program{}},
		{"EAUD1-page-without-data-accepted #5668", aeScenario{all: true, pages: []aePage{{n: 2, cursor: 1}}}, hostile.Program{Ops: []hostile.Op{{Code: 1, A: 2}}}},
		{"EAUD1-write-error-ignored #5668", aeScenario{all: true, failWrites: true, failAfter: 40, pages: two}, hostile.Program{}},
		{"EAUD1-failure-not-marked-incomplete #5669", aeScenario{all: true, pages: []aePage{{n: 2, cursor: 0}, {n: 1, cursor: 1}}}, hostile.Program{Occ: 2, Status: 16}},
		{"EAUD1-csv-partial-row-on-failure #5669", aeScenario{csv: true, all: true, pages: []aePage{{n: aeBigRow, cursor: 0}, {n: aeBigRow, cursor: 0}, {n: 1, cursor: 1}}}, hostile.Program{Occ: 2, Status: 16}},
		{"EAUD1-non-object-event-in-ndjson #5669", aeScenario{all: true, pages: []aePage{{n: 2, cursor: 0, evKind: 3}, {n: 1, cursor: 1}}}, hostile.Program{}},
		{"EAUD1-ndjson-line-split #5669", aeScenario{all: true, pages: []aePage{{n: 2, cursor: 0, evKind: 2}, {n: 1, cursor: 1}}}, hostile.Program{}},
		{"EAUD1-csv-resume-past-buffered-rows #5682", aeScenario{csv: true, all: true, failWrites: true, pages: aeOneEach}, hostile.Program{}},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			r := runAuditExportHostile(t, c.sc, c.p, aeKnown(c.sc))
			defer r.h.Close()
			if vs := r.h.Evaluate(); len(vs) != 0 {
				t.Fatalf("fixed finding is back: %v", vs)
			}
		})
	}
}
