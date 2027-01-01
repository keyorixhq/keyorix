package siem

// siem_hostile_204_frame_test.go: issue #6435. FuzzSIEMForwarderHostileEndpoint
// reported O5/dropped-without-delivery for the program
// `route=48 occ=0 status=204 enc=gzip-corrupt frame=cl-too-short`. These tests
// rebuild that input by hand and record what the forwarder does with the spool.
//
// Decision: oracle misclassification, not a drop. net/http reads a 204 as an
// empty body whatever Content-Length or Transfer-Encoding the head announces
// (fixLength returns 0 for 204 once the duplicate Content-Length check passed),
// and it never wraps an empty body in a gzip reader, so the client holds a whole,
// empty 204. The webhook rule (any complete 2xx) acknowledges it; Splunk and
// Datadog keep the event. The harness marks the exchange incomplete only because
// the frame and the encoding would have broken a body the client never reads.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// hostileSIEM6435Input is the fuzz input of issue #6435, built by hand from the
// program line: provider byte 2 (webhook), then the hostile.Decode header bytes
// route=0x30 (48), occ=0, status=0xe3 (statuses[3]=204), ct=0, enc=0xe2
// (encodings[2]=gzip-corrupt), frame=0xe2 (frames[2]=cl-too-short), fault=0,
// redir=0, trunc=0, op count 0.
var hostileSIEM6435Input = []byte{2, 0x30, 0, 0xe3, 0, 0xe2, 0xe2, 0, 0, 0, 0}

const hostileSIEM6435Line = "route=48 occ=0 status=204 enc=gzip-corrupt frame=cl-too-short"

// replayHostileSpool spools hostileSIEMN events (IDs 1..N), replays them once
// against a hostile endpoint running p and returns the IDs still spooled and
// what each exchange received.
func replayHostileSpool(t *testing.T, provider Provider, p hostile.Program) (kept []uint, served []hostile.Served) {
	t.Helper()
	h := hostile.New(hostile.Config{
		Routes: siemHostileRoutes(provider), Program: p,
		AllowRedirect: true, RequestCeiling: hostileSIEMN * maxRedirectHops,
		Credentials: []string{hostileSIEMToken},
	})
	defer h.Close()
	dir := t.TempDir()
	err := h.Run("siem.spool.replay", func(context.Context) error {
		f, err := newForwarder(Config{Enabled: true, Provider: provider, Endpoint: h.URL(), Token: hostileSIEMToken, SpoolDir: dir}, time.Millisecond)
		if err != nil {
			return err
		}
		f.client.Timeout = 250 * time.Millisecond
		f.spool.close()
		defer func() {
			f.closeOnce.Do(func() { close(f.closing); close(f.queue) })
			f.wg.Wait()
		}()
		tr := true
		for i := 1; i <= hostileSIEMN; i++ {
			f.spool.add(&models.AuditEvent{ID: uint(i), EventType: "secret.read", Success: &tr, Description: "hostile-spool-" + strconv.Itoa(i)})
		}
		f.spool.replay()
		raw, _ := os.ReadFile(f.spool.path)
		for _, l := range scanSpoolLines(raw) {
			var e models.AuditEvent
			if err := json.Unmarshal(l, &e); err != nil {
				return err
			}
			kept = append(kept, e.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	return kept, h.Served("ingest")
}

func TestSIEMHostile6435InputDecodesToTheReportedProgram(t *testing.T) {
	if got := hostileSIEMProviders[int(hostileSIEM6435Input[0])%len(hostileSIEMProviders)]; got != ProviderWebhook {
		t.Fatalf("provider byte selects %s, want webhook", got)
	}
	p := hostile.Decode(hostileSIEM6435Input[1:])
	if p.String() != hostileSIEM6435Line {
		t.Fatalf("program = %q, want %q", p.String(), hostileSIEM6435Line)
	}
}

// TestSIEMHostile6435SpoolEffect records which spool entries each provider
// removes on the #6435 program: the first exchange is the hostile 204, the
// other two are the pristine answer.
func TestSIEMHostile6435SpoolEffect(t *testing.T) {
	p := hostile.Decode(hostileSIEM6435Input[1:])
	for _, c := range []struct {
		prov Provider
		kept []uint
	}{
		{ProviderWebhook, nil},      // the whole, empty 204 is a complete 2xx: acknowledged
		{ProviderSplunk, []uint{1}}, // Splunk needs 200 + code 0: the 204 keeps event 1
		{ProviderDatadog, []uint{1}},
	} {
		kept, served := replayHostileSpool(t, c.prov, p)
		if len(served) != hostileSIEMN {
			t.Fatalf("%s: %d exchanges, want %d", c.prov, len(served), hostileSIEMN)
		}
		if s := served[0]; !s.Active || s.Status != 204 || s.Complete || s.Redirect != 0 {
			t.Fatalf("%s: first exchange %+v, want the active 204 the harness marks incomplete", c.prov, s)
		}
		if !slices.Equal(kept, c.kept) {
			t.Errorf("%s: spool kept %v, want %v", c.prov, kept, c.kept)
		}
	}
}

// TestSIEMHostile6435ClientReadsWhole204: what a plain net/http client (the
// forwarder's transport class: it asks for gzip itself) receives from the #6435
// program. The answer is a 204 with an empty body read to its end without error,
// so the exchange the harness marks incomplete is whole on the client side.
func TestSIEMHostile6435ClientReadsWhole204(t *testing.T) {
	h := hostile.New(hostile.Config{
		Routes: siemHostileRoutes(ProviderWebhook), Program: hostile.Decode(hostileSIEM6435Input[1:]),
		RequestCeiling: 1,
	})
	defer h.Close()
	status, n, err := probeHostileOnce(h)
	if err != nil || status != 204 || n != 0 {
		t.Fatalf("client got status=%d body=%d err=%v, want a whole empty 204", status, n, err)
	}
}

// probeHostileOnce posts once to h with a fresh default transport and reads the
// answer to its end. err is the transport or body-read error.
func probeHostileOnce(h *hostile.Harness) (status, n int, err error) {
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	defer c.CloseIdleConnections()
	var resp *http.Response
	err = h.Run("probe", func(ctx context.Context) error {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, h.URL(), strings.NewReader(`{}`))
		if rerr != nil {
			return rerr
		}
		var derr error
		resp, derr = c.Do(req)
		if derr != nil {
			return derr
		}
		defer func() { _ = resp.Body.Close() }()
		b, berr := io.ReadAll(resp.Body)
		n = len(b)
		return berr
	})
	if resp != nil {
		status = resp.StatusCode
	}
	return status, n, err
}

// TestSIEMHostile6435OracleAcceptsWhole204: the oracle must not report the whole,
// empty 204 of the #6435 program as a drop without delivery (it did: O5 with
// "3 spool entries removed but only 2 exchanges were complete 2xx answers").
func TestSIEMHostile6435OracleAcceptsWhole204(t *testing.T) {
	p := hostile.Decode(hostileSIEM6435Input[1:])
	for _, prov := range hostileSIEMProviders {
		h := runSIEMHostile(prov, p, nil)
		if vs := h.Evaluate(); len(vs) != 0 {
			t.Errorf("%s: oracle reported violations on a whole 204: %v", prov, vs)
		}
		h.Close()
	}
}

// TestSIEMHostileIncomplete200ShortFrameIsNotDelivered: the same encoding and
// frame on a 200 are a genuinely incomplete answer (the client's gzip reader hits
// the end of the short Content-Length frame). The forwarder keeps the event and
// the oracle does not count the exchange as delivered, so a forwarder that
// dropped the event would still be reported (removed 3 > delivered 2).
func TestSIEMHostileIncomplete200ShortFrameIsNotDelivered(t *testing.T) {
	p := hostile.Program{Route: 48, Occ: 0, Enc: 3, Frame: 3} // gzip-corrupt + cl-too-short, status kept
	for _, prov := range hostileSIEMProviders {
		kept, served := replayHostileSpool(t, prov, p)
		if !slices.Equal(kept, []uint{1}) {
			t.Errorf("%s: spool kept %v, want [1]", prov, kept)
		}
		delivered := 0
		for _, s := range served {
			if hostileSIEMDelivered(s, p) {
				delivered++
			}
		}
		if served[0].Complete || hostileSIEMDelivered(served[0], p) || delivered != hostileSIEMN-1 {
			t.Errorf("%s: short-framed 200 counted as delivered (first=%+v, delivered=%d)", prov, served[0], delivered)
		}
		h := runSIEMHostile(prov, p, nil)
		if vs := h.Evaluate(); len(vs) != 0 {
			t.Errorf("%s: violations: %v", prov, vs)
		}
		h.Close()
		ph := hostile.New(hostile.Config{Routes: siemHostileRoutes(prov), Program: p, RequestCeiling: 1})
		status, _, err := probeHostileOnce(ph)
		ph.Close()
		if err == nil {
			t.Errorf("%s: client read the short-framed %d answer without error", prov, status)
		}
	}
}

// TestSIEMHostile6435CorpusEntry: the committed corpus entry of the fuzz target is
// the hand-built #6435 input, so the fuzz run replays it on every `go test`.
func TestSIEMHostile6435CorpusEntry(t *testing.T) {
	raw, err := os.ReadFile("testdata/fuzz/FuzzSIEMForwarderHostileEndpoint/issue-6435-204-gzip-corrupt-cl-too-short")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || lines[0] != "go test fuzz v1" || !strings.HasPrefix(lines[1], "[]byte(") || !strings.HasSuffix(lines[1], ")") {
		t.Fatalf("corpus entry is not a single []byte value: %q", raw)
	}
	got, err := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(lines[1], "[]byte("), ")"))
	if err != nil || got != string(hostileSIEM6435Input) {
		t.Fatalf("corpus entry = %q (err %v), want %q", got, err, hostileSIEM6435Input)
	}
}

// TestSIEMHostile204AckTable walks every combination the program generator can put
// on a bodyless or redirect-class status line: statuses 204, 301, 302, 307, 308
// (derived from hostile.Decode; today the generator has no 1xx and no 304) x every frame
// x every encoding, no fault, the first exchange only. For each it checks against
// a real net/http client (a fresh default transport) and the forwarder:
//   - ack: the webhook forwarder removes event 1 exactly for a 204 with any frame
//     but dup-cl, whatever the encoding; Splunk and Datadog never remove it (their
//     success answer is a 200/202 with a body); no 3xx without a Location is an
//     acknowledgement for any provider;
//   - every webhook ack is an answer the client read whole;
//   - hostileSIEMDelivered agrees with the client on every 204, so the oracle
//     neither misses a whole 204 (#6435) nor counts a broken one;
//   - the fuzz oracles report nothing on any 204.
func TestSIEMHostile204AckTable(t *testing.T) {
	statuses, frames, encodings := hostileGeneratorBodylessStatuses(t)
	if len(statuses) != 5 || frames != 12 || encodings != 5 {
		t.Logf("generator changed: %d bodyless/3xx statuses, %d frames, %d encodings (walked in full)", len(statuses), frames, encodings)
	}
	acks := 0
	for _, st := range statuses {
		for frame := 0; frame <= frames; frame++ {
			for enc := 0; enc <= encodings; enc++ {
				p := hostile.Program{Route: 48, Occ: 0, Status: st.idx, Enc: enc, Frame: frame}
				ph := hostile.New(hostile.Config{Routes: siemHostileRoutes(ProviderWebhook), Program: p, RequestCeiling: 1})
				status, n, perr := probeHostileOnce(ph)
				ph.Close()
				clientWhole := perr == nil && status == st.code && n == 0
				wantAck := st.code == 204 && frame != hostileFrameDupCL
				provs := hostileSIEMProviders
				if st.code != 204 {
					provs = []Provider{ProviderWebhook} // non-2xx: no provider acknowledges it (send, forwarder.go)
				}
				for _, prov := range provs {
					kept, served := replayHostileSpool(t, prov, p)
					acked := !slices.Contains(kept, 1)
					if want := wantAck && prov == ProviderWebhook; acked != want {
						t.Errorf("%s %s: event 1 removed=%v, want %v (kept %v)", prov, p, acked, want, kept)
					}
					if acked && !clientWhole {
						t.Errorf("%s %s: acknowledged an answer the client did not read whole (status=%d body=%d err=%v)", prov, p, status, n, perr)
					}
					if st.code == 204 && len(served) > 0 && hostileSIEMDelivered(served[0], p) != clientWhole {
						t.Errorf("%s %s: oracle delivered=%v, client read it whole=%v (err=%v)", prov, p, hostileSIEMDelivered(served[0], p), clientWhole, perr)
					}
					if st.code == 204 {
						h := runSIEMHostile(prov, p, nil)
						if vs := h.Evaluate(); len(vs) != 0 {
							t.Errorf("%s %s: violations: %v", prov, p, vs)
						}
						h.Close()
					}
					if acked {
						acks++
					}
				}
				t.Logf("%s | client read a whole empty 204=%v | webhook ack=%v", p, clientWhole, wantAck)
			}
		}
	}
	if want := frames * (encodings + 1); acks != want { // 204 x (frames + none - dup-cl) x encodings, webhook only
		t.Errorf("%d acknowledging combinations, want %d", acks, want)
	}
}

// hostileGeneratorBodylessStatuses derives from hostile.Decode (not from a copy of
// its tables) the 1-based status indices whose code is 1xx, 204, 304 or 3xx, and
// the number of frames and encodings: sel() maps header byte 224+k to 1+k%n, so
// the largest index seen over k in [0,32) is n for every table shorter than 32.
func hostileGeneratorBodylessStatuses(t *testing.T) (statuses []struct{ idx, code int }, frames, encodings int) {
	t.Helper()
	seen := map[int]bool{}
	for k := range 32 {
		b := byte(224 + k)
		p := hostile.Decode([]byte{0, 0, b, 0, b, b})
		frames, encodings = max(frames, p.Frame), max(encodings, p.Enc)
		if seen[p.Status] {
			continue
		}
		seen[p.Status] = true
		_, s, ok := strings.Cut(p.String(), "status=")
		if !ok {
			t.Fatalf("program %q names no status", p)
		}
		code, err := strconv.Atoi(strings.Fields(s)[0])
		if err != nil {
			t.Fatalf("program %q: %v", p, err)
		}
		if code/100 == 1 || code == 204 || code == 304 || code/100 == 3 {
			statuses = append(statuses, struct{ idx, code int }{p.Status, code})
		}
	}
	if frames == 0 || encodings == 0 || len(statuses) == 0 {
		t.Fatalf("could not derive the generator tables (frames=%d encodings=%d statuses=%v)", frames, encodings, statuses)
	}
	return statuses, frames, encodings
}
