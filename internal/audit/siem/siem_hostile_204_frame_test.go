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
