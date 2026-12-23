package hostile

// plan_verdict_test.go: the plan's delivery verdict (Served.Complete / Served.Seen) must describe
// what writeRaw really puts on the wire, as a plain net/http client reads it. Each case drives the
// real server and compares the client's reading with the record.

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"testing"
	"time"
)

func planBody() []byte { return []byte(`{"value":"` + toyValue + `","next":""}`) }

func frameIdx(name string) int { return 1 + slices.Index(frames, name) }

// TestSlowDripPlanFollowsTheWrittenFraming (#5608): slow-drip writes a well-framed
// Content-Length answer whatever Frame says, so the record must be a whole delivery.
func TestSlowDripPlanFollowsTheWrittenFraming(t *testing.T) {
	valid := Resp{Status: 200, CT: "application/json", Body: planBody()}
	drip := 1 + slices.Index(faults, "slow-drip")
	for _, fr := range frames {
		t.Run(fr, func(t *testing.T) {
			pl := buildPlan(valid, Program{Occ: 1, Frame: frameIdx(fr), Fault: drip}, true, "", "", false, nil)
			if !pl.complete || !bytes.Equal(pl.seen, valid.Body) || pl.frame != "" {
				t.Fatalf("slow-drip + %s: complete=%v frame=%q seen=%q; want a complete, unframed delivery of the body", fr, pl.complete, pl.frame, pl.seen)
			}
		})
	}
	// a fault that does not rewrite the framing keeps the frame verdict
	pl := buildPlan(valid, Program{Occ: 1, Frame: frameIdx("chunk-bad-size")}, true, "", "", false, nil)
	if pl.complete || pl.seen != nil {
		t.Fatalf("chunk-bad-size without slow-drip must stay incomplete, got complete=%v seen=%q", pl.complete, pl.seen)
	}
}

// TestSlowDripWithBadFrameDeliversWhole drives the same pair end to end: the client
// reads the whole body with no error, exactly as the record says.
func TestSlowDripWithBadFrameDeliversWhole(t *testing.T) {
	p := Program{Occ: 1, Frame: frameIdx("chunk-bad-size"), Fault: 1 + slices.Index(faults, "slow-drip")}
	h := New(Config{Routes: toyRoutes(), Program: p, CallTimeout: 10 * time.Second})
	defer h.Close()
	got, _, err := fetch(context.Background(), &http.Client{Timeout: 10 * time.Second, CheckRedirect: refuse}, h.URL()+"/secret", 1<<20)
	recs := h.Served("secret")
	if len(recs) != 1 {
		t.Fatalf("served %+v", recs)
	}
	if err != nil || !recs[0].Complete || !bytes.Equal(got, recs[0].Seen) {
		t.Fatalf("client err=%v body=%q; record complete=%v seen=%q", err, got, recs[0].Complete, recs[0].Seen)
	}
}
