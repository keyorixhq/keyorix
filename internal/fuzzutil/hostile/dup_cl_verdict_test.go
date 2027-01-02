package hostile

// dup_cl_verdict_test.go: the dup-cl frame (two conflicting Content-Length headers) is rejected by
// net/http on every status and encoding label, so the plan must never record it as a delivery.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"
)

// TestDupCLIsNeverACompleteDelivery serves dup-cl with identity, gzip and br labels (and a
// bodiless and an error status) and compares the plan and the record with what a plain
// net/http client reads: an error, no body.
func TestDupCLIsNeverACompleteDelivery(t *testing.T) {
	valid := Resp{Status: 200, CT: "application/json", Body: planBody()}
	encs := []struct {
		name string
		enc  int
	}{
		{"identity", 0},
		{"gzip", 1 + slices.Index(encodings, "gzip")},
		{"br", 1 + slices.Index(encodings, "br-label")},
	}
	for _, e := range encs {
		for _, st := range []int{200, 204, 500} {
			t.Run(fmt.Sprintf("%s/%d", e.name, st), func(t *testing.T) {
				p := Program{Occ: 1, Frame: frameIdx("dup-cl"), Enc: e.enc, Status: 1 + slices.Index(statuses, st)}
				pl := buildPlan(valid, p, true, "", "", false, nil)
				if pl.complete || pl.seen != nil || pl.frame != "dup-cl" {
					t.Fatalf("plan complete=%v seen=%q frame=%q; want an incomplete dup-cl with no seen body", pl.complete, pl.seen, pl.frame)
				}

				h := New(Config{Routes: toyRoutes(), Program: p, CallTimeout: 10 * time.Second})
				defer h.Close()
				got, _, err := fetch(context.Background(), &http.Client{Timeout: 10 * time.Second, CheckRedirect: refuse}, h.URL()+"/secret", 1<<20)
				if err == nil {
					t.Fatalf("net/http client accepted dup-cl: body=%q", got)
				}
				recs := h.Served("secret")
				if len(recs) != 1 {
					t.Fatalf("served %+v", recs)
				}
				if recs[0].Complete || recs[0].Seen != nil {
					t.Fatalf("client err=%v; record complete=%v seen=%q, want incomplete with no seen body", err, recs[0].Complete, recs[0].Seen)
				}
			})
		}
	}
}
