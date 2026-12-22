package hostile

// plan_label_test.go: the plan's verdict for an undecoded Content-Encoding label must match what a
// plain net/http client reads (see plan_verdict_test.go for the helpers).

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"testing"
	"time"
)

// TestUndecodedLabelWithShortContentLength (#5625): enc=br-label is an unknown label that
// net/http passes through undecoded, so cl-too-short gives the client a self-consistent
// shorter body and no error; the record must say complete with seen = wire[:n-k]. gzip and
// the other gzip-labelled encodings are decoded by the client and stay failures.
func TestUndecodedLabelWithShortContentLength(t *testing.T) {
	body := planBody()
	k := min(1+len(body)/4, len(body))
	for _, tc := range []struct {
		enc          string
		complete     bool
		seen         []byte
		clientFailed bool
	}{
		{"br-label", true, body[:len(body)-k], false},
		{"gzip", false, nil, true},
		{"gzip-label-raw", false, nil, true},
	} {
		t.Run(tc.enc, func(t *testing.T) {
			p := Program{Occ: 1, Enc: 1 + slices.Index(encodings, tc.enc), Frame: frameIdx("cl-too-short")}
			pl := buildPlan(Resp{Status: 200, CT: "application/json", Body: body}, p, true, "", "", false, nil)
			if pl.complete != tc.complete || !bytes.Equal(pl.seen, tc.seen) || (tc.seen == nil) != (pl.seen == nil) {
				t.Fatalf("plan: complete=%v seen=%q; want complete=%v seen=%q", pl.complete, pl.seen, tc.complete, tc.seen)
			}
			h := New(Config{Routes: toyRoutes(), Program: p, CallTimeout: 5 * time.Second})
			defer h.Close()
			got, _, err := fetch(context.Background(), &http.Client{Timeout: 5 * time.Second, CheckRedirect: refuse}, h.URL()+"/secret", 1<<20)
			if (err != nil) != tc.clientFailed {
				t.Fatalf("client err=%v, want failure=%v (body %q)", err, tc.clientFailed, got)
			}
			if !tc.clientFailed && !bytes.Equal(got, tc.seen) {
				t.Fatalf("client read %q, record says %q", got, tc.seen)
			}
		})
	}
}
