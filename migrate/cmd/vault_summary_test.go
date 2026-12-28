package cmd

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/plan"
)

// captureSummary runs printSummary and returns what it wrote to stdout.
func captureSummary(t *testing.T, items []plan.Item, results []plan.Result) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	printSummary(items, results)
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}

// A write that failed (HTTP 429, 413, 5xx, network) must be counted under error, not under the
// create/update the plan intended: the summary reports what was written (#6118).
func TestPrintSummary_FailedWriteCountsAsError(t *testing.T) {
	for _, errText := range []string{"HTTP 429", "HTTP 413", "HTTP 503", "dial tcp: connection refused"} {
		t.Run(errText, func(t *testing.T) {
			item := plan.Item{Entry: plan.Entry{Path: "vault:secret/a"}, Outcome: plan.Create}
			out := captureSummary(t, []plan.Item{item}, []plan.Result{{Item: item, Ran: true, Error: errText}})
			if !strings.Contains(out, "0 create, 0 update, 0 skip, 0 conflict, 1 error") {
				t.Fatalf("summary = %q, want 0 create ... 1 error", out)
			}
		})
	}
}

func TestPrintSummary_MixedResults(t *testing.T) {
	create := plan.Item{Entry: plan.Entry{Path: "a"}, Outcome: plan.Create}
	update := plan.Item{Entry: plan.Entry{Path: "b"}, Outcome: plan.Conflict}
	failedUpdate := plan.Item{Entry: plan.Entry{Path: "c"}, Outcome: plan.Update}
	skip := plan.Item{Entry: plan.Entry{Path: "d"}, Outcome: plan.Skip}
	items := []plan.Item{create, update, failedUpdate, skip}
	results := []plan.Result{
		{Item: create, Ran: true},
		{Item: update, Ran: false},
		{Item: failedUpdate, Ran: true, Error: "HTTP 500"},
		{Item: skip},
	}
	out := captureSummary(t, items, results)
	if !strings.Contains(out, "1 create, 0 update, 1 skip, 1 conflict, 1 error") {
		t.Fatalf("summary = %q", out)
	}
}

func TestPrintSummary_ToolargeNoticeKept(t *testing.T) {
	item := plan.Item{Entry: plan.Entry{Path: "big"}, Outcome: plan.Create}
	out := captureSummary(t, []plan.Item{item}, []plan.Result{{Item: item, Ran: true, Error: "HTTP 413", ValueTooLarge: true}})
	if !strings.Contains(out, "0 create, 0 update, 0 skip, 0 conflict, 1 error") {
		t.Fatalf("summary = %q, want the toolarge write under error", out)
	}
	if !strings.Contains(out, "max_secret_size") {
		t.Fatalf("toolarge notice dropped:\n%s", out)
	}
}

// Dry runs pass nil results: the summary is the plan's.
func TestPrintSummary_DryRunCountsPlan(t *testing.T) {
	items := []plan.Item{{Outcome: plan.Create}, {Outcome: plan.Update}, {Outcome: plan.Error}}
	out := captureSummary(t, items, nil)
	if !strings.Contains(out, "1 create, 1 update, 0 skip, 0 conflict, 1 error") {
		t.Fatalf("summary = %q", out)
	}
}

// End to end: a real --apply with one failing write ends with "2 create ... 1 error".
func TestApply_SummaryCountsFailedWriteAsError(t *testing.T) {
	out, _ := runVaultApply(t, fakeVaultKV1(t, "alpha", "boom", "gamma").URL, fakeKeyorixWrites(t, "boom").URL)
	if !strings.Contains(out, "2 create, 0 update, 0 skip, 0 conflict, 1 error") {
		t.Fatalf("apply summary does not count the failed write as an error:\n%s", out)
	}
}
