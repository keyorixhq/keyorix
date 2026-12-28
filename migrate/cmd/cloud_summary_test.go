package cmd

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/plan"
	"github.com/keyorixhq/keyorix/migrate/internal/target"
)

// runCloudPlanAgainst plans one create per name against keyorixURL and runs the shared aws/gcp/azure
// tail (runCloudPlan), returning its stdout and error.
func runCloudPlanAgainst(t *testing.T, keyorixURL string, apply bool, names ...string) (string, error) {
	t.Helper()
	t.Setenv(caFileEnv, "")
	const tok = "kx_pat_abc123rest"
	api, err := newAPIClient(keyorixURL, tok)
	if err != nil {
		t.Fatal(err)
	}
	tgt := target.New(api, 1, 1)
	entries := make([]plan.Entry, 0, len(names))
	for _, n := range names {
		entries = append(entries, plan.Entry{SourceKind: "aws", Path: "aws:" + n, Name: n, Value: "v", SourceID: "id-" + n})
	}
	ctx := context.Background()
	built, err := plan.BuildPlan(ctx, tgt, entries)
	if err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	runErr := runCloudPlan(ctx, tgt, tok, built, built, apply, false, "")
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out), runErr
}

// aws|gcp|azure --apply: a write that failed must be counted under error, not under the create it
// was planned as (the #6118 class in the cloud migrators), and the run must not exit 0 (the #6107
// class): a script chaining `aws --apply && next-step` would carry on after a partial migration.
func TestPrintCloudSummary_FailedWriteCountsAsError(t *testing.T) {
	out, err := runCloudPlanAgainst(t, fakeKeyorixWrites(t, "boom").URL, true, "alpha", "boom", "gamma")
	if !strings.Contains(out, "2 create, 0 update, 0 skip, 0 conflict, 1 error") {
		t.Fatalf("cloud apply summary does not count the failed write as an error:\n%s", out)
	}
	if err == nil {
		t.Fatalf("cloud apply with a failed write returned nil, want an error\n%s", out)
	}
	if !strings.Contains(err.Error(), "1 item failed, 2 written") {
		t.Fatalf("err = %q, want \"1 item failed, 2 written\"", err)
	}
	if !strings.Contains(out, "Failed items:\n  aws:boom: ") {
		t.Fatalf("failed item not listed:\n%s", out)
	}
}

func TestPrintCloudSummary_AllWrittenExitsZero(t *testing.T) {
	out, err := runCloudPlanAgainst(t, fakeKeyorixWrites(t, "").URL, true, "alpha", "beta")
	if err != nil {
		t.Fatalf("clean cloud apply returned %v, want nil\n%s", err, out)
	}
	if !strings.Contains(out, "2 create, 0 update, 0 skip, 0 conflict, 0 error") {
		t.Fatalf("summary:\n%s", out)
	}
}

// Dry runs count the plan: nothing was written, so a would-fail create is still a create.
func TestPrintCloudSummary_DryRunCountsPlan(t *testing.T) {
	out, err := runCloudPlanAgainst(t, fakeKeyorixWrites(t, "boom").URL, false, "alpha", "boom")
	if err != nil {
		t.Fatalf("dry run returned %v\n%s", err, out)
	}
	if !strings.Contains(out, "2 create, 0 update, 0 skip, 0 conflict, 0 error") {
		t.Fatalf("dry-run summary:\n%s", out)
	}
}

// A cloud dry run whose plan holds an error must exit non-zero, as vault's does: otherwise
// `aws ... && aws ... --apply` chains straight past a plan error.
func TestCloudDryRun_PlanErrorExitsNonZero(t *testing.T) {
	t.Setenv(caFileEnv, "")
	const tok = "kx_pat_abc123rest"
	api, err := newAPIClient(fakeKeyorixWrites(t, "").URL, tok)
	if err != nil {
		t.Fatal(err)
	}
	tgt := target.New(api, 1, 1)
	ctx := context.Background()
	built, err := plan.BuildPlan(ctx, tgt, []plan.Entry{{SourceKind: "aws", Path: "aws:alpha", Name: "alpha", Value: "v", SourceID: "id-alpha"}})
	if err != nil {
		t.Fatal(err)
	}
	bad := plan.Item{Entry: plan.Entry{SourceKind: "aws", Path: "aws:bad", Name: "bad", SourceID: "id-bad"}, Outcome: plan.Error, Reason: "unreadable"}
	items := append([]plan.Item{bad}, built...)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	runErr := runCloudPlan(ctx, tgt, tok, items, built, false, false, "")
	os.Stdout = orig
	_ = w.Close()
	outB, _ := io.ReadAll(r)
	out := string(outB)

	if runErr == nil {
		t.Fatalf("cloud dry run with a plan error returned nil, want an error\n%s", out)
	}
	if !strings.Contains(out, "1 create, 0 update, 0 skip, 0 conflict, 1 error") {
		t.Fatalf("dry-run summary:\n%s", out)
	}
	if strings.Contains(out, "Dry run only") {
		t.Fatalf("dry run with a plan error still prints the clean-run line:\n%s", out)
	}
}
