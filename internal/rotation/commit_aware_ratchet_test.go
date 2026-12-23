//go:build !lean && !noaws && !nogcp

// The lean build replaces aws-iam with a stand-in (awsiam_lean.go) that never creates a
// credential, so it has nothing to delete in either order, and the no<x> builds do not
// register the excluded backend; the ratchet runs on the builds that link the real executors.

package rotation

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"testing"
)

// legacyDeleteBeforeStore lists the registered generate-upstream backends that still
// delete the prior credential before core stores the new one (INV-ROTATION-commit-before-delete),
// each with the issue that tracks moving it to CommitAwareGenerator. Empty since #5617 moved
// gcp-service-account and azure-app; it must stay empty: TestCommitAwareGeneratorRatchet fails
// when a generating backend is missing from it and not commit-aware, and when an entry here is
// already commit-aware.
var legacyDeleteBeforeStore = map[string]string{}

var issueRef = regexp.MustCompile(`^#[0-9]+$`)

// commitAwareRatchetViolations checks every executor (keyed by its registered kind) against
// the legacy allowlist and returns one line per violation, sorted.
func commitAwareRatchetViolations(execs map[string]Executor, legacy map[string]string) []string {
	var out []string
	for kind, ex := range execs {
		if ex.Type() != kind {
			out = append(out, kind+": registered under a kind other than its Type() "+ex.Type())
		}
		_, generating := ex.(GeneratingExecutor)
		_, commitAware := ex.(CommitAwareGenerator)
		issue, listed := legacy[kind]
		switch {
		case generating && !commitAware && !listed:
			out = append(out, kind+": generate-upstream backend is not a CommitAwareGenerator (it would delete the prior credential before the store); implement GenerateUpstreamCommit")
		case commitAware && listed:
			out = append(out, kind+": is a CommitAwareGenerator but still listed in legacyDeleteBeforeStore; remove the entry")
		case !generating && listed:
			out = append(out, kind+": listed in legacyDeleteBeforeStore but does not generate upstream; remove the entry")
		}
		if listed && !issueRef.MatchString(issue) {
			out = append(out, kind+": legacyDeleteBeforeStore entry must cite an issue (#N), got "+issue)
		}
	}
	slices.Sort(out)
	return out
}

func registeredCloudExecutors() map[string]Executor {
	execs := make(map[string]Executor, len(cloudExecutors))
	for kind := range cloudExecutors {
		ex, _ := LookupCloudExecutor(kind, CloudExecutorParams{Name: "ratchet-" + kind, Region: "us-east-1", AllowedRefs: []string{"ratchet-"}})
		execs[kind] = ex
	}
	return execs
}

// TestCommitAwareGeneratorRatchet is the class guard for INV-ROTATION-commit-before-delete:
// every generate-upstream backend this build registers must store the new credential before
// it deletes the old one (CommitAwareGenerator) unless it is listed, with its tracking issue,
// in legacyDeleteBeforeStore. It does not prove a CommitAwareGenerator orders its calls
// correctly; the per-backend order oracles (TestAWSIAMCommitOrder_*) do that.
func TestCommitAwareGeneratorRatchet(t *testing.T) {
	execs := registeredCloudExecutors()
	t.Logf("checked %d registered cloud executors", len(execs))
	for _, v := range commitAwareRatchetViolations(execs, legacyDeleteBeforeStore) {
		t.Error(v)
	}
}

// plantedLegacyGenerator generates upstream but is not a CommitAwareGenerator: the shape of
// a new backend that would delete the prior credential before core stores the new one.
type plantedLegacyGenerator struct{}

func (plantedLegacyGenerator) Name() string                                 { return "planted" }
func (plantedLegacyGenerator) Type() string                                 { return "planted-legacy" }
func (plantedLegacyGenerator) Rotate(context.Context, string, string) error { return nil }
func (plantedLegacyGenerator) GenerateUpstream(context.Context, string) (string, error) {
	return "", nil
}

// TestCommitAwareGeneratorRatchet_GoesRed proves the ratchet fails on the shapes it exists to
// catch, using the real executors, a planted legacy backend and modified allowlists.
func TestCommitAwareGeneratorRatchet_GoesRed(t *testing.T) {
	execs := map[string]Executor{
		"aws-iam":             NewAWSIAMExecutor("a", "us-east-1", []string{"x"}),
		"gcp-service-account": NewGCPServiceAccountKeyExecutor("g", []string{"x"}),
		"azure-app":           NewAzureAppSecretExecutor("z", []string{"x"}),
		"mysql":               NewMySQLExecutor("m", "", []string{"x"}),
	}
	if got := commitAwareRatchetViolations(execs, legacyDeleteBeforeStore); len(got) != 0 {
		t.Fatalf("baseline must be clean, got %q", got)
	}
	withPlanted := map[string]Executor{"planted-legacy": plantedLegacyGenerator{}}
	maps.Copy(withPlanted, execs)
	if got := commitAwareRatchetViolations(withPlanted, map[string]string{"planted-legacy": "#5617"}); len(got) != 0 {
		t.Fatalf("a listed legacy backend must pass, got %q", got)
	}
	cases := map[string]struct {
		execs  map[string]Executor
		legacy map[string]string
	}{
		"planted legacy backend not listed": {withPlanted, legacyDeleteBeforeStore},
		"gcp still listed after #5617":      {execs, map[string]string{"gcp-service-account": "#5617"}},
		"azure still listed after #5617":    {execs, map[string]string{"azure-app": "#5617"}},
		"commit-aware aws-iam listed":       {execs, map[string]string{"aws-iam": "#5617"}},
		"non-generating backend listed":     {execs, map[string]string{"mysql": "#5617"}},
		"legacy entry without an issue":     {withPlanted, map[string]string{"planted-legacy": "TODO-ISSUE"}},
	}
	for name, tc := range cases {
		if got := commitAwareRatchetViolations(tc.execs, tc.legacy); len(got) != 1 {
			t.Errorf("%s: want exactly one violation, got %q", name, got)
		}
	}
}
