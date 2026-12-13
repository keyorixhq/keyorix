package metricsdoc

// Guards for the audit alerts in deploy/observability/prometheus-alerts.yaml: every
// alert has its runbook section and anchor, and every audit signal metric that tells an
// operator about tampering or a failing integrity control is read by some alert. Each
// check is run against a mutated copy of the shipped files and must report it, so the
// guard is watched red without touching the shipped files.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// auditSignalMetrics must each appear in at least one alert expression. keyorix_audit_
// verify_seal_records is left out on purpose: a seal record is an operator's accepted
// loss or repair, already visible as a sealed or repaired status, not an incident.
var auditSignalMetrics = []string{
	"keyorix_audit_write_failures_total",
	"keyorix_audit_verify_failure_recorded",
	"keyorix_audit_verify_state_rejected",
	"keyorix_audit_verify_state_discontinuity",
	"keyorix_audit_verify_state_truncation_refused_total",
	"keyorix_audit_verify_last_success_timestamp_seconds",
	"keyorix_audit_anchor_publication_failures_total",
}

// deprecatedMetrics are registered for one more release for existing dashboards but
// must not be used by a shipped alert.
var deprecatedMetrics = []string{"keyorix_audit_checkpoint_truncation_refused_total"}

// runbookProblems compares the alerts with the runbook text: each alert's runbook_url
// must be the anchor of its `## <Alert>` heading, and each heading must have an alert.
func runbookProblems(groups []ruleGroup, runbook string) []string {
	headings := map[string]bool{}
	for _, m := range runbookHeading.FindAllStringSubmatch(runbook, -1) {
		headings[m[1]] = true
	}
	var out []string
	alerts := map[string]bool{}
	for _, g := range groups {
		for _, r := range g.Rules {
			if r.Alert == "" {
				continue
			}
			alerts[r.Alert] = true
			if want := runbookBase + strings.ToLower(r.Alert); r.Annotations["runbook_url"] != want {
				out = append(out, fmt.Sprintf("%s: runbook_url = %q, want %q", r.Alert, r.Annotations["runbook_url"], want))
			}
			if !headings[r.Alert] {
				out = append(out, fmt.Sprintf("%s: runbook.md has no `## %s` section", r.Alert, r.Alert))
			}
		}
	}
	for h := range headings {
		if !alerts[h] {
			out = append(out, fmt.Sprintf("runbook.md documents %s but no such alert exists", h))
		}
	}
	sort.Strings(out)
	return out
}

// alertMetricProblems reports each metric in want that no alert expression reads, and
// each deprecated metric an alert still reads.
func alertMetricProblems(groups []ruleGroup, want []string) []string {
	used := map[string]bool{}
	for _, g := range groups {
		for _, r := range g.Rules {
			if r.Alert == "" {
				continue
			}
			for _, tok := range metricTokenRe.FindAllString(r.Expr, -1) {
				used[tok] = true
			}
		}
	}
	var out []string
	for _, m := range want {
		if !used[m] {
			out = append(out, "no alert reads "+m)
		}
	}
	for _, m := range deprecatedMetrics {
		if used[m] {
			out = append(out, "an alert reads the deprecated metric "+m)
		}
	}
	return out
}

func withoutAlert(groups []ruleGroup, name string) []ruleGroup {
	out := make([]ruleGroup, 0, len(groups))
	for _, g := range groups {
		g.Rules = slices.DeleteFunc(slices.Clone(g.Rules), func(r alertRule) bool { return r.Alert == name })
		out = append(out, g)
	}
	return out
}

func TestAuditAlerts_RunbookAnchorsAndMetricCoverage(t *testing.T) {
	root := repoRoot()
	rawRules, err := os.ReadFile(filepath.Join(root, obsDir, "prometheus-alerts.yaml")) //nolint:gosec // fixed repo path
	if err != nil {
		t.Fatal(err)
	}
	rawBook, err := os.ReadFile(filepath.Join(root, obsDir, "runbook.md")) //nolint:gosec // fixed repo path
	if err != nil {
		t.Fatal(err)
	}
	rules, book := string(rawRules), string(rawBook)
	groups, err := parseRules(rawRules)
	if err != nil {
		t.Fatal(err)
	}

	// Green: the shipped files.
	if p := runbookProblems(groups, book); len(p) != 0 {
		t.Fatalf("shipped alerts and runbook disagree:\n%s", strings.Join(p, "\n"))
	}
	if p := alertMetricProblems(groups, auditSignalMetrics); len(p) != 0 {
		t.Fatalf("shipped alerts do not cover the audit signals:\n%s", strings.Join(p, "\n"))
	}

	newAlerts := []string{"KeyorixAuditCheckpointTruncationRefused", "KeyorixAuditAnchorPublicationFailing"}
	for _, name := range newAlerts {
		// Red: the runbook loses the section of the alert.
		noSection := strings.Replace(book, "## "+name+"\n", "## "+name+"Moved\n", 1)
		if noSection == book {
			t.Fatalf("test premise: runbook.md has no `## %s` heading", name)
		}
		if p := strings.Join(runbookProblems(groups, noSection), "\n"); !strings.Contains(p, name+": runbook.md has no") {
			t.Errorf("a runbook without the %s section was not reported: %q", name, p)
		}

		// Red: the alert's runbook_url points at another anchor.
		wrongAnchor := strings.Replace(rules, "runbook.md#"+strings.ToLower(name)+`"`, "runbook.md#elsewhere\"", 1)
		if wrongAnchor == rules {
			t.Fatalf("test premise: %s has no runbook_url anchor in the rule file", name)
		}
		wrongGroups, perr := parseRules([]byte(wrongAnchor))
		if perr != nil {
			t.Fatal(perr)
		}
		if p := strings.Join(runbookProblems(wrongGroups, book), "\n"); !strings.Contains(p, name+": runbook_url") {
			t.Errorf("a wrong runbook_url anchor on %s was not reported: %q", name, p)
		}

		// Red: the alert is deleted, so the runbook section is an orphan.
		if p := strings.Join(runbookProblems(withoutAlert(groups, name), book), "\n"); !strings.Contains(p, "documents "+name) {
			t.Errorf("a runbook section without its alert (%s) was not reported: %q", name, p)
		}
	}

	// Red: each alert that reads an audit signal is deleted in turn: the signal is
	// uncovered, unless another alert reads it too (the check names which).
	for _, tc := range []struct{ alert, metric string }{
		{"KeyorixAuditCheckpointTruncationRefused", "keyorix_audit_verify_state_truncation_refused_total"},
		{"KeyorixAuditAnchorPublicationFailing", "keyorix_audit_anchor_publication_failures_total"},
		{"KeyorixAuditVerifyStateRejected", "keyorix_audit_verify_state_rejected"},
	} {
		if p := strings.Join(alertMetricProblems(withoutAlert(groups, tc.alert), auditSignalMetrics), "\n"); !strings.Contains(p, "no alert reads "+tc.metric) {
			t.Errorf("deleting %s left %s apparently covered: %q", tc.alert, tc.metric, p)
		}
	}

	// Red: an alert that still reads the deprecated name.
	old := strings.Replace(rules, "keyorix_audit_verify_state_truncation_refused_total", "keyorix_audit_checkpoint_truncation_refused_total", 1)
	oldGroups, err := parseRules([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	if p := strings.Join(alertMetricProblems(oldGroups, auditSignalMetrics), "\n"); !strings.Contains(p, "deprecated metric") {
		t.Errorf("an alert on the deprecated metric name was not reported: %q", p)
	}
}
