package metricsdoc

// Guards for the admission (ADR-142) part of deploy/observability/. The general guards in
// observability_assets_test.go already reject a keyorix_* name that no Go file registers;
// these add what they cannot say: every keyorix_admission_* name an alert or a dashboard
// query uses is registered in internal/admission itself (not merely by some other package
// that happens to share the prefix), the rules and the row cover the series an operator
// needs, and the critical alert keeps the wording of the invariant it guards.
//
// What this does NOT prove: that the limiter behaves as the alerts assume (the router and
// limiter tests do), or that a threshold is sensible.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const admissionPkgDir = "internal/admission/"

// admissionNameTokens are the keyorix_admission_* tokens in text.
func admissionNameTokens(text string) []string {
	var out []string
	for _, tok := range metricTokenRe.FindAllString(text, -1) {
		if strings.HasPrefix(tok, "keyorix_admission_") {
			out = append(out, tok)
		}
	}
	return out
}

// registeredInAdmission maps each metric name defined in a non-test file of
// internal/admission to its type.
func registeredInAdmission(defs []metricDef) map[string]string {
	out := map[string]string{}
	for _, d := range defs {
		if strings.HasPrefix(d.File, admissionPkgDir) {
			out[d.Name] = d.Type
		}
	}
	return out
}

// checkAdmissionRefs returns one problem per keyorix_admission_* token in text that
// internal/admission does not register (a _bucket/_sum/_count suffix counts only on a
// histogram).
func checkAdmissionRefs(registered map[string]string, text string) []string {
	var problems []string
	for _, tok := range admissionNameTokens(text) {
		if _, ok := registered[tok]; ok {
			continue
		}
		base := tok
		for _, suf := range derivedSuffix {
			if b, ok := strings.CutSuffix(tok, suf); ok {
				base = b
			}
		}
		if typ, ok := registered[base]; ok && base != tok && typ == "histogram" {
			continue
		}
		problems = append(problems, "keyorix_admission name "+tok+" is not registered in internal/admission")
	}
	return problems
}

func ruleExprText(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, g := range loadRules(t) {
		for _, r := range g.Rules {
			b.WriteString(r.Expr + "\n")
		}
	}
	return b.String()
}

func dashboardExprText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(), obsDir, "grafana-dashboard.json")) //nolint:gosec // fixed repo path
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Panels []dashPanel `json:"panels"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("grafana-dashboard.json is not valid JSON: %v", err)
	}
	var b strings.Builder
	for _, p := range d.Panels {
		for _, tg := range p.Targets {
			b.WriteString(tg.Expr + "\n")
		}
	}
	return b.String()
}

func TestAdmissionObservability_NamesAreRegisteredInAdmissionAndCovered(t *testing.T) {
	registered := registeredInAdmission(scanned(t))
	if len(registered) < 6 {
		t.Fatalf("test premise: internal/admission registers %d metrics, expected the six ADR-142 series: %v", len(registered), registered)
	}
	rules, dash := ruleExprText(t), dashboardExprText(t)

	for what, text := range map[string]string{"prometheus-alerts.yaml": rules, "grafana-dashboard.json": dash} {
		if len(admissionNameTokens(text)) == 0 {
			t.Errorf("%s uses no keyorix_admission_* series: an operator who enables the limiter would have no alert or panel", what)
		}
		for _, p := range checkAdmissionRefs(registered, text) {
			t.Errorf("%s: %s", what, p)
		}
	}
	for _, m := range []string{"keyorix_admission_refused_total", "keyorix_admission_in_flight", "keyorix_admission_limit"} {
		if !strings.Contains(rules, m) {
			t.Errorf("no alert uses %s", m)
		}
	}
	for _, m := range []string{"keyorix_admission_in_flight", "keyorix_admission_limit", "keyorix_admission_waiting", "keyorix_admission_refused_total", "keyorix_admission_wait_seconds"} {
		if !strings.Contains(dash, m) {
			t.Errorf("dashboard does not chart %s", m)
		}
	}
}

// TestAdmissionObservability_CheckIsWatchedRed makes the check above fail once: a
// guard nobody has watched fail is not a guard.
func TestAdmissionObservability_CheckIsWatchedRed(t *testing.T) {
	registered := registeredInAdmission(scanned(t))
	for name, text := range map[string]string{
		"misspelt counter":               `sum(rate(keyorix_admission_refuse_total[5m]))`,
		"unknown admission series":       `keyorix_admission_queue_depth > 3`,
		"_bucket on a counter":           `rate(keyorix_admission_refused_total_bucket[5m])`,
		"misspelt name inside a by-expr": `sum by (class) (keyorix_admission_in_flite{class="normal"})`,
	} {
		if p := checkAdmissionRefs(registered, text); len(p) != 1 {
			t.Errorf("%s: want exactly one problem, got %v", name, p)
		}
	}
	for name, text := range map[string]string{
		"counter":             `sum(rate(keyorix_admission_refused_total{class=~"normal|export"}[5m]))`,
		"gauge":               `keyorix_admission_waiting`,
		"histogram bucket":    `histogram_quantile(0.99, sum by (le) (rate(keyorix_admission_wait_seconds_bucket[5m])))`,
		"a non-admission one": `rate(keyorix_rate_limit_rejections_total[5m])`,
	} {
		if p := checkAdmissionRefs(registered, text); len(p) != 0 {
			t.Errorf("%s: good expression reported: %v", name, p)
		}
	}

	// The shipped rule file with one admission name misspelt must be reported.
	raw, err := os.ReadFile(filepath.Join(repoRoot(), obsDir, "prometheus-alerts.yaml")) //nolint:gosec // fixed repo path
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(raw), "keyorix_admission_in_flight", "keyorix_admission_inflight", 1)
	if bad == string(raw) {
		t.Fatal("test premise: keyorix_admission_in_flight no longer appears in the rule file")
	}
	if p := checkAdmissionRefs(registered, bad); len(p) == 0 {
		t.Error("a misspelt keyorix_admission name in a copy of the rule file was not reported")
	}
}

// TestAdmissionAlerts_ExemptClassAlertKeepsTheInvariantWording pins the critical alert:
// severity, no `for:` wait, the class matcher that makes it a tripwire, and the sentence
// of INV-HTTP-admission-narrowing-emergency-never-refused it must repeat.
func TestAdmissionAlerts_ExemptClassAlertKeepsTheInvariantWording(t *testing.T) {
	const invariantSentence = "Narrowing and emergency requests are never refused by the admission limit and take no slot, however full it is, so an operator can always revoke access or use break-glass on an overloaded server."
	inv, err := os.ReadFile(filepath.Join(repoRoot(), "server/http/INVARIANTS.d/INV-HTTP-admission-narrowing-emergency-never-refused.md")) //nolint:gosec // fixed repo path
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(strings.Fields(string(inv)), " "), strings.TrimSuffix(invariantSentence, ".")) {
		t.Fatal("test premise: the invariant no longer says what this alert repeats; update the alert, the runbook and this test together")
	}

	var got *alertRule
	for _, g := range loadRules(t) {
		for i, r := range g.Rules {
			if r.Alert == "KeyorixAdmissionExemptClassRefused" {
				got = &g.Rules[i]
			}
		}
	}
	if got == nil {
		t.Fatal("KeyorixAdmissionExemptClassRefused is not in the rule file")
	}
	if got.Labels["severity"] != "critical" {
		t.Errorf("severity = %q, want critical", got.Labels["severity"])
	}
	if got.For != "" {
		t.Errorf("for = %q: a broken invariant must alert at once", got.For)
	}
	if e := strings.Join(strings.Fields(got.Expr), " "); !strings.Contains(e, `keyorix_admission_refused_total{class!~"normal|export"}`) {
		t.Errorf("expr %q must match every class other than normal and export", e)
	}
	if !strings.Contains(got.Annotations["description"], invariantSentence) {
		t.Errorf("description does not carry the invariant's wording: %q", got.Annotations["description"])
	}
}
