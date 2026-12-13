package docsdrift

// audit_purge_claim_test.go -- DOCS-CLAIMS-TRUTH-1 item 2. For a while the
// compliance pages said "There is no purge job, no TTL ..." about the audit log
// while POST /api/v1/admin/jobs/purge-audit-logs was registered (a pilot reader
// takes such a sentence at face value). This guard fails when a document says
// the audit log has no purge job / endpoint / command while that route is
// registered in server/http/router.go.
//
// # What it recognises
//
//   - ROUTE: a `Post("/purge-audit-logs"` registration in server/http/router.go.
//     With no such registration this test has nothing to check, and
//     TestAuditPurgeRouteRegexMatchesTheRouter fails so that someone decides
//     whether the route moved or the guard is retired.
//   - TRIGGER: "no [audit [log]] purge/retention/deletion job|endpoint|route|
//     command|mechanism", or a purge of the audit log described as planned, on
//     the roadmap, "not yet built" or dated "Q<n> <year>".
//   - CONTEXT: the same text unit (paragraph, list item or table row, see
//     markdownUnits) says "audit".
//   - ACKNOWLEDGED: a unit that also names `purge-audit-logs` or says "explicit
//     purge" is the corrected wording and is left alone. "no scheduled audit
//     purge" (true: nothing purges on a schedule) is not a trigger.
//
// # What it does not recognise
//
//   - A paraphrase ("events are kept for ever", "nothing ever deletes them"). It
//     is a phrase guard, not a model of what the text means.
//   - Go comments, string literals, ADRs (docs/adr-*.md and docs/adr/**: their
//     owner edits them) and changelog fragments.
//   - What the purge does. The text in docs/compliance/AUDIT-LOG-PROVISIONS.md
//     section 5 is checked by a reader, not by this test.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var (
	auditPurgeRoute = regexp.MustCompile(`\bPost\("/purge-audit-logs"`)

	noAuditPurgeClaim = regexp.MustCompile(`(?i)\bno\s+(?:audit[- ](?:log\s+|event\s+)?)?(?:purge|retention|deletion)\s+(?:job|endpoint|route|command|mechanism|api)\b`)
	plannedAuditPurge = regexp.MustCompile(`(?i)\baudit[^.|]{0,60}\bpurge\b[^.|]{0,80}\b(?:planned|roadmap|not yet (?:built|implemented|available|shipped)|Q[1-4] 20\d\d)\b` +
		`|\bpurge-audit-logs\b[^.|]{0,80}\b(?:planned|roadmap|not yet (?:built|implemented|available|shipped)|Q[1-4] 20\d\d)\b`)
	auditWord         = regexp.MustCompile(`(?i)\baudit\b`)
	auditPurgeAcknowl = regexp.MustCompile(`(?i)purge-audit-logs|\bexplicit(?:, audited)? purge\b`)
)

// auditPurgeFindings returns one message per unit that says the audit log has no
// purge while the route is registered.
func auditPurgeFindings(rel string, units []wordingUnit) []string {
	var out []string
	for _, u := range units {
		m := noAuditPurgeClaim.FindString(u.text)
		if m == "" {
			m = plannedAuditPurge.FindString(u.text)
		}
		if m == "" || !auditWord.MatchString(u.text) || auditPurgeAcknowl.MatchString(u.text) {
			continue
		}
		out = append(out, rel+":"+strconv.Itoa(u.line)+": "+quoteShort(m)+" -- POST /api/v1/admin/jobs/purge-audit-logs is registered "+
			"(server/http/router.go); say what it does (docs/compliance/AUDIT-LOG-PROVISIONS.md section 5), or name it (`purge-audit-logs` / \"explicit purge\") in the same paragraph")
	}
	return out
}

func quoteShort(s string) string { return `"` + collapseSpace(s) + `"` }

// auditPurgeDocs lists the documents the guard reads: the root pages a pilot
// reader opens first and every docs/**/*.md except ADRs.
func auditPurgeDocs(t testing.TB, root string) []string {
	t.Helper()
	docs := []string{"SECURITY.md", "README.md", "QUICK_START.md"}
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "docs/adr" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(rel, ".md") && !strings.HasPrefix(d.Name(), "adr-") {
			docs = append(docs, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(docs)
	return docs
}

func TestNoDocClaimsAuditLogHasNoPurgeWhileRouteExists(t *testing.T) {
	root := repoRoot(t)
	router, err := os.ReadFile(filepath.Join(root, "server", "http", "router.go")) // #nosec G304 -- fixed path under the repo root
	if err != nil {
		t.Fatal(err)
	}
	if !auditPurgeRoute.Match(router) {
		t.Log("server/http/router.go registers no purge-audit-logs route: no document can contradict it, nothing to check")
		return
	}
	docs := auditPurgeDocs(t, root)
	if len(docs) < 100 {
		t.Fatalf("read only %d documents; the walk or the file filters broke silently", len(docs))
	}
	var findings []string
	for _, rel := range docs {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- walked path under the repo root
		if err != nil {
			if os.IsNotExist(err) {
				continue // a root page this repository does not carry
			}
			t.Fatal(err)
		}
		findings = append(findings, auditPurgeFindings(rel, markdownUnits(string(b)))...)
	}
	for _, f := range findings {
		t.Error(f)
	}
}

// TestAuditPurgeClaimScanner_Calibration is the guard's red/green proof. The red
// cases are the wording this lane removed from docs/compliance/AUDIT-LOG-PROVISIONS.md
// and docs/compliance/README.md (fba51d3f7), not invented shapes.
func TestAuditPurgeClaimScanner_Calibration(t *testing.T) {
	retention := markdownUnits(`- Audit history is stored in **your** PostgreSQL. Keyorix imposes **no retention
  cap and no retention paywall** -- retain logs for as long as your policy
  requires. There is no purge job, no TTL, and no time-window on the audit
  query path -- events are kept indefinitely.
`)
	dated := markdownUnits(`> Detailed audit-log purge and retention reports are targeted for **Q3 2026**.
`)
	cases := []struct {
		name  string
		units []wordingUnit
		want  int
	}{
		{"real old retention bullet is red", retention, 1},
		{"planned purge dated Q3 2026 is red", dated, 1},
		{"no audit purge job is red", []wordingUnit{{1, "There is no audit purge job."}}, 1},
		{"no scheduled audit purge is green (true)", []wordingUnit{{1, "there is no TTL and no scheduled audit purge"}}, 0},
		{"no purge job about soft-deleted records is green (no audit word)", []wordingUnit{{1, "with purge.enabled off there is no purge job"}}, 0},
		{"unit naming the route is green", []wordingUnit{{1, "There is no purge job for audit events except POST /api/v1/admin/jobs/purge-audit-logs."}}, 0},
		{"unit saying explicit purge is green", []wordingUnit{{1, "No audit purge job runs on its own; an administrator can run an explicit purge."}}, 0},
		{"no purge credit (verifier wording) is green", []wordingUnit{{1, "with no anchor, no purge credit is given to the audit chain"}}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, u := range c.units {
				got = append(got, auditPurgeFindings("x", []wordingUnit{u})...)
			}
			if len(got) != c.want {
				t.Errorf("got %d findings, want %d: %v", len(got), c.want, got)
			}
		})
	}
}

// TestAuditPurgeRouteRegexMatchesTheRouter keeps the ROUTE trigger live: it must
// match the registration line as it is written in router.go today.
func TestAuditPurgeRouteRegexMatchesTheRouter(t *testing.T) {
	router, err := os.ReadFile(filepath.Join(repoRoot(t), "server", "http", "router.go")) // #nosec G304 -- fixed path under the repo root
	if err != nil {
		t.Fatal(err)
	}
	if !auditPurgeRoute.Match(router) {
		t.Fatal(`router.go no longer contains Post("/purge-audit-logs": if the route moved, update auditPurgeRoute; if it was removed, retire this guard and say so in the docs`)
	}
}
