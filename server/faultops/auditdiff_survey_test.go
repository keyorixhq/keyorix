package faultops

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const adSurveyEnv = "KEYORIX_AUDITDIFF_SURVEY"

// TestAuditDiffSurvey runs every opCatalog operation (admin) and every mixed-principal
// triple once, each in a fresh world, and writes every finding (known or not) as a TSV
// to $KEYORIX_AUDITDIFF_SURVEY/hits.tsv plus a per-request summary. It asserts nothing:
// its output is classified by hand into auditdiff_known_test.go. Skipped when the
// variable is unset.
func TestAuditDiffSurvey(t *testing.T) {
	dir := os.Getenv(adSurveyEnv)
	if dir == "" {
		t.Skipf("%s unset: survey output directory not given", adSurveyEnv)
	}
	ctx := context.Background()
	var hits, summary []string
	record := func(o adObservation) {
		summary = append(summary, fmt.Sprintf("%s\tdenied=%v\tsuccess=%v\tdiff=%s\taudit=%d", o.Step.Key, o.Step.ModelDenied, o.Result.Success, o.Diff, len(o.Audit)))
		for _, f := range adClassify(o) {
			types := []string{}
			for _, r := range o.Audit {
				types = append(types, r.EventType)
			}
			hits = append(hits, fmt.Sprintf("%s\t%s\tdenied=%v\tsuccess=%v\tdiff=%s\taudit=%s\t%s", f.Class, f.Key, o.Step.ModelDenied, o.Result.Success, o.Diff, strings.Join(types, ","), firstN(f.Detail, 160)))
			for _, r := range o.Audit {
				hits = append(hits, fmt.Sprintf("  row\t%s\t%s\tsuccess=%v\tuser=%v\tmachine=%v\tactor_type=%q\tproject=%v\tsecret=%v\tdesc=%q", f.Key, r.EventType, boolPtr(r.Success), deref(r.UserID), deref(r.MachineIdentityID), r.ActorType, deref(r.ProjectID), deref(r.SecretNodeID), firstN(r.Description, 80)))
			}
			hits = append(hits, fmt.Sprintf("  result\t%s\t%s", f.Key, firstN(o.Result.Detail, 200)))
		}
	}
	for i := range opCatalog {
		t.Run(fmt.Sprintf("cat%d", i), func(t *testing.T) {
			w := newFaultWorld(t, nil)
			o, err := adObserve(ctx, w, adCatalogStep(w, opCatalog[i]))
			if err != nil {
				summary = append(summary, opCatalog[i].Key+"\tSKIPPED\t"+firstN(err.Error(), 120))
				return
			}
			record(o)
		})
	}
	for p := range int(numPrincipalKinds) {
		for oi := range m1Ops {
			for tp := range uint(2) {
				t.Run(fmt.Sprintf("m1_p%d_o%d_t%d", p, oi, tp), func(t *testing.T) {
					w := newFaultWorld(t, nil)
					mw, err := buildM1World(ctx, w)
					if err != nil {
						t.Skip(err)
					}
					ps, err := buildM1Principals(ctx, w, mw)
					if err != nil {
						t.Skip(err)
					}
					s := adM1Step(w, mw, ps[p], m1Ops[oi], tp)
					s.Key = fmt.Sprintf("%s [p%d]", s.Key, p)
					o, err := adObserve(ctx, w, s)
					if err != nil {
						summary = append(summary, s.Key+"\tSKIPPED\t"+firstN(err.Error(), 120))
						return
					}
					record(o)
				})
			}
		}
	}
	sort.Strings(summary)
	_ = os.WriteFile(filepath.Join(dir, "hits.tsv"), []byte(strings.Join(hits, "\n")+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "summary.tsv"), []byte(strings.Join(summary, "\n")+"\n"), 0o600)
	t.Logf("survey: %d requests, %d hits", len(summary), len(hits))
}

func firstN(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n]
	}
	return s
}

// TestAuditDiffKnownHitsStillHit runs each registered operation once, as the survey did,
// and fails on a registry row whose hit no longer reproduces, or whose PHANTOM-AUDIT event
// type is no longer the one claiming success (a stale classification would otherwise
// silently switch the oracle off for that operation). A row that stops hitting means
// the behaviour changed: remove the row. A row whose operation can no longer be observed
// fails too, rather than going stale unseen.
func TestAuditDiffKnownHitsStillHit(t *testing.T) {
	byKey := map[string]operation{}
	for _, op := range opCatalog {
		byKey[op.Key] = op
	}
	ctx := context.Background()
	for _, hk := range adSortedKeys(adKnownHits) {
		class, rest, _ := strings.Cut(hk, "|")
		gen, key, _ := strings.Cut(rest, "|")
		op, ok := byKey[key]
		if !ok || gen != adGenCatalog {
			t.Errorf("registry row %q names no opCatalog key", hk)
			continue
		}
		hit := adKnownHits[hk]
		t.Run(hk, func(t *testing.T) {
			w := newFaultWorld(t, nil)
			o, err := adObserve(ctx, w, adCatalogStep(w, op))
			if err != nil {
				t.Fatalf("registered %s hit on %s is no longer observable: %v", class, key, err)
			}
			events := map[string]bool{}
			found := false
			for _, f := range adClassify(o) {
				if string(f.Class) == class {
					found = true
					events[f.Event] = true
				}
			}
			if !found {
				t.Fatalf("registered %s hit on %s no longer reproduces: remove the row (reason was: %s)", class, key, hit.Reason)
			}
			for _, e := range hit.Events {
				if !events[e] {
					t.Errorf("registered %s event %q on %s no longer claims success (seen: %v): update the row", class, e, key, events)
				}
			}
		})
	}
}
