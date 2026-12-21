package docs_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fixture is a recorded read of ruleset 23534382 (27 required contexts, merge
// method MERGE). These tests run check-ruleset-doc.sh offline against it with
// synthetic documents, so they do not go stale when the ruleset changes; the
// live comparison is the script's own job.
const fixture = "testdata/ruleset-23534382.json"

func fixtureContexts(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var rs struct {
		Rules []struct {
			Type       string `json:"type"`
			Parameters struct {
				Checks []struct {
					Context string `json:"context"`
				} `json:"required_status_checks"`
			} `json:"parameters"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &rs); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range rs.Rules {
		if r.Type != "required_status_checks" {
			continue
		}
		for _, c := range r.Parameters.Checks {
			names = append(names, c.Context)
		}
	}
	if len(names) != 27 {
		t.Fatalf("fixture has %d contexts, want 27 (recorded ruleset changed?)", len(names))
	}
	return names
}

// sdlc renders the two passages of SDLC.md the script reads, wrapped over lines
// like the real document.
func sdlc(count int, names []string, method string) string {
	var list []string
	for _, n := range names {
		list = append(list, "`"+n+"`")
	}
	return fmt.Sprintf("# Policy\n\n- **Required status checks (in place).** The active ruleset\n  names %d required status-check contexts: %s. The list changes; read it\n  with the command above.\n- **Merge queue (in place).** `grouping_strategy: ALLGREEN`,\n  `merge_method: %s`, `max_entries_to_build: 4`.\n",
		count, strings.Join(list, ", "), method)
}

func runScript(t *testing.T, args ...string) (string, int) {
	t.Helper()
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	cmd := exec.Command("bash", append([]string{"check-ruleset-doc.sh"}, args...)...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run: %v", err)
		}
		code = ee.ExitCode()
	}
	return string(out), code
}

func writeDoc(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "SDLC.md")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckRulesetDoc_MatchingDocPasses(t *testing.T) {
	names := fixtureContexts(t)
	out, code := runScript(t, "--fixture", fixture, "--doc", writeDoc(t, sdlc(27, names, "MERGE")))
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
}

// The drift this script exists for: the document says 18 contexts and SQUASH,
// the ruleset has 27 and MERGE.
func TestCheckRulesetDoc_Stale18SquashFailsAgainst27Merge(t *testing.T) {
	names := fixtureContexts(t)
	out, code := runScript(t, "--fixture", fixture, "--doc", writeDoc(t, sdlc(18, names[:18], "SQUASH")))
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	for _, want := range []string{
		"ruleset has 27, document says 18",
		"ruleset has MERGE, document says SQUASH",
		"in the ruleset but not in the document",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckRulesetDoc_CountOnlyDrift(t *testing.T) {
	names := fixtureContexts(t)
	out, code := runScript(t, "--fixture", fixture, "--doc", writeDoc(t, sdlc(26, names, "MERGE")))
	if code != 1 || !strings.Contains(out, "ruleset has 27, document says 26") {
		t.Fatalf("exit %d, want 1 with a count finding:\n%s", code, out)
	}
	if !strings.Contains(out, "says 26 contexts but lists 27") {
		t.Errorf("missing the internal-inconsistency finding:\n%s", out)
	}
}

func TestCheckRulesetDoc_MethodOnlyDrift(t *testing.T) {
	names := fixtureContexts(t)
	out, code := runScript(t, "--fixture", fixture, "--doc", writeDoc(t, sdlc(27, names, "SQUASH")))
	if code != 1 || !strings.Contains(out, "ruleset has MERGE, document says SQUASH") {
		t.Fatalf("exit %d, want 1 with a method finding:\n%s", code, out)
	}
}

// Same count, one job renamed: a count-only check would pass this.
func TestCheckRulesetDoc_SwappedNameWithSameCountFails(t *testing.T) {
	names := append([]string(nil), fixtureContexts(t)...)
	names[0] = "renamed-job"
	out, code := runScript(t, "--fixture", fixture, "--doc", writeDoc(t, sdlc(27, names, "MERGE")))
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	if !strings.Contains(out, "not in the document: CodeQL") || !strings.Contains(out, "not in the ruleset: renamed-job") {
		t.Errorf("names not reported:\n%s", out)
	}
}

func TestCheckRulesetDoc_RuleWithoutMergeQueueFails(t *testing.T) {
	names := fixtureContexts(t)
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	stripped := regexp.MustCompile(`\{"type":"merge_queue","parameters":\{[^}]*\}\},`).ReplaceAll(raw, nil)
	if len(stripped) == len(raw) {
		t.Fatal("fixture layout changed: merge_queue rule not found")
	}
	fx := filepath.Join(t.TempDir(), "no-queue.json")
	if err := os.WriteFile(fx, stripped, 0o600); err != nil {
		t.Fatal(err)
	}
	out, code := runScript(t, "--fixture", fx, "--doc", writeDoc(t, sdlc(27, names, "MERGE")))
	if code != 1 || !strings.Contains(out, "ruleset has no merge_queue rule") {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
}

// A document the script cannot read must fail (exit 2), never pass.
func TestCheckRulesetDoc_UnreadableDocumentIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"no count sentence": "# Policy\n`merge_method: MERGE`\n",
		"no merge method":   "# Policy\nnames 27 required status-check contexts: `a`. The list changes\n",
		"no list":           "# Policy\nnames 27 required status-check contexts\n`merge_method: MERGE`\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, code := runScript(t, "--fixture", fixture, "--doc", writeDoc(t, body))
			if code != 2 {
				t.Fatalf("exit %d, want 2:\n%s", code, out)
			}
		})
	}
	if out, code := runScript(t, "--fixture", filepath.Join(t.TempDir(), "absent.json"), "--doc", writeDoc(t, sdlc(27, fixtureContexts(t), "MERGE"))); code != 2 {
		t.Fatalf("missing fixture: exit %d, want 2:\n%s", code, out)
	}
}

// The real document must stay readable by the script: reword the sentences it
// matches and this fails, instead of the scheduled check silently erroring.
func TestCheckRulesetDoc_RealSDLCIsParseable(t *testing.T) {
	out, code := runScript(t, "--print-doc", "--doc", filepath.Join("..", "..", "docs", "security", "SDLC.md"))
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	m := regexp.MustCompile(`^count=([1-9][0-9]*) method=[A-Z_]+ listed=([1-9][0-9]*)\n$`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("unexpected --print-doc output %q", out)
	}
	if m[1] != m[2] {
		t.Errorf("SDLC.md says %s contexts but lists %s", m[1], m[2])
	}
}
