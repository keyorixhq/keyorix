package sdkdiff

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	docPath   = "docs/fuzzing/sdk-diff.md"
	tableFrom = "<!-- sdkdiff:coverage:begin -->"
	tableTo   = "<!-- sdkdiff:coverage:end -->"
)

func TestCoverageOperationsExistInSpec(t *testing.T) {
	spec := loadSpec(t)
	for _, r := range Coverage {
		if _, err := spec.Require(r.OperationID); err != nil {
			t.Errorf("coverage row names an operation the OpenAPI document does not have: %v", err)
		}
	}
}

// The operations the legs send through an SDK are exactly the ones every SDK
// has; every other operation the generator emits is raw-only.
func TestCoverageMatchesLegDelegation(t *testing.T) {
	viaSDK := map[string]bool{"createSecret": true, "updateSecret": true, "getSecret": true, "deleteSecret": true, "listSecrets": true}
	spec := loadSpec(t)
	seen := map[string]bool{}
	for _, p := range surveyParams() {
		seq, err := Generate(spec, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range seq.Steps {
			seen[st.Op] = true
		}
	}
	for op := range seen {
		for _, s := range SDKs {
			if Has(s, op) != viaSDK[op] {
				t.Errorf("operation %s: the %s SDK has=%v, but the legs delegate it=%v; update Coverage or sdkReq", op, s, Has(s, op), !viaSDK[op])
			}
		}
	}
}

// methodNames lists the public client methods an SDK source file defines.
func methodNames(sdk, src string) []string {
	var re *regexp.Regexp
	switch sdk {
	case "go":
		re = regexp.MustCompile(`(?m)^func \(c \*Client\) ([A-Z]\w+)\(`)
	case "node":
		re = regexp.MustCompile(`(?m)^  (?:async )?([a-z]\w+)\(`)
	case "python":
		re = regexp.MustCompile(`(?m)^    def ([a-z]\w+)\(`)
	case "java":
		re = regexp.MustCompile(`(?m)^    public [A-Za-z<>\[\], ]+ ([a-z]\w+)\(`)
	}
	var out []string
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		out = append(out, m[1])
	}
	return out
}

func sdkSource(sdks, sdk string) (string, bool) {
	p := map[string]string{
		"go":     filepath.Join(sdks, "go", "keyorix.go"),
		"node":   filepath.Join(sdks, "node", "keyorix.js"),
		"python": filepath.Join(sdks, "python", "keyorix.py"),
		"java":   filepath.Join(sdks, "java", "src", "main", "java", "com", "keyorix", "KeyorixClient.java"),
	}[sdk]
	b, err := os.ReadFile(p)
	return string(b), err == nil
}

// Every cell of the table is checked against the SDK's own source: a named
// method must exist, and an "absent" cell must match no public method.
func TestCoverageMatchesSDKSources(t *testing.T) {
	sdks := findSDKs()
	if sdks == "" {
		t.Skip("no keyorix-sdks checkout (set SDKDIFF_SDKS_DIR): the table cannot be checked against SDK sources")
	}
	for _, s := range SDKs {
		src, ok := sdkSource(sdks, s)
		if !ok {
			t.Errorf("%s: SDK source not found in the checkout", s)
			continue
		}
		have := map[string]bool{}
		for _, n := range methodNames(s, src) {
			have[n] = true
		}
		if len(have) < 10 {
			t.Errorf("%s: method scan found only %d methods; the scan pattern is stale", s, len(have))
		}
		for _, r := range Coverage {
			if c := r.Cell(s); c != "" {
				if !have[c] {
					t.Errorf("%s: table says %s is %q, which is not a public method", s, r.OperationID, c)
				}
				continue
			}
			for n := range have {
				if strings.Contains(strings.ToLower(strings.ReplaceAll(n, "_", "")), r.Keyword) {
					t.Errorf("%s: table says %s is absent, but method %q looks like it", s, r.OperationID, n)
				}
			}
		}
	}
}

// The table in the document is generated from Coverage. SDKDIFF_UPDATE_DOC=1
// rewrites it.
func TestDocTable(t *testing.T) {
	path := filepath.Join(repoRoot(), docPath)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", docPath, err)
	}
	doc := string(b)
	i, j := strings.Index(doc, tableFrom), strings.Index(doc, tableTo)
	if i < 0 || j < i {
		t.Fatalf("%s: markers %q ... %q not found", docPath, tableFrom, tableTo)
	}
	want := tableFrom + "\n" + Table() + tableTo
	if got := doc[i : j+len(tableTo)]; got != want {
		if os.Getenv("SDKDIFF_UPDATE_DOC") == "1" {
			if err := os.WriteFile(path, []byte(doc[:i]+want+doc[j+len(tableTo):]), 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		t.Fatalf("%s: the operation × SDK table is out of date; regenerate with SDKDIFF_UPDATE_DOC=1 go test ./scripts/fuzzing/sdkdiff -run TestDocTable", docPath)
	}
}
