// Package nuclei holds the tests for the nuclei DAST scan's helper scripts.
package nuclei

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

const specPath = "../../../server/http/handlers/openapi.yaml"

type param struct {
	Name string `yaml:"name"`
	In   string `yaml:"in"`
}

type operation struct {
	Security   *[]map[string][]string `yaml:"security"`
	Parameters []param                `yaml:"parameters"`
}

// awkOps runs openapi-ops.awk on spec and returns its lines.
func awkOps(t *testing.T, spec string) []string {
	t.Helper()
	out, err := exec.Command("awk", "-f", "openapi-ops.awk", spec).Output()
	if err != nil {
		t.Fatalf("awk -f openapi-ops.awk %s: %v", spec, err)
	}
	return strings.Split(strings.TrimRight(string(out), "\n"), "\n")
}

// yamlOps derives the same lines as openapi-ops.awk from a real YAML parse:
// public when the operation's security is the empty list, or absent with no
// top-level security; query names from the path's and the operation's own
// parameters, the operation's winning on a clash.
func yamlOps(t *testing.T, spec string) []string {
	t.Helper()
	b, err := os.ReadFile(spec)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Security *[]map[string][]string          `yaml:"security"`
		Paths    map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	topPublic := doc.Security == nil || len(*doc.Security) == 0
	methods := map[string]bool{"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true, "patch": true, "trace": true}
	var lines []string
	for path, item := range doc.Paths {
		var pathParams []param
		if n, ok := item["parameters"]; ok {
			if err := n.Decode(&pathParams); err != nil {
				t.Fatalf("%s parameters: %v", path, err)
			}
		}
		for m, n := range item {
			if !methods[m] {
				continue
			}
			var op operation
			if err := n.Decode(&op); err != nil {
				t.Fatalf("%s %s: %v", m, path, err)
			}
			public := topPublic
			if op.Security != nil {
				public = len(*op.Security) == 0
			}
			sec := "bearer"
			if public {
				sec = "public"
			}
			own := map[string]bool{}
			var q []string
			for _, p := range op.Parameters {
				own[p.Name] = true
				if p.In == "query" {
					q = append(q, p.Name)
				}
			}
			for _, p := range pathParams {
				if p.In == "query" && !own[p.Name] {
					q = append(q, p.Name)
				}
			}
			qs := "-"
			if len(q) > 0 {
				sort.Strings(q)
				qs = strings.Join(q, ",")
			}
			lines = append(lines, strings.ToUpper(m)+" "+path+" "+sec+" "+qs)
		}
	}
	return lines
}

// normalize sorts the query list inside each line and the lines themselves,
// so the comparison ignores declaration order.
func normalize(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) == 4 && f[3] != "-" {
			q := strings.Split(f[3], ",")
			sort.Strings(q)
			f[3] = strings.Join(q, ",")
		}
		out = append(out, strings.Join(f, " "))
	}
	sort.Strings(out)
	return out
}

func diff(t *testing.T, got, want []string) {
	t.Helper()
	g, w := map[string]bool{}, map[string]bool{}
	for _, l := range got {
		g[l] = true
	}
	for _, l := range want {
		w[l] = true
	}
	bad := 0
	for _, l := range want {
		if !g[l] {
			t.Errorf("awk misses: %s", l)
			bad++
		}
	}
	for _, l := range got {
		if !w[l] {
			t.Errorf("awk invents: %s", l)
			bad++
		}
	}
	if len(got) != len(want) && bad == 0 {
		t.Errorf("awk printed %d lines, the YAML parse has %d", len(got), len(want))
	}
}

// TestOpenAPIOpsAwkMatchesYAMLParse: the awk extractor scan-nuclei.sh uses on
// the DAST host (no YAML library there) must agree line for line with a real
// YAML parse of the shipped spec, so a layout change in openapi.yaml fails here
// instead of silently moving an operation between pass A and pass B.
func TestOpenAPIOpsAwkMatchesYAMLParse(t *testing.T) {
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk not installed")
	}
	got := normalize(awkOps(t, specPath))
	want := normalize(yamlOps(t, specPath))
	diff(t, got, want)
	public := 0
	for _, l := range got {
		if strings.Fields(l)[2] == "public" {
			public++
		}
	}
	// Floor, not an exact count: a sudden drop to zero (every op parsed as
	// bearer) would leave pass A with nothing but the root and the UI.
	if public == 0 {
		t.Errorf("no public operation found; pass A would scan none")
	}
}

// TestOpenAPIOpsAwkSecurityForms covers the security forms the shipped spec does
// not use today but OpenAPI allows: a top-level requirement, an explicit
// empty list overriding it, the block list form, and a null `security:`,
// which inherits the top-level requirement.
func TestOpenAPIOpsAwkSecurityForms(t *testing.T) {
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk not installed")
	}
	spec := `openapi: 3.0.3
security:
  - bearerAuth: []
paths:
  /a:
    parameters:
      - {name: shared, in: query}
    get:
      summary: inherits the top-level requirement
      parameters:
        - name: q
          in: query
          schema:
            type: string
            enum:
              - x
              - y
        - {name: id, in: path, required: true}
    post:
      security: []
  /b:
    get:
      security:
        - bearerAuth: []
    put:
      security:
      responses: {}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
`
	f := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(f, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	got := normalize(awkOps(t, f))
	want := normalize(yamlOps(t, f))
	diff(t, got, want)
	exp := normalize([]string{
		"GET /a bearer q,shared",
		"POST /a public shared",
		"GET /b bearer -",
		"PUT /b bearer -",
	})
	diff(t, got, exp)
}
