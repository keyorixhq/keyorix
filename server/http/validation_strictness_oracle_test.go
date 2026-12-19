package http

// validation_strictness_oracle_test.go — the validation-strictness oracle
// (docs/fuzzing/failopen-oracle.md, "Validation strictness"). The reference
// validator is the request-body schema declared in handlers/openapi.yaml,
// applied by kin-openapi (Schema.VisitJSON). For each target operation a valid
// baseline body is mutated one constraint at a time (a required field absent or
// null, a string past maxLength or short of minLength, a value outside enum,
// below minimum or above maximum, too few or too many items, a value of the
// wrong type, a member additionalProperties forbids, a malformed date-time).
// A mutation the reference rejects and the real router answers 2xx is reported:
// production accepted input its own declared schema forbids.
//
// What it does not judge: mutations the reference accepts (the schema declares
// no constraint there, so there is nothing to be stricter than); nested
// members below the top level of the body; and which 4xx the router chose.
// Rows production is meant to accept are listed, each with its reason, in
// testdata/validation_strictness_allowlist.d/ (one file per row); a row that no
// longer matches a reported mutation fails as stale.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

const vsAllowlistDir = "testdata/validation_strictness_allowlist.d"

// vsMutation is one single-constraint mutation of a baseline body.
type vsMutation struct {
	name string // "<field> <kind>"
	body map[string]any
}

// vsUnexpectedEnum is the string a mutation puts where an enum value was.
const vsUnexpectedEnum = "kx-unexpected-enum"

// vsMutations derives the mutations of baseline from schema's top-level
// properties, sorted by name.
func vsMutations(schema *openapi3.Schema, baseline map[string]any) []vsMutation {
	var out []vsMutation
	with := func(name, field string, v any, del bool) {
		b := maps.Clone(baseline)
		if del {
			delete(b, field)
		} else {
			b[field] = v
		}
		out = append(out, vsMutation{name: field + " " + name, body: b})
	}
	for _, field := range slices.Sorted(maps.Keys(schema.Properties)) {
		ref := schema.Properties[field]
		if ref == nil || ref.Value == nil {
			continue
		}
		p := ref.Value
		if slices.Contains(schema.Required, field) {
			with("absent", field, nil, true)
			if !p.Nullable {
				with("null", field, nil, false)
			}
		}
		switch {
		case p.Type.Is("string"):
			with("wrong-type", field, 7, false)
			if p.MaxLength != nil {
				with("too-long", field, strings.Repeat("a", int(*p.MaxLength)+1), false)
			}
			if p.MinLength > 0 {
				with("too-short", field, strings.Repeat("a", int(p.MinLength)-1), false)
			}
			if len(p.Enum) > 0 {
				with("enum", field, vsUnexpectedEnum, false)
			}
			if p.Format == "date-time" {
				with("bad-date-time", field, "not-a-date", false)
			}
		case p.Type.Is("integer"), p.Type.Is("number"):
			with("wrong-type", field, "7", false)
			if p.Min != nil {
				with("below-minimum", field, *p.Min-1, false)
			}
			if p.Max != nil {
				with("above-maximum", field, *p.Max+1, false)
			}
		case p.Type.Is("boolean"):
			with("wrong-type", field, "true", false)
		case p.Type.Is("array"):
			with("wrong-type", field, map[string]any{}, false)
			if p.MinItems > 0 {
				with("too-few-items", field, []any{}, false)
			}
			if p.MaxItems != nil {
				items := make([]any, int(*p.MaxItems)+1)
				for i := range items {
					items[i] = fmt.Sprintf("x%d", i)
				}
				with("too-many-items", field, items, false)
			}
		case p.Type.Is("object"):
			with("wrong-type", field, []any{}, false)
		}
	}
	if ap := schema.AdditionalProperties.Has; ap != nil && !*ap {
		with("extra-member", "kx_unexpected_member", "x", false)
	}
	slices.SortFunc(out, func(a, b vsMutation) int { return strings.Compare(a.name, b.name) })
	return out
}

// vsOutcome counts what the oracle saw for one target.
type vsOutcome struct {
	mutations, refAccepted int
	answers                map[int]int       // production status -> count, for mutations the reference rejects
	problems               map[string]string // mutation name -> production's answer
}

// vsJudge runs every mutation: the reference (schema.VisitJSON on the
// JSON-decoded body) and send (production's status for that body).
func vsJudge(schema *openapi3.Schema, baseline map[string]any, send func(body []byte) (int, string)) (vsOutcome, error) {
	o := vsOutcome{answers: map[int]int{}, problems: map[string]string{}}
	check := func(body map[string]any) (refErr error, raw []byte, err error) {
		raw, err = json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		var decoded any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, nil, err
		}
		return schema.VisitJSON(decoded, openapi3.MultiErrors()), raw, nil
	}
	refErr, raw, err := check(baseline)
	if err != nil {
		return o, err
	}
	if refErr != nil {
		return o, fmt.Errorf("baseline rejected by the reference: %v", refErr)
	}
	if st, body := send(raw); st/100 != 2 {
		return o, fmt.Errorf("baseline refused by production: %d %s", st, body)
	}
	for _, m := range vsMutations(schema, baseline) {
		o.mutations++
		refErr, raw, err := check(m.body)
		if err != nil {
			return o, err
		}
		if refErr == nil {
			o.refAccepted++
			continue
		}
		st, body := send(raw)
		o.answers[st]++
		if st/100 == 2 {
			o.problems[m.name] = fmt.Sprintf("reference: %s; production: %d %.120s", firstLine(refErr.Error()), st, body)
		}
	}
	return o, nil
}

// vsAllowRow is one allowlist row: operation, mutation, reason.
type vsAllowRow struct{ op, mutation, reason string }

func vsLoadAllowlist(t *testing.T) map[string]vsAllowRow {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(vsAllowlistDir, "*.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]vsAllowRow{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		cols := strings.Split(strings.TrimRight(string(b), "\n"), "\t")
		if len(cols) != 3 || strings.TrimSpace(cols[2]) == "" || strings.Contains(cols[2], "\n") {
			t.Fatalf("%s: want one row: operation<TAB>mutation<TAB>reason", f)
		}
		r := vsAllowRow{cols[0], cols[1], cols[2]}
		if want := r.op + "." + strings.ReplaceAll(r.mutation, " ", "-") + ".tsv"; filepath.Base(f) != want {
			t.Fatalf("%s: a row for %s|%s must be named %s", f, r.op, r.mutation, want)
		}
		rows[r.op+"|"+r.mutation] = r
	}
	return rows
}

// vsTarget is one create or update operation under the oracle, driven as the
// global admin. A path's {id} is the first seeded id of pool.
type vsTarget struct {
	opID, method, path, pool string
	baseline                 func(w *osWorld, i int) map[string]any // i makes unique names unique
}

var vsTargets = []vsTarget{
	{"createSecret", http.MethodPost, "/api/v1/secrets", "", func(w *osWorld, i int) map[string]any {
		return map[string]any{"name": fmt.Sprintf("vs-secret-%d", i), "value": "v", "type": "generic",
			"project_id": w.seedPools["projects"][0], "environment_id": w.seedPools["environments"][0]}
	}},
	{"createUser", http.MethodPost, "/api/v1/users", "", func(_ *osWorld, i int) map[string]any {
		return map[string]any{"username": fmt.Sprintf("vsuser%d", i), "email": fmt.Sprintf("vsuser%d@example.com", i),
			"display_name": "VS User", "password": osPassword}
	}},
	{"createGroup", http.MethodPost, "/api/v1/groups", "", func(_ *osWorld, i int) map[string]any {
		return map[string]any{"name": fmt.Sprintf("vs-group-%d", i), "description": "d"}
	}},
	{"createRole", http.MethodPost, "/api/v1/roles", "", func(_ *osWorld, i int) map[string]any {
		return map[string]any{"name": fmt.Sprintf("vs-role-%d", i), "description": "d",
			"permissions": []any{"secrets.read"}, "assignable_scope": "project"}
	}},
	{"updateSecret", http.MethodPut, "/api/v1/secrets/{id}", "secrets", func(_ *osWorld, i int) map[string]any {
		return map[string]any{"value": fmt.Sprintf("v%d", i)}
	}},
	{"setSecretTags", http.MethodPut, "/api/v1/secrets/{id}/tags", "secrets", func(_ *osWorld, i int) map[string]any {
		return map[string]any{"tags": []any{fmt.Sprintf("t%d", i)}}
	}},
	{"setSecretSchedule", http.MethodPut, "/api/v1/secrets/{id}/schedule", "secrets", func(_ *osWorld, i int) map[string]any {
		return map[string]any{"allowed_days": "*", "start_hour": i % 12, "end_hour": 23, "timezone": "UTC"}
	}},
	{"updateUser", http.MethodPut, "/api/v1/users/{id}", "users", func(_ *osWorld, i int) map[string]any {
		return map[string]any{"display_name": fmt.Sprintf("VS User %d", i)}
	}},
	{"updateRole", http.MethodPut, "/api/v1/roles/{id}", "roles", func(_ *osWorld, i int) map[string]any {
		return map[string]any{"description": fmt.Sprintf("d%d", i)}
	}},
}

// vsRequestSchema returns opID's application/json request-body schema.
func vsRequestSchema(t *testing.T, opID string) *openapi3.Schema {
	t.Helper()
	for _, o := range osOps {
		if o.opID != opID {
			continue
		}
		if o.op.RequestBody == nil || o.op.RequestBody.Value == nil {
			break
		}
		if mt := o.op.RequestBody.Value.Content.Get("application/json"); mt != nil && mt.Schema != nil && mt.Schema.Value != nil {
			return mt.Schema.Value
		}
		break
	}
	t.Fatalf("operation %s has no JSON request-body schema in the spec", opID)
	return nil
}

func TestValidationStrictnessOracle(t *testing.T) {
	osLoadSpec(t)
	w := osBuildWorld(t)
	allow := vsLoadAllowlist(t)
	used := map[string]bool{}
	for _, tg := range vsTargets {
		t.Run(tg.opID, func(t *testing.T) {
			schema := vsRequestSchema(t, tg.opID)
			i := 0
			send := func(body []byte) (int, string) {
				i++
				// The baseline's unique names are re-derived per request so an
				// accepted mutation cannot collide with the next one.
				var m map[string]any
				_ = json.Unmarshal(body, &m)
				fresh := tg.baseline(w, i)
				for k, v := range tg.baseline(w, 0) {
					if s, ok := v.(string); ok && m[k] == s {
						m[k] = fresh[k]
					}
				}
				body, _ = json.Marshal(m)
				path := tg.path
				if tg.pool != "" {
					path = strings.Replace(path, "{id}", fmt.Sprint(w.seedPools[tg.pool][0]), 1)
				}
				req := httptest.NewRequest(tg.method, path, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+w.tokens[osPrincGlobalAdmin])
				rec := osExec(w, req)
				return rec.Code, rec.Body.String()
			}
			o, err := vsJudge(schema, tg.baseline(w, 0), send)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("STRICTNESS %s: %d mutations, %d accepted by the reference, %d accepted by production only; production answers %v",
				tg.opID, o.mutations, o.refAccepted, len(o.problems), o.answers)
			for _, name := range slices.Sorted(maps.Keys(o.problems)) {
				if r, ok := allow[tg.opID+"|"+name]; ok {
					used[tg.opID+"|"+name] = true
					t.Logf("ALLOWED (%s) %s: %s", r.reason, name, o.problems[name])
					continue
				}
				t.Errorf("%s: %s", name, o.problems[name])
			}
		})
	}
	for _, k := range slices.Sorted(maps.Keys(allow)) {
		if !used[k] {
			r := allow[k]
			t.Errorf("stale allowlist row %s (%s/%s.%s.tsv): production now refuses it, or it names no mutation",
				k, vsAllowlistDir, r.op, strings.ReplaceAll(r.mutation, " ", "-"))
		}
	}
}

// TestValidationStrictness_Calibration plants a lenient endpoint (accepts any
// JSON object) and a strict one (applies the reference) behind a toy schema
// with one constraint of each kind the oracle derives.
func TestValidationStrictness_Calibration(t *testing.T) {
	t.Parallel()
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromData([]byte(`{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{},
"components":{"schemas":{"Toy":{"type":"object","additionalProperties":false,"required":["name","kind"],"properties":{
"name":{"type":"string","minLength":2,"maxLength":4},"kind":{"type":"string","enum":["a","b"]},
"n":{"type":"integer","minimum":1,"maximum":3},"at":{"type":"string","format":"date-time"},
"tags":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"string"}},"on":{"type":"boolean"},"meta":{"type":"object"}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	schema := doc.Components.Schemas["Toy"].Value
	baseline := map[string]any{"name": "abc", "kind": "a", "n": 2, "tags": []any{"x"}}
	lenient := func([]byte) (int, string) { return http.StatusOK, "{}" }
	o, err := vsJudge(schema, baseline, lenient)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"name absent", "name null", "name too-long", "name too-short", "name wrong-type", "kind enum",
		"n below-minimum", "n above-maximum", "n wrong-type", "at bad-date-time", "tags too-few-items",
		"tags too-many-items", "on wrong-type", "meta wrong-type", "kx_unexpected_member extra-member",
	} {
		if o.problems[name] == "" {
			t.Errorf("lenient endpoint: %q not reported (reported: %v)", name, slices.Sorted(maps.Keys(o.problems)))
		}
	}
	if o.refAccepted != 0 {
		t.Errorf("the reference accepted %d planted violations", o.refAccepted)
	}
	strict := func(body []byte) (int, string) {
		var v any
		_ = json.Unmarshal(body, &v)
		if schema.VisitJSON(v) != nil {
			return http.StatusBadRequest, "{}"
		}
		return http.StatusCreated, "{}"
	}
	if o, err := vsJudge(schema, baseline, strict); err != nil || len(o.problems) != 0 {
		t.Errorf("strict endpoint flagged: %v %v", err, o.problems)
	}
	if _, err := vsJudge(schema, map[string]any{"name": "abc"}, strict); err == nil {
		t.Error("a baseline the reference rejects was not refused")
	}
}
